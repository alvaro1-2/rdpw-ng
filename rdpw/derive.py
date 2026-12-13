"""Offset derivation engine.

Given a ``termsrv.dll``, find the four RDP Wrapper hook sites and the
``CSLQuery`` field addresses for *that exact build*. The engine is signature
based (Capstone), validates every candidate and reports a confidence level, so
a new Windows build can be supported the same day instead of waiting for a
community INI update.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field

import capstone

from . import peutil
from .peutil import Image


class UnsupportedBuild(RuntimeError):
    """Raised when one of the hook sites cannot be located with confidence."""


#: Patch byte sequences understood by rdpwrap.dll (mirrors its [PatchCodes]).
PATCH_CODES: dict[str, str] = {
    "jmpshort": "EB",
    "mov_eax_1_nop_1": "B80100000090",
    "mov_eax_1_nop_2": "B8010000009090",
    "CDefPolicy_Query_r9d_rdi_jmp": "C7873806000000010000EB",
}

#: Layout of the CSLQuery singleton, relative to its base address.
SLINIT_LAYOUT: dict[str, int] = {
    "bInitialized": 0x00,
    "bServerSku": 0x04,
    "lMaxUserSessions": 0x08,
    "bAppServerAllowed": 0x10,
    "bRemoteConnAllowed": 0x1C,
    "bMultimonAllowed": 0x20,
    "ulMaxDebugSessions": 0x28,
    "bFUSEnabled": 0x2C,
}

PROLOGUE_BYTES = frozenset({0x40, 0x41, 0x44, 0x48, 0x49, 0x4C, 0x53, 0x55, 0x56, 0x57})


@dataclass
class Hook:
    name: str
    offset: int
    code: str
    patch: bytes
    confidence: float
    note: str = ""


@dataclass
class Derivation:
    fixed_version: str
    string_version: str
    sha256: str
    hooks: dict[str, Hook] = field(default_factory=dict)
    slinit: dict[str, int] = field(default_factory=dict)
    slinit_base: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def confidence(self) -> float:
        if not self.hooks:
            return 0.0
        return min(hook.confidence for hook in self.hooks.values())

    def to_dict(self) -> dict:
        return {
            "fixed_version": self.fixed_version,
            "string_version": self.string_version,
            "sha256": self.sha256,
            "confidence": round(self.confidence, 2),
            "hooks": {
                name: {
                    "offset": f"{hook.offset:X}",
                    "code": hook.code,
                    "bytes": hook.patch.hex().upper(),
                    "confidence": hook.confidence,
                    "note": hook.note,
                }
                for name, hook in self.hooks.items()
            },
            "slinit": {key: f"{value:X}" for key, value in self.slinit.items()},
            "slinit_base": f"{self.slinit_base:X}",
            "warnings": self.warnings,
        }


# --------------------------------------------------------------------------- #
# Individual hook finders
# --------------------------------------------------------------------------- #
def find_local_only(img: Image) -> list[int]:
    """``je short`` right before ``cmp [rip+d],2`` + ``mov ebx,0x80070005``."""
    text0, _ = img.section(".text")
    data = bytes(img.buf[text0:])
    hits: list[int] = []

    pattern = re.compile(rb"\x83\x3d.{4}\x02\xbb\x05\x00\x07\x80", re.S)
    for match in pattern.finditer(data):
        cmp_rva = text0 + match.start()
        jcc = cmp_rva - 2
        if jcc >= text0 and img.buf[jcc] in (0x74, 0x75) and jcc + 2 == cmp_rva:
            hits.append(jcc)

    if not hits:  # relaxed fallback: anchor on the error code, look backwards
        for match in re.finditer(rb"\xbb\x05\x00\x07\x80", data):
            mov_rva = text0 + match.start()
            jcc = mov_rva - 9
            if jcc >= text0 and img.buf[jcc] in (0x74, 0x75) and img.buf[jcc + 2:jcc + 4] == b"\x83\x3d":
                hits.append(jcc)

    return sorted(set(hits))


def find_single_user(img: Image) -> list[tuple[int, int]]:
    """``call [VerifyVersionInfoW]`` followed by ``test eax,eax`` / ``je``."""
    vvi = img.info.imports.get("VerifyVersionInfoW")
    if vvi is None:
        return []

    text0, _ = img.section(".text")
    data = bytes(img.buf[text0:])
    hits: list[tuple[int, int]] = []

    for match in re.finditer(b"\xff\x15", data):
        p = text0 + match.start()
        starts = []
        if p > text0 and img.buf[p - 1] in peutil.REX_PREFIXES:
            starts.append(p - 1)
        starts.append(p)

        for start in starts:
            ins = img.insn_at(start)
            if ins is None or ins.mnemonic != "call":
                continue
            if start + ins.size <= p:  # must consume the FF 15 we matched
                continue
            if img.rip_target(ins, img.base) != vvi:
                continue
            after = start + ins.size
            if any(img.buf[after + skip:after + skip + 2] == b"\x85\xc0" for skip in range(0, 9)):
                hits.append((start, ins.size))

    return sorted(set(hits))


def find_def_policy(img: Image) -> list[tuple[int, int]]:
    """``mov r9d,[rdi+d] / cmp r8d,r9d / jne rel8`` (CDefPolicy::Query)."""
    text0, text1 = img.section(".text")
    data = bytes(img.buf[text0:text1])
    hits: list[tuple[int, int]] = []

    pattern = re.compile(rb"\x44\x8b\x8f.{4}\x45\x3b\xc1\x75", re.S)
    for match in pattern.finditer(data):
        start = text0 + match.start()
        disp = int.from_bytes(img.buf[start + 3:start + 7], "little")
        rel8 = img.buf[start + 11]
        target = start + 12 + rel8
        if not (text0 <= target < text1):
            continue
        hits.append((start, disp))

    return sorted(set(hits))


def _data_writes(img: Image) -> list[tuple[int, int]]:
    """RIP-relative writes into .data, as ``(instruction_rva, target_rva)``.

    A linear sweep desynchronises on jump tables and embedded data, so we look
    for the concrete encodings the compiler emits for global stores
    (``89 /r`` and ``C7 /r`` with the RIP-relative ModRM) and validate each hit
    with the disassembler.
    """
    text0, text1 = img.section(".text")
    data0, data1 = img.section(".data")
    data = bytes(img.buf[text0:text1])

    candidates: list[tuple[int, int]] = []
    for match in re.finditer(rb"\x89[\x05\x0d\x15\x1d\x35\x3d]", data):
        start = text0 + match.start()
        disp = int.from_bytes(img.buf[start + 2:start + 6], "little", signed=True)
        target = start + 6 + disp
        if data0 <= target < data1:
            candidates.append((start, target))
    for match in re.finditer(rb"\xc7\x05", data):
        start = text0 + match.start()
        if start + 10 > text1:
            continue
        disp = int.from_bytes(img.buf[start + 2:start + 6], "little", signed=True)
        target = start + 10 + disp
        if data0 <= target < data1:
            candidates.append((start, target))

    writes: list[tuple[int, int]] = []
    for start, target in candidates:
        ins = img.insn_at(start)
        if ins is None or ins.mnemonic != "mov":
            continue
        if img.rip_target(ins, img.base) != target:
            continue
        writes.append((start, target))
    return writes


def _best_base(targets: list[int]) -> tuple[int | None, int]:
    offsets = set(SLINIT_LAYOUT.values())
    best_base, best_score = None, 0
    for target in targets:
        for offset in offsets:
            base = target - offset
            present = {value - base for value in targets}
            score = len(present & offsets)
            if score > best_score:
                best_base, best_score = base, score
    return best_base, best_score


def _is_function_start(img: Image, start: int, target: int) -> bool:
    address = start
    first = True
    for _ in range(500):
        if address == target:
            return True
        if address > target:
            return False
        ins = img.insn_at(address)
        if ins is None or ins.mnemonic in ("ret", "int3", "hlt"):
            return False
        if first:
            if ins.mnemonic not in ("push", "sub", "mov", "lea"):
                return False
            first = False
        address += ins.size
    return False


def find_function_start(img: Image, target: int) -> int | None:
    text0, _ = img.section(".text")
    lower = max(text0 + 1, target - 0x1000)
    candidates: list[int] = []
    for start in range(target - 1, lower, -1):
        if img.buf[start - 1] in (0xCC, 0xC3) and img.buf[start] in PROLOGUE_BYTES:
            candidates.append(start)
            if len(candidates) >= 80:
                break
    for start in candidates:
        if _is_function_start(img, start, target):
            return start
    return None


def find_sl_init(img: Image) -> list[tuple[int, dict[str, int]]]:
    """Locate CSLQuery::Initialize and the CSLQuery field addresses.

    Any global store *could* belong to the struct, so we score every plausible
    base address and then keep the function that writes the largest number of
    fields — the real initialiser writes most of them in one place.
    """
    writes = _data_writes(img)
    if not writes:
        return []

    offsets = set(SLINIT_LAYOUT.values())
    candidates: list[tuple[int, list[tuple[int, int]]]] = []
    for base in {target - offset for _, target in writes for offset in offsets}:
        matching = [(addr, target) for addr, target in writes if (target - base) in offsets]
        if len(matching) >= 5:
            candidates.append((base, matching))

    cache: dict[int, int | None] = {}
    results: list[tuple[int, int, int]] = []
    for base, matching in candidates:
        matching.sort()
        # The first store of the block sits right after the prologue, so the
        # backward search is short and reliable even when the function has
        # jump tables or several return paths later on.
        start = cache.get(matching[0][0], 0)
        if matching[0][0] not in cache:
            start = find_function_start(img, matching[0][0])
            cache[matching[0][0]] = start
        if start is None:
            continue
        window = [(addr, target) for addr, target in matching if start <= addr < start + 0x2000]
        distinct = {target - base for _, target in window} & offsets
        if len(distinct) >= 5:
            results.append((start, base, len(distinct)))

    results.sort(key=lambda item: (-item[2], -item[1]))
    found: list[tuple[int, dict[str, int]]] = []
    seen: set[int] = set()
    for start, base, _count in results:
        if start in seen:
            continue
        seen.add(start)
        found.append((start, {name: base + offset for name, offset in SLINIT_LAYOUT.items()}))
    return found


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def derive(dll_path: str) -> Derivation:
    info = peutil.load(dll_path)
    img = Image(info)

    derivation = Derivation(
        fixed_version=info.fixed_version,
        string_version=info.string_version,
        sha256=info.sha256,
    )

    lo = find_local_only(img)
    if not lo:
        raise UnsupportedBuild("no se encontró el sitio LocalOnly (cmp [..],2 + 0x80070005)")
    if len(lo) > 1:
        derivation.warnings.append(f"LocalOnly: {len(lo)} candidatos, se usa el primero")
    derivation.hooks["LocalOnly"] = Hook(
        name="LocalOnly",
        offset=lo[0],
        code="jmpshort",
        patch=bytes.fromhex(PATCH_CODES["jmpshort"]),
        confidence=1.0 if len(lo) == 1 else 0.8,
        note="CEnforcementCore::GetInstanceOfTSLicense",
    )

    su = find_single_user(img)
    if not su:
        raise UnsupportedBuild("no se encontró el sitio SingleUser (call VerifyVersionInfoW)")
    if len(su) > 1:
        derivation.warnings.append(f"SingleUser: {len(su)} candidatos, se usa el primero")
    offset, size = su[0]
    code = "mov_eax_1_nop_2" if size == 7 else "mov_eax_1_nop_1"
    patch = bytes.fromhex(PATCH_CODES[code])
    if len(patch) != size:
        raise UnsupportedBuild(f"SingleUser: instrucción de {size} bytes sin parche equivalente")
    derivation.hooks["SingleUser"] = Hook(
        name="SingleUser",
        offset=offset,
        code=code,
        patch=patch,
        confidence=1.0 if len(su) == 1 else 0.8,
        note=f"call de {size} bytes a VerifyVersionInfoW",
    )

    dp = find_def_policy(img)
    if not dp:
        raise UnsupportedBuild("no se encontró el sitio DefPolicy (mov r9d,[rdi+d])")
    if len(dp) > 1:
        derivation.warnings.append(f"DefPolicy: {len(dp)} candidatos, se usa el primero")
    offset, disp = dp[0]
    if disp == 0x638:
        code = "CDefPolicy_Query_r9d_rdi_jmp"
        patch = bytes.fromhex(PATCH_CODES[code])
    else:
        code = f"rdpw_DP_{disp:04X}"
        patch = b"\xC7\x87" + disp.to_bytes(4, "little") + b"\x00\x01\x00\x00\xEB"
    derivation.hooks["DefPolicy"] = Hook(
        name="DefPolicy",
        offset=offset,
        code=code,
        patch=patch,
        confidence=1.0 if len(dp) == 1 else 0.8,
        note=f"CDefPolicy::Query, campo +0x{disp:X}",
    )

    sl = find_sl_init(img)
    if not sl:
        raise UnsupportedBuild("no se encontró CSLQuery::Initialize")
    if len(sl) > 1:
        derivation.warnings.append(f"SLInit: {len(sl)} candidatos, se usa el primero")
    start, slinit = sl[0]
    derivation.hooks["SLInit"] = Hook(
        name="SLInit",
        offset=start,
        code="New_CSLQuery_Initialize",
        patch=b"",
        confidence=0.9 if len(sl) == 1 else 0.75,
        note="hook de entrada de CSLQuery::Initialize (FARJMP de 12 bytes)",
    )
    derivation.slinit = slinit
    derivation.slinit_base = min(slinit.values())

    _validate(img, derivation)
    return derivation


def _validate(img: Image, derivation: Derivation) -> None:
    text0, text1 = img.section(".text")
    offsets = [hook.offset for hook in derivation.hooks.values()]
    if len(set(offsets)) != len(offsets):
        raise UnsupportedBuild("dos hooks apuntan al mismo offset")

    for hook in derivation.hooks.values():
        if not (text0 <= hook.offset < text1):
            raise UnsupportedBuild(f"{hook.name}: offset fuera de .text")

    lo = derivation.hooks["LocalOnly"]
    if img.buf[lo.offset] not in (0x74, 0x75):
        raise UnsupportedBuild("LocalOnly: el offset no apunta a un salto condicional corto")

    su = derivation.hooks["SingleUser"]
    original = img.buf[su.offset:su.offset + len(su.patch)]
    if original[0] not in (0xFF, 0x48, 0x4C):
        raise UnsupportedBuild("SingleUser: el offset no apunta a un call")

    dp = derivation.hooks["DefPolicy"]
    if img.buf[dp.offset] != 0x44:
        raise UnsupportedBuild("DefPolicy: el offset no apunta a mov r9d,[rdi+d]")

    sl = derivation.hooks["SLInit"]
    if img.buf[sl.offset] not in PROLOGUE_BYTES:
        raise UnsupportedBuild("SLInit: el offset no parece un prólogo de función")


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("uso: python -m rdpw.derive <termsrv.dll> [--json]", file=sys.stderr)
        return 2
    path = argv[0]
    as_json = "--json" in argv
    try:
        derivation = derive(path)
    except UnsupportedBuild as exc:
        print(f"NO SOPORTADO: {exc}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(derivation.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"termsrv.dll   : {path}")
        print(f"versión fija  : {derivation.fixed_version}")
        print(f"versión string: {derivation.string_version}")
        print(f"sha256        : {derivation.sha256}")
        print(f"confianza     : {derivation.confidence:.0%}")
        print()
        for name, hook in derivation.hooks.items():
            print(f"{name:11} 0x{hook.offset:06X}  {hook.code}")
        print()
        for name, address in derivation.slinit.items():
            print(f"  {name:22} 0x{address:06X}")
        for warning in derivation.warnings:
            print(f"  aviso: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
