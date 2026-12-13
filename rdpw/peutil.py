"""Minimal PE reader + in-memory image used by the offset derivation engine.

The image keeps sections at their *virtual* addresses, so every offset we work
with is a plain RVA — exactly the unit used by the RDP Wrapper INI file
(``TermSrvBase + offset``).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterator

import capstone
import pefile

REX_PREFIXES = frozenset(range(0x40, 0x50))


@dataclass
class PEInfo:
    path: str
    raw: bytes
    image_base: int
    size_of_image: int
    sha256: str
    fixed_version: str
    string_version: str
    sections: dict[str, pefile.SectionStructure] = field(default_factory=dict)
    imports: dict[str, int] = field(default_factory=dict)


def _fixed_version(pe: pefile.PE) -> str:
    try:
        fi = pe.VS_FIXEDFILEINFO[0]
        ms, ls = fi.FileVersionMS, fi.FileVersionLS
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:
        return "0.0.0.0"


def _string_version(pe: pefile.PE) -> str:
    try:
        for group in pe.FileInfo:
            for entry in group:
                if getattr(entry, "Key", b"") == b"StringFileInfo":
                    for table in entry.StringTable:
                        for key, value in table.entries.items():
                            if key.decode(errors="ignore").lower() == "fileversion":
                                return value.decode(errors="ignore").split(" ")[0]
    except Exception:
        pass
    return ""


def load(path: str) -> PEInfo:
    pe = pefile.PE(path)
    raw = open(path, "rb").read()

    sections: dict[str, pefile.SectionStructure] = {}
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode(errors="replace")
        sections[name] = section

    imports: dict[str, int] = {}
    base = pe.OPTIONAL_HEADER.ImageBase
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if imp.name:
                imports[imp.name.decode(errors="replace")] = imp.address - base

    return PEInfo(
        path=path,
        raw=raw,
        image_base=base,
        size_of_image=pe.OPTIONAL_HEADER.SizeOfImage,
        sha256=hashlib.sha256(raw).hexdigest(),
        fixed_version=_fixed_version(pe),
        string_version=_string_version(pe),
        sections=sections,
        imports=imports,
    )


class Image:
    """Sparse virtual image of a PE file with a disassembler attached."""

    def __init__(self, info: PEInfo):
        self.info = info
        self.base = info.image_base
        self.buf = bytearray(info.size_of_image)
        for section in info.sections.values():
            data = section.get_data()
            start = section.VirtualAddress
            self.buf[start:start + len(data)] = data
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    # ------------------------------------------------------------------ ranges
    def section(self, name: str) -> tuple[int, int]:
        section = self.info.sections[name]
        return section.VirtualAddress, section.VirtualAddress + section.Misc_VirtualSize

    # -------------------------------------------------------------- disasm
    def insn_at(self, rva: int) -> capstone.CsInsn | None:
        if rva < 0 or rva >= len(self.buf):
            return None
        return next(iter(self.md.disasm(bytes(self.buf[rva:rva + 16]), self.base + rva)), None)

    def iter_insns(self, rva: int, end: int) -> Iterator[capstone.CsInsn]:
        yield from self.md.disasm(bytes(self.buf[rva:end]), self.base + rva)

    @staticmethod
    def rip_target(ins: capstone.CsInsn, base: int) -> int | None:
        for operand in ins.operands:
            if (
                operand.type == capstone.x86.X86_OP_MEM
                and operand.mem.base == capstone.x86.X86_REG_RIP
            ):
                return ins.address + ins.size + operand.mem.disp - base
        return None
