"""Post-install verification: is the wrapper actually patching TermService?"""

from __future__ import annotations

from dataclasses import dataclass

from . import peutil, winutil
from .derive import Derivation


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    hint: str = ""


def expected_patches(derivation: Derivation, dll_path: str) -> dict[str, bytes]:
    """Bytes that must be present in TermService memory after the hook."""
    image = peutil.Image(peutil.load(dll_path)).buf
    local = derivation.hooks["LocalOnly"]
    expected = {
        "LocalOnly": bytes([0xEB, image[local.offset + 1]]),
        "SingleUser": derivation.hooks["SingleUser"].patch,
        "DefPolicy": derivation.hooks["DefPolicy"].patch,
    }
    return expected


def memory_checks(derivation: Derivation, dll_path: str) -> list[Check]:
    pid = winutil.service_pid("TermService")
    if not pid:
        return [Check("TermService", False, "no se pudo obtener el PID del servicio")]
    base = winutil.module_base(pid, "termsrv.dll")
    if not base:
        return [Check("termsrv.dll", False, "el módulo no está cargado en TermService")]

    expected = expected_patches(derivation, dll_path)
    checks: list[Check] = []
    for name, data in expected.items():
        hook = derivation.hooks[name]
        actual = winutil.read_memory(pid, base + hook.offset, len(data))
        checks.append(
            Check(
                name,
                actual == data,
                f"0x{hook.offset:X}: esperado {data.hex().upper()} / leído {(actual or b'').hex().upper()}",
                "el parche no se aplicó: revisá el INI y el log del wrapper",
            )
        )

    sl = derivation.hooks["SLInit"]
    actual = winutil.read_memory(pid, base + sl.offset, 12)
    ok = bool(actual) and actual[0:2] == b"\x48\xB8" and actual[10:12] == b"\x50\xC3"
    checks.append(
        Check(
            "SLInit",
            ok,
            f"0x{sl.offset:X}: hook FARJMP {'presente' if ok else 'ausente'}",
            "el hook de CSLQuery::Initialize no está activo",
        )
    )
    return checks


def status(derivation: Derivation, dll_path: str) -> list[Check]:
    checks: list[Check] = []
    dll = winutil.get_service_dll()
    checks.append(
        Check(
            "ServiceDll",
            "rdpwrap.dll" in dll.lower(),
            dll or "(vacío)",
            "RDP Wrapper no está enganchado en TermService",
        )
    )
    state = winutil.service_state("TermService")
    checks.append(Check("TermService", state == "running", state))
    checks.append(Check("Listener 3389", winutil.is_listening(), "TCP 3389"))
    checks.append(
        Check(
            "RDP habilitado",
            winutil.rdp_enabled(),
            "fDenyTSConnections=0" if winutil.rdp_enabled() else "fDenyTSConnections=1",
        )
    )
    checks.append(Check("NLA", winutil.nla_enabled(), "UserAuthentication"))
    checks.extend(memory_checks(derivation, dll_path))
    return checks
