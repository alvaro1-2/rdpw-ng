import os
import winreg

import pytest

from rdpw import derive as derive_mod
from rdpw import ini, known

SYSTEM_DLL = r"C:\Windows\System32\termsrv.dll"


def _client_edition() -> bool:
    """ProductType 1 == workstation. GitHub runners are Server SKUs."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        ) as key:
            return winreg.QueryValueEx(key, "ProductType")[0] == 1
    except OSError:
        return False


def test_known_build_lookup():
    build = known.find(
        "10.0.26100.10068",
        "9a1218e5dc448da10d0a781da765919dd3588ea1db91e3c8bb9b4fa76ce92044",
    )
    assert build is not None
    assert build["status"] == "verified"
    derivation = known.to_derivation(build)
    assert derivation.hooks["LocalOnly"].offset == 0x9FB01
    assert derivation.hooks["SingleUser"].offset == 0xAC67B
    assert derivation.hooks["SLInit"].offset == 0xC0838
    assert derivation.slinit["bInitialized"] == 0x135340


def test_known_build_is_hash_bound():
    assert known.find("10.0.26100.10068", "00" * 32) is None


def test_build_ini_contains_expected_sections():
    derivation = known.to_derivation(
        known.find(
            "10.0.26100.10068",
            "9a1218e5dc448da10d0a781da765919dd3588ea1db91e3c8bb9b4fa76ce92044",
        )
    )
    text = ini.build_ini(derivation)
    assert "[10.0.26100.10068]" in text
    assert "[10.0.26100.10068-SLInit]" in text
    assert "SingleUserOffset.x64=AC67B" in text
    assert "mov_eax_1_nop_2" in text
    assert "[SLInit]" in text


@pytest.mark.skipif(not os.path.exists(SYSTEM_DLL), reason="sin termsrv.dll")
@pytest.mark.skipif(not _client_edition(), reason="el runner es Windows Server (RDS nativo)")
def test_derive_system_dll_client_edition():
    derivation = derive_mod.derive(SYSTEM_DLL)
    assert set(derivation.hooks) == {"LocalOnly", "SingleUser", "DefPolicy", "SLInit"}
    assert derivation.confidence >= 0.7
    for hook in derivation.hooks.values():
        assert hook.offset > 0x1000
    assert 0 < derivation.slinit["bInitialized"] < 0x200000


@pytest.mark.skipif(not os.path.exists(SYSTEM_DLL), reason="sin termsrv.dll")
def test_derive_never_crashes_on_unsupported_build():
    """Server builds may not match the client signatures: a clean
    UnsupportedBuild is the expected, safe outcome — never a crash or a guess."""
    try:
        derivation = derive_mod.derive(SYSTEM_DLL)
    except derive_mod.UnsupportedBuild:
        return
    assert set(derivation.hooks) == {"LocalOnly", "SingleUser", "DefPolicy", "SLInit"}
    assert 0 < derivation.slinit["bInitialized"] < 0x200000
