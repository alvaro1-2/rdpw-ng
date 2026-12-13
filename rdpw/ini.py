"""INI generation for rdpwrap.dll.

We only emit the sections that are needed for the detected build: the global
[PatchCodes], the global [SLInit] values, the build section and its -SLInit
companion. Smaller than a community INI and impossible to mismatch.
"""

from __future__ import annotations

from .derive import Derivation, SLINIT_LAYOUT

DEFAULT_LOG = r"C:\ProgramData\RDPW-NG\rdpwrap.log"

SLINIT_VALUES = {
    "bServerSku": "1",
    "bRemoteConnAllowed": "1",
    "bFUSEnabled": "1",
    "bAppServerAllowed": "1",
    "bMultimonAllowed": "1",
    "lMaxUserSessions": "0",
    "ulMaxDebugSessions": "0",
    "bInitialized": "1",
}


def build_ini(derivation: Derivation, log_path: str = DEFAULT_LOG) -> str:
    version = derivation.fixed_version
    hooks = derivation.hooks

    lines: list[str] = [
        "; RDPW-NG generated configuration",
        f"; termsrv {version}  sha256 {derivation.sha256}",
        "; https://github.com/alvaro1-2/rdpw-ng",
        "",
        "[Main]",
        "Updated=2026-12-13",
        f"LogFile={log_path}",
        "",
        "[PatchCodes]",
    ]
    needed = {"jmpshort"}
    needed.add(hooks["SingleUser"].code)
    needed.add(hooks["DefPolicy"].code)
    for code in sorted(needed):
        lines.append(f"{code}={hooks_code(derivation, code)}")

    lines += ["", "[SLInit]"]
    for name, value in SLINIT_VALUES.items():
        lines.append(f"{name}={value}")

    lines += ["", f"[{version}]"]
    lines += [
        "LocalOnlyPatch.x64=1",
        f"LocalOnlyOffset.x64={hooks['LocalOnly'].offset:X}",
        f"LocalOnlyCode.x64={hooks['LocalOnly'].code}",
        "SingleUserPatch.x64=1",
        f"SingleUserOffset.x64={hooks['SingleUser'].offset:X}",
        f"SingleUserCode.x64={hooks['SingleUser'].code}",
        "DefPolicyPatch.x64=1",
        f"DefPolicyOffset.x64={hooks['DefPolicy'].offset:X}",
        f"DefPolicyCode.x64={hooks['DefPolicy'].code}",
        "SLInitHook.x64=1",
        f"SLInitOffset.x64={hooks['SLInit'].offset:X}",
        f"SLInitFunc.x64={hooks['SLInit'].code}",
        "",
        f"[{version}-SLInit]",
    ]
    for name in SLINIT_LAYOUT:
        lines.append(f"{name}.x64={derivation.slinit[name]:X}")
    lines.append("")
    return "\n".join(lines)


def hooks_code(derivation: Derivation, code: str) -> str:
    for hook in derivation.hooks.values():
        if hook.code == code and hook.patch:
            return hook.patch.hex().upper()
    # Standard codes that may not be attached to a hook in this build.
    from .derive import PATCH_CODES

    if code in PATCH_CODES:
        return PATCH_CODES[code]
    raise KeyError(f"no hay bytes para el código de parche {code}")
