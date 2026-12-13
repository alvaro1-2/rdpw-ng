"""Thin Windows helpers: services, registry, process memory, users, downloads.

Everything here is standard-library only (ctypes + winreg + subprocess) so the
packaged executable stays small.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.request
import winreg

CREATE_NO_WINDOW = 0x08000000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
LIST_MODULES_ALL = 0x03
TERMSERVICE_KEY = r"SYSTEM\CurrentControlSet\Services\TermService\Parameters"
TERMINAL_SERVER_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
RDP_GROUP_SID = "S-1-5-32-555"

RDPWRAP_VERSION = "1.6.2"
RDPWRAP_URL = (
    "https://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip"
)
RDPWRAP_SHA256 = "35a9481ddbed5177431a9ea4bd09468fe987797d7b1231d64942d17eb54ec269"
INSTALL_DIR = r"C:\Program Files\RDP Wrapper"
DATA_DIR = r"C:\ProgramData\RDPW-NG"


class WinError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Basics
# --------------------------------------------------------------------------- #
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def require_admin() -> None:
    if not is_admin():
        raise WinError(
            "se necesitan permisos de administrador: abrí PowerShell como Administrador y volvé a ejecutar"
        )


def run(args, cwd: str | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    kwargs = {"capture_output": True, "text": True, "cwd": cwd, "timeout": timeout}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(args, **kwargs)


def powershell(script: str, timeout: int = 600) -> subprocess.CompletedProcess:
    return run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=timeout,
    )


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
def _read_reg(key: str, name: str, default=None):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
            return winreg.QueryValueEx(handle, name)[0]
    except OSError:
        return default


def _write_reg(key: str, name: str, value, kind=winreg.REG_DWORD) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE) as handle:
        winreg.SetValueEx(handle, name, 0, kind, value)


def get_service_dll() -> str:
    return _read_reg(TERMSERVICE_KEY, "ServiceDll", "") or ""


def set_service_dll(value: str) -> None:
    _write_reg(TERMSERVICE_KEY, "ServiceDll", value, winreg.REG_EXPAND_SZ)


def rdp_enabled() -> bool:
    return _read_reg(TERMINAL_SERVER_KEY, "fDenyTSConnections", 1) == 0


def set_rdp_enabled(enabled: bool) -> None:
    _write_reg(TERMINAL_SERVER_KEY, "fDenyTSConnections", 0 if enabled else 1)


def nla_enabled() -> bool:
    return _read_reg(RDP_TCP_KEY, "UserAuthentication", 1) == 1


def os_build() -> str:
    return (
        f"{_read_reg(r'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'CurrentBuild', '?')}."
        f"{_read_reg(r'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'UBR', 0)}"
    )


def os_name() -> str:
    return str(_read_reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName", "Windows"))


# --------------------------------------------------------------------------- #
# Services
# --------------------------------------------------------------------------- #
def service_state(name: str) -> str:
    result = run(["sc", "query", name])
    if result.returncode != 0:
        return "missing"
    text = result.stdout.upper()
    if "RUNNING" in text:
        return "running"
    if "STOPPED" in text:
        return "stopped"
    return "unknown"


def service_pid(name: str) -> int | None:
    result = run(["sc", "queryex", name])
    match = re.search(r"PID\s*:\s*(\d+)", result.stdout)
    if match:
        return int(match.group(1))
    return None


def restart_service(name: str, timeout: int = 60) -> bool:
    run(["sc", "stop", name])
    deadline = time.time() + timeout
    while time.time() < deadline and service_state(name) == "running":
        time.sleep(1)
    run(["sc", "start", name])
    while time.time() < deadline and service_state(name) != "running":
        time.sleep(1)
    return service_state(name) == "running"


# --------------------------------------------------------------------------- #
# Process memory
# --------------------------------------------------------------------------- #
class _MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wt.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


def module_base(pid: int, module_name: str) -> int | None:
    handle = ctypes.windll.kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
    )
    if not handle:
        return None
    try:
        modules = (ctypes.c_void_p * 1024)()
        needed = wt.DWORD()
        if not ctypes.windll.psapi.EnumProcessModulesEx(
            handle, modules, ctypes.sizeof(modules), ctypes.byref(needed), LIST_MODULES_ALL
        ):
            return None
        count = needed.value // ctypes.sizeof(ctypes.c_void_p)
        name_buffer = ctypes.create_unicode_buffer(260)
        for index in range(count):
            ctypes.windll.psapi.GetModuleBaseNameW(handle, modules[index], name_buffer, 260)
            if name_buffer.value.lower() == module_name.lower():
                info = _MODULEINFO()
                ctypes.windll.psapi.GetModuleInformation(
                    handle, modules[index], ctypes.byref(info), ctypes.sizeof(info)
                )
                return int(info.lpBaseOfDll)
        return None
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


def read_memory(pid: int, address: int, size: int) -> bytes | None:
    handle = ctypes.windll.kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
    )
    if not handle:
        return None
    try:
        buffer = (ctypes.c_char * size)()
        read = ctypes.c_size_t()
        if not ctypes.windll.kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(address), buffer, size, ctypes.byref(read)
        ):
            return None
        return bytes(buffer[: read.value])
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


# --------------------------------------------------------------------------- #
# Network / policy
# --------------------------------------------------------------------------- #
def is_listening(port: int = 3389) -> bool:
    with socket.socket() as sock:
        sock.settimeout(1.0)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def network_profiles() -> list[tuple[str, str]]:
    result = powershell("Get-NetConnectionProfile | ForEach-Object { $_.Name + '|' + $_.NetworkCategory }")
    profiles = []
    for line in result.stdout.splitlines():
        if "|" in line:
            name, category = line.rsplit("|", 1)
            profiles.append((name.strip(), category.strip()))
    return profiles


def rdp_firewall_rules() -> list[dict]:
    result = powershell(
        "Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DisplayGroup -match 'Escritorio remoto|Remote Desktop' -or $_.DisplayName -match 'RDP|3389' } | "
        "ForEach-Object { $_.DisplayName + '|' + $_.Enabled + '|' + $_.Profile }"
    )
    rules = []
    for line in result.stdout.splitlines():
        parts = line.split("|")
        if len(parts) >= 3:
            rules.append({"name": parts[0], "enabled": parts[1], "profile": parts[2]})
    return rules


def rdp_users() -> list[str]:
    result = powershell(
        "$g = Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction SilentlyContinue; "
        "if ($g) { Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } }"
    )
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def create_rdp_user(name: str, password: str) -> None:
    escaped = password.replace("'", "''")
    script = (
        f"$ErrorActionPreference='Stop';"
        f"$p = ConvertTo-SecureString '{escaped}' -AsPlainText -Force;"
        f"if (-not (Get-LocalUser -Name '{name}' -ErrorAction SilentlyContinue)) {{"
        f"New-LocalUser -Name '{name}' -Password $p -PasswordNeverExpires | Out-Null }};"
        f"Add-LocalGroupMember -SID '{RDP_GROUP_SID}' -Member '{name}' -ErrorAction SilentlyContinue"
    )
    result = powershell(script)
    if result.returncode != 0:
        raise WinError(result.stderr.strip() or "no se pudo crear el usuario")


def random_password(length: int = 16) -> str:
    import secrets
    import string

    alphabet = string.ascii_letters + string.digits + "!@#$*-_"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def sessions() -> list[str]:
    result = run(["qwinsta"])
    return [line.rstrip() for line in result.stdout.splitlines() if line.strip()]


# --------------------------------------------------------------------------- #
# Downloads
# --------------------------------------------------------------------------- #
def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: str, expected_sha256: str | None = None) -> str:
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 and digest != expected_sha256:
        raise WinError(f"hash inesperado para {url}: {digest}")
    with open(dest, "wb") as handle:
        handle.write(data)
    return digest


def ensure_data_dir() -> str:
    os.makedirs(DATA_DIR, exist_ok=True)
    return DATA_DIR


def grant_service_log(path: str) -> None:
    """Allow NETWORK SERVICE (TermService) to write the wrapper log."""
    try:
        run(["icacls", path, "/grant", "*S-1-5-20:(OI)(CI)F"])
    except Exception:
        pass
