"""Install / rollback of RDP Wrapper with a verified INI for the current build."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time

from . import ini, verify, winutil
from .derive import Derivation


class InstallError(RuntimeError):
    pass


def _backup() -> tuple[str, dict]:
    root = os.path.join(winutil.DATA_DIR, "backup", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(root, exist_ok=True)
    state = {
        "service_dll": winutil.get_service_dll(),
        "rdp_enabled": winutil.rdp_enabled(),
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open(os.path.join(root, "state.json"), "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2)
    installed_ini = os.path.join(winutil.INSTALL_DIR, "rdpwrap.ini")
    if os.path.exists(installed_ini):
        shutil.copy(installed_ini, os.path.join(root, "rdpwrap.ini"))
    return root, state


def _unpack(local_zip: str | None, work: str) -> str:
    if local_zip:
        zip_path = local_zip
    else:
        zip_path = os.path.join(work, "RDPWrap.zip")
        winutil.download(winutil.RDPWRAP_URL, zip_path, winutil.RDPWRAP_SHA256)
    shutil.unpack_archive(zip_path, work)

    for root, _dirs, files in os.walk(work):
        if "RDPWInst.exe" in files:
            return root
    raise InstallError("el paquete de RDP Wrapper no contiene RDPWInst.exe")


def install(
    derivation: Derivation,
    dll_path: str,
    local_zip: str | None = None,
    restart: bool = True,
    log=print,
) -> list[verify.Check]:
    winutil.require_admin()
    winutil.ensure_data_dir()
    winutil.grant_service_log(winutil.DATA_DIR)

    work = tempfile.mkdtemp(prefix="rdpw-ng-")
    backup_dir, _state = _backup()
    try:
        package_dir = _unpack(local_zip, work)
        ini_text = ini.build_ini(derivation)
        ini_path = os.path.join(package_dir, "rdpwrap.ini")
        with open(ini_path, "w", encoding="utf-8", newline="\r\n") as handle:
            handle.write(ini_text)

        log("Ejecutando RDPWInst -i -o ...")
        result = winutil.run([os.path.join(package_dir, "RDPWInst.exe"), "-i", "-o"], cwd=package_dir)
        if result.stdout.strip():
            log(result.stdout.strip())
        if result.returncode != 0:
            raise InstallError(f"RDPWInst terminó con código {result.returncode}")

        os.makedirs(winutil.INSTALL_DIR, exist_ok=True)
        shutil.copy(ini_path, os.path.join(winutil.INSTALL_DIR, "rdpwrap.ini"))

        if restart:
            log("Reiniciando TermService ...")
            winutil.restart_service("TermService")

        checks = verify.memory_checks(derivation, dll_path)
        if not all(check.ok for check in checks):
            log("La verificación falló, restaurando el estado anterior ...")
            rollback(log=log)
            raise InstallError("los parches no quedaron aplicados; se hizo rollback")
        return checks
    except Exception:
        if os.path.isdir(backup_dir):
            pass  # backup is kept for manual recovery
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def rollback(log=print) -> None:
    winutil.require_admin()
    installer = os.path.join(winutil.INSTALL_DIR, "RDPWInst.exe")
    if os.path.exists(installer):
        result = winutil.run([installer, "-u"], cwd=winutil.INSTALL_DIR)
        if result.stdout.strip():
            log(result.stdout.strip())

    backups_root = os.path.join(winutil.DATA_DIR, "backup")
    state_path = None
    if os.path.isdir(backups_root):
        candidates = sorted(os.listdir(backups_root))
        if candidates:
            state_path = os.path.join(backups_root, candidates[-1], "state.json")
    if state_path and os.path.exists(state_path):
        with open(state_path, encoding="utf-8") as handle:
            state = json.load(handle)
        if state.get("service_dll"):
            winutil.set_service_dll(state["service_dll"])
        if state.get("rdp_enabled") is not None:
            winutil.set_rdp_enabled(bool(state["rdp_enabled"]))
    winutil.restart_service("TermService")
    log("Rollback completado.")
