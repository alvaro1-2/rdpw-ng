"""Command line interface for RDPW-NG."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__, derive as derive_mod, ini, install, known, peutil, verify, winutil

DEFAULT_DLL = r"C:\Windows\System32\termsrv.dll"


# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #
def _color(text: str, code: str) -> str:
    if sys.stdout.isatty():
        return f"\033[{code}m{text}\033[0m"
    return text


def ok(text: str) -> None:
    print(f"{_color('[OK]', '32')} {text}")


def warn(text: str) -> None:
    print(f"{_color('[!]', '33')} {text}")


def bad(text: str) -> None:
    print(f"{_color('[X]', '31')} {text}")


def head(text: str) -> None:
    print(f"\n{_color(text, '36')}")


# --------------------------------------------------------------------------- #
# Resolution
# --------------------------------------------------------------------------- #
def resolve(dll: str = DEFAULT_DLL, force_derive: bool = False, log=warn):
    info = peutil.load(dll)
    if not force_derive:
        build = known.find(info.fixed_version, info.sha256)
        if build:
            return known.to_derivation(build), "known", info
    derivation = derive_mod.derive(dll)
    return derivation, "derived", info


def print_derivation(derivation, info) -> None:
    print(f"  termsrv.dll   : {info.path}")
    print(f"  versión fija  : {derivation.fixed_version}")
    print(f"  versión string: {derivation.string_version}")
    print(f"  sha256        : {derivation.sha256}")
    print(f"  confianza     : {derivation.confidence:.0%}")
    print()
    for name, hook in derivation.hooks.items():
        print(f"  {name:11} 0x{hook.offset:06X}  {hook.code}")
    print()
    for name, address in derivation.slinit.items():
        print(f"    {name:22} 0x{address:06X}")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_detect(args) -> int:
    info = peutil.load(args.dll)
    head("Sistema")
    print(f"  SO            : {winutil.os_name()} build {winutil.os_build()}")
    print(f"  administrador : {'sí' if winutil.is_admin() else 'no'}")
    head("termsrv.dll")
    print(f"  ruta          : {info.path}")
    print(f"  versión fija  : {info.fixed_version}")
    print(f"  versión string: {info.string_version}")
    print(f"  sha256        : {info.sha256}")

    build = known.find(info.fixed_version, info.sha256)
    if build:
        ok(f"build conocido ({build['status']}): {build.get('notes', '')}")
        return 0

    if not args.deep:
        warn("build no está en la base local; usá 'rdpw derive' para intentar derivarlo")
        return 0

    try:
        derivation = derive_mod.derive(args.dll)
    except derive_mod.UnsupportedBuild as exc:
        bad(f"no soportado: {exc}")
        return 1
    ok(f"derivable con confianza {derivation.confidence:.0%}")
    print_derivation(derivation, info)
    return 0


def cmd_derive(args) -> int:
    info = peutil.load(args.dll)
    try:
        derivation, source, _ = resolve(args.dll, force_derive=args.force, log=warn)
    except derive_mod.UnsupportedBuild as exc:
        bad(f"no soportado: {exc}")
        return 1

    if source == "known":
        ok("build presente en la base de datos local")
    else:
        ok("derivado del binario actual")

    if args.json:
        print(json.dumps(derivation.to_dict(), indent=2, ensure_ascii=False))
    else:
        print_derivation(derivation, info)

    if args.out:
        text = ini.build_ini(derivation)
        with open(args.out, "w", encoding="utf-8", newline="\r\n") as handle:
            handle.write(text)
        ok(f"INI escrito en {args.out}")
    return 0


def _harden() -> list[str]:
    notes: list[str] = []
    if not winutil.rdp_enabled():
        winutil.set_rdp_enabled(True)
        notes.append("RDP habilitado (fDenyTSConnections=0)")

    profiles = winutil.network_profiles()
    public = any("public" in category.lower() for _name, category in profiles)
    rules = winutil.rdp_firewall_rules()
    if not rules:
        profile = "Any" if public else "Private,Domain"
        result = winutil.powershell(
            "New-NetFirewallRule -DisplayName 'RDP 3389 (RDPW-NG)' -Direction Inbound "
            f"-Protocol TCP -LocalPort 3389 -Action Allow -Profile {profile}"
        )
        if result.returncode == 0:
            notes.append(f"regla de firewall creada (perfil {profile})")
        else:
            notes.append("no se pudo crear la regla de firewall")
    else:
        notes.append(f"{len(rules)} regla(s) de firewall RDP presentes")

    if not winutil.nla_enabled():
        notes.append("AVISO: NLA desactivado; activalo en Configuración > Escritorio remoto")
    if public:
        notes.append("AVISO: la red está clasificada como Pública; considerá pasarla a Privada")
    return notes


def cmd_install(args) -> int:
    if not winutil.is_admin():
        bad("ejecutá esta consola como Administrador")
        return 2

    info = peutil.load(args.dll)
    try:
        derivation, source, _ = resolve(args.dll, force_derive=args.force, log=warn)
    except derive_mod.UnsupportedBuild as exc:
        bad(f"no soportado: {exc}")
        return 1

    head("Plan de instalación")
    print_derivation(derivation, info)
    print(f"\n  fuente        : {'base de datos' if source == 'known' else 'derivación automática'}")
    print(f"  paquete       : {args.zip or winutil.RDPWRAP_URL}")

    if not args.yes:
        try:
            answer = input("\n¿Instalar ahora? [s/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("s", "si", "sí", "y", "yes"):
            warn("cancelado")
            return 0

    try:
        checks = install.install(derivation, args.dll, local_zip=args.zip, restart=not args.no_restart)
    except install.InstallError as exc:
        bad(str(exc))
        return 1

    head("Verificación de parches en memoria")
    for check in checks:
        (ok if check.ok else bad)(f"{check.name}: {check.detail}")

    if not args.no_harden:
        head("Endurecimiento")
        for note in _harden():
            (warn if note.startswith("AVISO") else ok)(note)

    head("Listo")
    print("  La consola local y las sesiones RDP quedan activas en paralelo.")
    print("  Creá cuentas con:  rdpw user create Usuario2")
    return 0


def cmd_verify(args) -> int:
    try:
        derivation, source, _ = resolve(args.dll, log=warn)
    except derive_mod.UnsupportedBuild as exc:
        bad(f"no soportado: {exc}")
        return 1

    checks = verify.status(derivation, args.dll)
    head(f"Estado (build {derivation.fixed_version}, {source})")
    failed = 0
    for check in checks:
        if check.ok:
            ok(f"{check.name}: {check.detail}")
        else:
            failed += 1
            bad(f"{check.name}: {check.detail}" + (f"  -> {check.hint}" if check.hint else ""))
    if args.json:
        print(json.dumps([check.__dict__ for check in checks], indent=2, ensure_ascii=False))
    return 0 if failed == 0 else 1


def cmd_doctor(args) -> int:
    try:
        derivation, source, info = resolve(args.dll, log=warn)
    except derive_mod.UnsupportedBuild as exc:
        bad(f"no soportado: {exc}")
        derivation, source, info = None, "unsupported", peutil.load(args.dll)

    head("Sistema")
    print(f"  SO            : {winutil.os_name()} build {winutil.os_build()}")
    print(f"  administrador : {'sí' if winutil.is_admin() else 'no'}")
    print(f"  sesiones      : {len(winutil.sessions())} línea(s) de qwinsta")

    head("termsrv.dll")
    print(f"  versión fija  : {info.fixed_version}")
    print(f"  sha256        : {info.sha256}")
    print(f"  soporte       : {source}")

    suggestions: list[str] = []
    if not winutil.is_admin():
        suggestions.append("Ejecutá como Administrador para verificar los parches en memoria.")

    if derivation:
        head("RDP Wrapper")
        for check in verify.status(derivation, args.dll):
            (ok if check.ok else bad)(f"{check.name}: {check.detail}")
            if not check.ok and check.hint:
                suggestions.append(f"{check.name}: {check.hint}")

    head("Red")
    for name, category in winutil.network_profiles():
        print(f"  {name}: {category}")
        if "public" in category.lower():
            suggestions.append("Red clasificada como Pública: pasala a Privada o usá VPN/Tailscale.")
    rules = winutil.rdp_firewall_rules()
    print(f"  reglas RDP    : {len(rules)}")
    if not rules:
        suggestions.append("No hay reglas de firewall para RDP: 'rdpw install' las crea.")

    head("Usuarios con acceso RDP")
    users = winutil.rdp_users()
    for user in users:
        print(f"  {user}")
    if not users:
        suggestions.append("No hay usuarios en Escritorio remoto: 'rdpw user create Nombre'.")

    if not winutil.nla_enabled():
        suggestions.append("NLA desactivado: activalo para conexiones más seguras.")

    head("Sugerencias")
    if suggestions:
        for item in dict.fromkeys(suggestions):
            warn(item)
    else:
        ok("sin problemas detectados")

    if args.json:
        print(json.dumps({"suggestions": list(dict.fromkeys(suggestions))}, indent=2, ensure_ascii=False))
    return 0


def cmd_rollback(args) -> int:
    install.rollback()
    return 0


def cmd_user(args) -> int:
    if not winutil.is_admin():
        bad("ejecutá esta consola como Administrador")
        return 2
    password = args.password or winutil.random_password()
    try:
        winutil.create_rdp_user(args.name, password)
    except winutil.WinError as exc:
        bad(str(exc))
        return 1
    ok(f"usuario {args.name} creado y agregado a Escritorio remoto")
    head("Credenciales")
    print(f"  usuario  : {args.name}")
    print(f"  password : {password}")
    print("  (anotá la contraseña: no se vuelve a mostrar)")
    return 0


def cmd_report(args) -> int:
    payload: dict = {
        "rdpw_version": __version__,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "system": {
            "os": winutil.os_name(),
            "build": winutil.os_build(),
            "admin": winutil.is_admin(),
        },
    }
    info = peutil.load(args.dll)
    payload["termsrv"] = {
        "fixed_version": info.fixed_version,
        "string_version": info.string_version,
        "sha256": info.sha256,
    }
    try:
        derivation, source, _ = resolve(args.dll, log=warn)
        payload["support"] = source
        payload["derivation"] = derivation.to_dict()
        payload["checks"] = [check.__dict__ for check in verify.status(derivation, args.dll)]
    except derive_mod.UnsupportedBuild as exc:
        payload["support"] = "unsupported"
        payload["error"] = str(exc)

    payload["network"] = {
        "profiles": winutil.network_profiles(),
        "firewall_rules": winutil.rdp_firewall_rules(),
        "nla": winutil.nla_enabled(),
        "rdp_enabled": winutil.rdp_enabled(),
        "rdp_users": winutil.rdp_users(),
    }
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
        ok(f"reporte escrito en {args.out}")
    else:
        print(text)
    return 0


def cmd_version(_args) -> int:
    print(f"RDPW-NG {__version__}")
    return 0


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rdpw",
        description="RDPW-NG — multisesión RDP verificada para Windows 10/11",
    )
    parser.add_argument("--version", action="version", version=f"RDPW-NG {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_dll(p):
        p.add_argument("--dll", default=DEFAULT_DLL, help="ruta a termsrv.dll")

    p = sub.add_parser("detect", help="detectar versión y soporte")
    add_dll(p)
    p.add_argument("--deep", action="store_true", help="intentar derivar los offsets")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("derive", help="derivar offsets y generar INI")
    add_dll(p)
    p.add_argument("--out", help="escribir el INI generado")
    p.add_argument("--json", action="store_true")
    p.add_argument("--force", action="store_true", help="ignorar la base de builds conocidos")
    p.set_defaults(func=cmd_derive)

    p = sub.add_parser("install", help="instalar RDP Wrapper y verificar")
    add_dll(p)
    p.add_argument("--zip", help="usar un RDPWrap-vX.zip local en vez de descargarlo")
    p.add_argument("--yes", action="store_true", help="no pedir confirmación")
    p.add_argument("--no-restart", action="store_true")
    p.add_argument("--no-harden", action="store_true")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("verify", help="verificar estado y parches")
    add_dll(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("doctor", help="diagnóstico completo con sugerencias")
    add_dll(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("rollback", help="desinstalar y restaurar el estado anterior")
    p.set_defaults(func=cmd_rollback)

    p = sub.add_parser("user", help="gestionar cuentas RDP")
    user_sub = p.add_subparsers(dest="user_command", required=True)
    create = user_sub.add_parser("create", help="crear cuenta con acceso RDP")
    create.add_argument("name")
    create.add_argument("--password", help="contraseña (por defecto aleatoria)")
    create.set_defaults(func=cmd_user)

    p = sub.add_parser("report", help="generar reporte JSON para issues")
    add_dll(p)
    p.add_argument("--out", help="archivo de salida")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("version", help="mostrar versión")
    p.set_defaults(func=cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except winutil.WinError as exc:
        bad(str(exc))
        return 2
    except KeyboardInterrupt:
        warn("interrumpido")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
