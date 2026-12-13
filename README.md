# RDPW-NG

**Multi-session Remote Desktop for Windows 10/11 — the day the build ships, not weeks later.**

[![CI](https://github.com/alvaro1-2/rdpw-ng/actions/workflows/ci.yml/badge.svg)](https://github.com/alvaro1-2/rdpw-ng/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/alvaro1-2/rdpw-ng)](https://github.com/alvaro1-2/rdpw-ng/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**[⬇ Download rdpw.exe](https://github.com/alvaro1-2/rdpw-ng/releases/latest)**

RDP Wrapper needs a hand-written INI section for every `termsrv.dll` build. When
Windows updates, the section stops matching and multi-session RDP silently dies
(every payload is an offset into a private Microsoft binary).

RDPW-NG replaces the waiting with a **derivation engine**: it disassembles the
`termsrv.dll` that is actually installed, locates the four hook sites and the
`CSLQuery` fields, **validates** every patch, installs the wrapper, and proves in
memory that the patches really landed. If anything fails, it rolls back.

```
$ rdpw detect
$ rdpw install
$ rdpw verify
```

## Features

- **Automatic support for new builds** — signature-based Capstone analysis of
  `termsrv.dll`; no INI update required.
- **Verified, not assumed** — every patch is checked against the expected bytes
  in the live TermService process after installation.
- **Automatic rollback** — the original `ServiceDll` and INI are backed up first.
- **Safe by default** — refuses to install when a hook cannot be located with
  confidence; NLA and network-profile warnings; LAN-scoped firewall rule.
- **One command per job** — `detect`, `derive`, `install`, `verify`, `doctor`,
  `user create`, `rollback`, `report`.
- **Small** — Python standard library plus `capstone` and `pefile`.
- **Portable** — a single `rdpw.exe` is produced by the release workflow.

## How it works

RDP Wrapper (`rdpwrap.dll`) hooks four places in `termsrv.dll`:

| Hook | Purpose |
|---|---|
| `LocalOnly` | keeps the local console session alive while RDP sessions run |
| `SingleUser` | neutralises the "is this a server SKU?" check (`VerifyVersionInfoW`) |
| `DefPolicy` | returns permissive default policies |
| `SLInit` | replaces `CSLQuery::Initialize` and forces the session limits |

RDPW-NG finds those sites with byte signatures plus instruction-level
validation, and derives the eight `CSLQuery` field addresses from the global
stores of the initialiser. Known-good builds are pinned in
`rdpw/data/known_builds.json` and used before falling back to derivation.

## Install

### From a release (recommended)

Download `rdpw.exe` from the latest release and run it from an **elevated**
PowerShell:

```powershell
.\rdpw.exe detect
.\rdpw.exe install
```

### From source

```powershell
py -m pip install -e .
rdpw detect
rdpw install
```

Requires Windows 10/11 x64 and Python 3.10+.

## Usage

```powershell
rdpw detect                 # version, hash, known/derivable
rdpw derive --out rdpwrap.ini
rdpw install --yes          # backup -> install -> verify -> harden
rdpw verify                 # read-only health check
rdpw doctor                 # full diagnosis + suggestions
rdpw user create Usuario2   # account with a random password
rdpw rollback               # remove the wrapper, restore the ServiceDll
rdpw report --out report.json
```

`rdpw install` downloads the official RDP Wrapper package and verifies its
SHA-256. Use `--zip path\to\RDPWrap-v1.6.2.zip` for offline installs.

## Supported builds

The engine derives any x64 build whose patterns still match. Verified entries:

| Build | Status |
|---|---|
| `10.0.26100.10068` (Windows 11 26H2) | verified live: 3 simultaneous sessions |
| `10.0.26100.9949` | verified by disassembly |

If your build is not listed, `rdpw derive` will attempt it. When it fails,
please open an issue with the output of `rdpw report`.

## Safety and licensing

RDPW-NG patches **undocumented internals** of Windows and loads a third-party
DLL into `TermService`. It is provided as-is, without warranty, for laboratory
and personal use.

- Enabling concurrent RDP sessions on a Windows **client** edition is not
  licensed by Microsoft. Commercial use requires Windows Server + RDS CALs.
- Never expose port 3389 to the Internet. Use a VPN or Tailscale.
- Windows updates replace `termsrv.dll`; run `rdpw verify` after updates.

RDP Wrapper is (c) Stas'M Corp., Apache-2.0. This project is not affiliated with
Microsoft or with the RDP Wrapper authors.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most useful contribution is a
`rdpw report` from a build that the engine cannot derive.

## License

MIT — see [LICENSE](LICENSE). Third-party components and disclaimer: [NOTICE](NOTICE).
