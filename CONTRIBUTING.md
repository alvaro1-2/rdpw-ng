# Contributing to RDPW-NG

Thanks for helping. The project exists because Windows keeps moving the
goalposts, so the most valuable contributions are **new build reports** and
**better signatures**.

## Development setup

```powershell
git clone https://github.com/alvaro1-2/rdpw-ng
cd rdpw-ng
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e . -r requirements-dev.txt
py -m pytest -q
```

## Adding a verified build

1. Run `rdpw derive --json` on the target machine.
2. If it succeeds, test it end-to-end (`rdpw install`, two simultaneous RDP
   sessions, `rdpw verify`).
3. Add an entry to `rdpw/data/known_builds.json` with the exact `sha256`,
   offsets, codes and `-SLInit` addresses. Mark `status` as `verified` only if
   you actually tested it; otherwise `derived`.
4. Add the build to the table in `README.md` and `README.es.md`.

## When derivation fails

Open an issue with the output of:

```powershell
rdpw report --out report.json
```

Attach `report.json`. It includes the `termsrv.dll` hash and the reasoning of
the engine. If you can, also attach a `termsrv.dll` copy obtained from your own
machine — it is a Microsoft binary, so only do it if your policy allows it.

## Code layout

```
rdpw/peutil.py    PE reader + virtual image
rdpw/derive.py    signature engine (the core)
rdpw/ini.py       INI emitter
rdpw/install.py   backup, install, rollback
rdpw/verify.py    in-memory patch verification
rdpw/winutil.py   services, registry, memory, downloads
rdpw/cli.py       command line
```

## Style

- Keep the core Windows-free where possible (`derive.py` must stay testable
  without admin rights).
- Every new signature needs a validation step: never emit an offset that was
  not checked against the disassembly.
- Prefer failing loudly (`UnsupportedBuild`) over installing a guess.

## Pull requests

- One logical change per PR.
- Tests for the derivation engine when you touch signatures.
- Update `CHANGELOG.md`.
- By contributing you agree to license your work under the MIT license.
