# Security policy

## What this tool does to your system

RDPW-NG requires administrator rights because it:

1. Installs the official RDP Wrapper package and registers `rdpwrap.dll` as the
   `ServiceDll` of `TermService`.
2. Writes an INI file with byte patches for the exact `termsrv.dll` on disk.
3. Restarts `TermService` so the wrapper loads and patches the module in memory.
4. Reads TermService memory (read-only) to verify the patches.

Backups of the original `ServiceDll` and INI are stored in
`C:\ProgramData\RDPW-NG\backup\<timestamp>\`. `rdpw rollback` restores them.

## Supply chain

- The RDP Wrapper release is downloaded from the official GitHub release and its
  SHA-256 is pinned in `rdpw/winutil.py`.
- No telemetry, no network services, no auto-update.
- The only outbound request is the RDP Wrapper download (and it can be skipped
  with `--zip`).

## Reporting a vulnerability

Open a private security advisory on GitHub or email the maintainers listed in
the repository profile. Do not publish working exploits for other users'
machines.

Please include:

- Windows build and `termsrv.dll` SHA-256.
- The output of `rdpw report` **after reviewing it** (it contains hostnames and
  IP configuration; remove anything you consider private).

## Known limitations

- The tool patches undocumented internals; Microsoft may change them at any
  time. Never assume it will survive an update.
- The wrapper DLL is a third-party binary. Review the upstream project before
  trusting it in a production environment.
- Multi-user RDP on Windows client editions is a licensing matter, not only a
  technical one.

## Supported versions

Latest release only. Security fixes are shipped as patch releases.
