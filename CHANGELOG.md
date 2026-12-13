# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-13

### Added

- Offset derivation engine for `termsrv.dll`:
  - `LocalOnly` signature (`cmp [rip+d],2` + `0x80070005`) with REX-aware
    instruction boundaries.
  - `SingleUser` detection through the `VerifyVersionInfoW` IAT call, including
    the 6-byte and 7-byte `call` variants.
  - `DefPolicy` signature with dynamic `[rdi+disp]` and generated patch bytes.
  - `CSLQuery::Initialize` discovery through global stores and function-start
    alignment, plus the eight `CSLQuery` field addresses.
- Known-build database (`rdpw/data/known_builds.json`) checked before deriving.
- INI emitter with `[PatchCodes]`, `[SLInit]`, build section and `-SLInit` block.
- Installer with backup, RDP Wrapper download (pinned SHA-256), memory
  verification and automatic rollback.
- CLI: `detect`, `derive`, `install`, `verify`, `doctor`, `user create`,
  `rollback`, `report`, `version`.
- Hardening: enables RDP, creates a LAN-scoped firewall rule, warns about NLA
  and Public network profiles.
- GitHub Actions: CI on Windows, release workflow producing `rdpw.exe`.
- Verified build `10.0.26100.10068` (Windows 11 26H2) with three simultaneous
  sessions in production.
