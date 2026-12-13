# Signatures used by the derivation engine

Every hook is found with a byte signature and then validated at instruction
level. If a signature stops matching, `rdpw derive` fails loudly instead of
installing a guess. This document is the map for contributors.

All offsets are **RVAs** (the unit used by the RDP Wrapper INI: `TermSrvBase + offset`).

## LocalOnly — `CEnforcementCore::GetInstanceOfTSLicense`

```
74/75 ??                     ; short conditional jump (patched to EB ??)
83 3D ?? ?? ?? ?? 02         ; cmp dword ptr [rip+d], 2
BB 05 00 07 80               ; mov ebx, 0x80070005  (E_ACCESSDENIED)
```

The patch replaces the jump opcode with `EB`, keeping the original displacement,
so the error path is skipped. Code: `jmpshort`.

## SingleUser — `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`

```
48 FF 15 ?? ?? ?? ??        ; call qword ptr [rip+d]  -> IAT VerifyVersionInfoW
0F 1F 44 00 00              ; 5-byte nop
85 C0                       ; test eax, eax
0F 84 / 74                  ; je  (rejected when the OS is not a server SKU)
```

Two encodings exist in the wild:

| Call length | Patch | Code |
|---|---|---|
| 7 bytes (`48 FF 15`) | `B8 01 00 00 00 90 90` | `mov_eax_1_nop_2` |
| 6 bytes (`FF 15`) | `B8 01 00 00 00 90` | `mov_eax_1_nop_1` |

The REX prefix matters: patching one byte late turns the sequence into
`mov rax, imm64` and crashes TermService at `termsrv.dll+0xAC685` on
`10.0.26100.10068`. The engine resolves the instruction start before patching.

## DefPolicy — `CDefPolicy::Query`

```
44 8B 8F ?? ?? ?? ??        ; mov r9d, dword ptr [rdi + disp]
45 3B C1                    ; cmp r8d, r9d
75 ??                       ; jne rel8
```

Patch (11 bytes), generated with the real displacement:

```
C7 87 <disp32> 00 01 00 00 EB
```

`EB` overwrites the `jne` opcode and the original `rel8` is kept, so the jump
lands exactly where the original branch went. Code:
`CDefPolicy_Query_r9d_rdi_jmp` when `disp == 0x638`, otherwise a generated
`rdpw_DP_XXXX` entry in `[PatchCodes]`.

## SLInit — `CSLQuery::Initialize`

The initialiser writes the `CSLQuery` singleton fields:

```
bInitialized        +0x00
bServerSku          +0x04
lMaxUserSessions    +0x08
bAppServerAllowed   +0x10
bRemoteConnAllowed  +0x1C
bMultimonAllowed    +0x20
ulMaxDebugSessions  +0x28
bFUSEnabled         +0x2C
```

The engine:

1. Collects RIP-relative global stores (`89 /r` and `C7 /r` with a RIP-relative
   ModRM) into `.data`.
2. Scores every plausible base address; a function must write at least five of
   the eight fields.
3. Takes the earliest store of the winning block and walks back to the function
   start, validating instruction alignment.
4. Emits `SLInitOffset` plus the eight `-SLInit` addresses.

RDP Wrapper replaces the function entry with a 12-byte FARJMP
(`48 B8 <addr64> 50 C3`), so the site must be a function start, not a call.

## Adding a build

Run `rdpw derive --json` and paste the result into
`rdpw/data/known_builds.json` with the exact `sha256`. Mark it `verified` only
after testing two simultaneous RDP sessions.
