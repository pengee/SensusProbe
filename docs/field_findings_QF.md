# Field findings — SensusProbe QF on the Volvo IHU 3.2 (run 20261225-225022)

Capture: `capture/sensusprobe-20261225-225022-QF/` — 3/3 verified, `run_summary: steps_total 10,
exception_steps 0`, JSON strictly valid (both files parse), clean `Exiting` in the run log,
auto-refresh confirmed (DID:drawn ~400 ms cadence during scan). The whole probe: ~3.4 s.

**Install finding (blocks every future flash):** update-over-existing-install FAILED
("data could not be read") while the previous SensusProbe had ever been *launched* — the
exe image in `\HDD3\Qt\0x00000082\app\` is locked (live/section-mapped), and the installer
surfaces the failed overwrite as a generic media error. Proven by control: byte-identical
QD exe as QG failed too; **uninstalling the app on the IHU made QF install immediately.**
→ New runbook rule: **uninstall the tile first, then install the update** (cold-boot as
fallback). QH (slot 0x83) exists as a no-overwrite fallback lane but was not needed.

## E-gates answered by QF (replaces the artifact-laden QD census)

| Gate | Result | Meaning |
|---|---|---|
| E1 `__GetUserKData` | **resolved + readable: value 0x17ed01fa** (offset as coded `getuserkdata_12`) | API present by NAME on 3.2. SF's gate constant is `GetUserKData(12)==0x400002` → **fails on 3.2** (as designed — that is SF's own bail-out). Calibration note: public `GetUserKData(index)` vs raw `__GetUserKData(byte-offset)` semantics may differ — M2 must match SF's exact call before trusting the comparison |
| E1b `GetUserKData` (public) | **absent** | only the `__` form is exported |
| E2 open DSK0 | share_rw OK | unchanged from QD |
| E3 disk ioctls on DSK0 | all `0x57` | unchanged (filter rejects) |
| E4 raw ReadFile DSK0 | **512/1024/2048/4096 ALL `0x57`** — 4Kn hypothesis **DEAD** | not a sector-size problem; the twcache filter refuses the READ path itself at every size |
| N2 vendor `0x226404` | `0x57` | SF fallback path also dead |
| N1 `\UH*` volumes | works (export target) | — |
| N3 DevMgr-by-handle | **resolved + WORKS**: returns `DSK0: → Drivers\BlockDevice\MMC1`, `$device\DSK0` | new M2 building block |
| G1 live GL strings | **works** | see below |
| toolhelp family | **TRULY ABSENT** (all 6) | procs/module-snapshot enumeration is *impossible* on 3.2 coredll — genuine 3.0→3.2 delta; explains why `processes`/`modules_own` stay `api_absent` |
| `GetVolumeInformationW` | **TRULY ABSENT** | another genuine removal |
| `GetCurrentProcessId` as export | **absent** | retro-validates the kfuncs finding: it was only ever an inline |

## Full census (measured, this time real)

resolved (6): `GetDeviceInformationByFileHandle`, `GetDeviceInformationByDeviceHandle`,
`GetPartitionInfo`, `GetFileTime`, `GetDiskFreeSpaceExW`, `__GetUserKData`
absent (16): `GlobalMemoryStatusEx`, `GetSystemPowerStatus`, `SetFilePointerEx`,
`GetFileSizeEx`, `MoveFileExW`, `WaitForSingleObjectEx`, `GetVolumeInformationW`, toolhelp×6,
`SetUnhandledExceptionFilter`, `GetUserKData`, `GetCurrentProcessId`

Notes: `SetUnhandledExceptionFilter` absent = expected CE behavior (our SEH containment is
compiler-level, unaffected). `GetPartitionInfo` **resolved** — unused so far, prime M2 candidate.

## Graphics (G-gates)

- `gl_vendor: Imagination Technologies`
- `gl_renderer: PowerVR Rogue Hood`
- `gl_version: OpenGL ES 3.0 build 1.2.WINEC7@2829345` (Volvo/Renesas WEC7 build)
- `egl_version: 1.4 build 1`, extensions incl. `EGL_REL_get_spm_event`, `GL_REL_*` (REL = vendor extension family)

## Raw-access status → M2 decision inputs

Every user-mode raw path measured so far is closed on DSK0 (open OK, read/ioctl dead) and
DSK1/DSK2 (open OK, everything NOT_SUPPORTED `0x32`), DRF1 (custom `0x28000002`).
mapping_survey still finds nothing readable. The twcache.dll block filter (registered as
`BlockDevice\MMC1.Dll`, `Ioctl: 4`) is the gatekeeper. Remaining untried user-mode angles
(next probe round; safe vs. consent-required):

1. **SAFE** `GetPartitionInfo(h)` on DSK0/DSK2 handles and on volume roots (`\HDD2\` etc.) — resolved API.
2. **SAFE** partition-indexed opens: `DSK0:1:` style / `$device\DSK0` paths.
3. **SAFE** open flags sweep: `FILE_FLAG_NO_BUFFERING` (± `SEQUENTIAL`), `FILE_READ_ATTRIBUTES` combos.
4. **SAFE** `IOCTL_DISK_UPDATE_GEOMETRY`-free info ioctls family + `IOCTL_STORAGE_*` sweep (read-only classes).
5. **CONSENT** `GENERIC_READ|GENERIC_WRITE` open (never issuing writes) — some CE storage drivers service reads only on write-capable opens; small behavioral risk (driver may flush/remount). **Requires user OK.**
6. **CONSENT** `0x226404` variant sweep (4096-byte struct, alternate count semantics). **Requires user OK.**

If 1–4 all fail and consent is withheld, M2 pivots: file-level access to mounted volumes
(which works fine), or the driver-stack package route (heavier, separate risk review).

## Addendum (same day) - what QI actually ships

User approved **safe + consented** scope, with a product constraint noted: **map data
(>18 GB per update) must be excluded from future collection** (M1.5 skip-list).
Beyond the list above, QI adds the big one discovered while implementing: the **CE7 Store
Manager API** (`storemgr.h`: FindFirstStore/GetStoreInfo/FindFirstPartition/OpenPartition)
- resolved at runtime from coredll/storeapi.dll in a dedicated UNICODE TU (`src/store.c`).
It is the storage manager's own user-mode interface (above the twcache filter): store sizes
+ sector size that every ioctl refused, full partition table incl. hidden partitions, and
`OpenPartition` raw handles (read-only trials: head crc, 16-sector head blob, tail/GPT-backup).
Consented items (write-capable open, vendor-shape variants) included per approval; the code
never issues a write or a mutating ioctl anywhere (contract in store.c header).
