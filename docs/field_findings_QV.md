# Field findings - QV run (capture sensusprobe-20261226-230054-QV)

Run: vQV confirmed (tile + header), one open, export 51/51 files, 17,184,489 B,
`deaths=0`, no crash rings, no shadow-loss (shadow lines present to the end).
Stick cfg (4 lines, first time fully parsed in field): `rd=DSK0_`,
`probe=tailscan`, `nor=1`, `grab=` x6. Loader fix proven: `cfg: probe=tailscan`
is the new M1 echo line; `nor: lanes start (consent gate open)` proves the
consent gate opened without the NorStep exemption ever being needed.

## 1. NOR lanes - first successful harvest of the Melco backup subsystem

**Lane A (raw devices)**
- `DRF1:` opened; FILE_END sizing answered exactly 12,582,912 B (12 MiB) and
  the dump completed `bad=0`, crc `0x7b2492af`, exported `nor_drf1.bin`.
- Head 44 B decodes: `BKUP03` magic + ff-fill + fields (`0x100000`, `0x40`,
  `0x01`) + **`SPA+_BKUPTBL\0`** - DRF1: is the BKUPDATA.BIN area with its own
  block-table header. This is the same table the community dumper walks; we now
  have OUR unit's copy verbatim (stick-only blob).
- `DRF2:` -> `0x37 ERROR_SHARING_VIOLATION` as predicted twice before: an
  exclusive holder exists at all times we observed. The raw NOR lane is a
  locked door on this unit; the key-walk is the working path.
- `FMD1:` -> CreateFile FAIL with LastError 0 (driver fails without setting
  it); `FTD1:` -> `0x37`. Consistent with fmd.h (driver-internal FAL). QW adds
  `SetLastError(0)` pre-open so "0" is always honest, never stale.

**Lane B (BackupData key-walk)**
- `NStorageLib.dll` resolved via BARE name (`ce_nor_bk_lib0=ok`) although
  `\Windows\NStorageLib.dll` opens as ERROR_FILE_NOT_FOUND - QW echoes
  `GetModuleFileNameW` as `ce_nor_bk_lib_path` so the next `grab=` can target
  the real directory.
- All 12 allowlisted symbols resolved (`ce_nor_bk_symbols=ok`); proxy ok;
  **64 areas** configured (id==index for all 0..63, slots 7..255).
- 40 keys read OK (0 failed, 0 over-budget), total 2,344,960 B:
  area0 VCPUEventLog_000, area2 UI_Diag_000, area4 TEL_MSG_SET,
  area5 UI_COM_SECURE_USERDATA / UI_COM_SECURE_SYSTEMDATA, area7
  TEL_SCALL_DIAG_PARAM, area8/9 UI_HMI_UDATA / UI_HMI, area10 UI_HMI_SECURE,
  area11 UI_HMI_LOCAL_CONFIG, area12 RadioSirius, area13 UI_BT_SECURE,
  area14 TEL_CALLLIST, area15 TEL_SystemParam/TEL_SCALL_PARAM/TEL_ECALL_PARAM,
  area16-18 UI_Radio/RadioDB1/RadioDB2, area20 ADB_SYS, area21 UI_HMI_CPM,
  area22 x12 (UI_NAVI_SECURE RTG_DAT RTG_RERT RTP_RCD RTP_RWI TDM_MEM LOC_DAT
  PDM_DAT LOC_DAT2 REM_AREA LDM_DAT HWM_DAT), area23 MAPUPDATE_DAT,
  area24-26 UI_TV TVDB1 TVDB2, area27 UI_DTS_PARAM, area28 RadioUDCtrl,
  area29 AVP_ResumeInfo.
- Key heads reveal the per-key envelope: ASCII magic `UI_BACKUP_DATA`,
  `VCPUEventV100`, UTF-16 store paths (`S.M.S.M./M.M.S`-style) - to be
  dissected offline from the stick blobs. PII posture: every `_head` field
  passed the VIN sieve (0 flags on scan); blobs themselves are stick-private
  (`nor_bak_*`/`nor_drf1` NEVER commit - same class as raw eMMC blobs).
- **Defect found here (fixed in QW): `bk_san` never wrote the string NUL**
  before sp_cat-appending `.bin` -> names carried stale-stack tails and the
  first 3 keys (cold stack) produced invalid paths -> `blob_written=fail` for
  areas 0/2/4 (their size/crc/head ARE captured; bytes recoverable next run).
  QW: one-line fix; capture-verified invariant: 40 `blob_written=ok` + clean
  `nor_bak_aNN_<KEY>.bin` names.

**Lane C**: open-records above (no ioctl ever attempted).

## 2. cfggrab - BuiltIn driver files are NOT openable files

`\Windows\DRF.dll|FMD.dll|FTD.dll|NStorageLib.dll`: FindFirstFileW SUCCEEDS
(sizes 61,440/32,768/45,056/418,304; dates ~2010-2011) but CreateFileW ->
`0x02`, and GetFileAttributes answers `0x2047` (READONLY|HIDDEN|SYSTEM|
DEVICE|NOT_CONTENT_INDEXED). These directory entries are launchable-device
stubs (registry: Drivers\BuiltIn\{DRF,FMD,FTD}, Prefix set; Active slot 07 =
DRF1:, 26 = FMD1:) - the bytes live only as mappings inside device.exe.
Offline-RE options for a later version: module-image read of device.exe via
Toolhelp+ReadProcessMemory (new risk class - needs its own consent gate) or
community-sourced copies. `flashlite4_arm.dll` (\SD2\APL) is a REAL file:
copied but truncated at the 2 MiB cap -> QW raises FG_FILE_CAP 4 MiB /
FG_TOTAL_CAP 8 MiB; the MZ header confirms PE.

## 3. tailscan (probe=) - OUR unit's third-party-style frame runs

328 slots tested (8192-sector stride across the MBR-derived tail), **7
plausible runs** kept as `ce_scan0..6`: starts 10,747,904 / 10,846,208 /
10,944,512 / 11,337,728 / 11,804,672 / 11,829,248 / 11,927,552 with
fsize ~0x3FF4F9 (4 MiB-class) and separate usize fields - the same shape the
third-party eMMC dump's SWDL frame table uses. These 7 regions are the
extraction targets for the M2 hand-off (read 4 KiB header blobs per run via
cfg probe=<LBA list> next trip if needed).

## 4. Regression set (all green)

Raw blob invariants 6th pass: head16 `b8b53e24`, tail8 `c71c0011`,
probe30 `443bd935` (QT/QR-baseline identical). `ce_mmc_cid_hex` captured on
DSK0 (G80MES). PII gate: `blocked_pii@43784` (same deterministic SER_MSG hit
as QT/QO). Ladder: level=2 deaths=0; fast-forward semantics unchanged.
g_files: 51/51 exported, no registry overflow (BK_BLOB_MAX 40 + caps math
holds).

## 5. Carry-forward

- QW must reproduce: 40 `blob_written=ok`, 43-key area coverage stable,
  `nor_drf1.bin` crc identical (determinism pass #1 for NOR).
- After QW: analyze `nor_drf1.bin` (BKUPTBL entries -> region table) +
  `nor_bak_a05_UI_COM_SECURE_SYSTEMDATA` (has "UI_BACKUP_DATA" + UTF-16
  "InternetCo..." payload fragments) offline -> M2 hand-off doc.
- Backlog candidates (not yet consented): cross-process module-image read for
  DRF/FMD/FTD bytes; NorStep crash-ring naming in dump analysis.
