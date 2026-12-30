# SensusProbe — Platform Notes: Volvo SPA Sensus IHU 3.2

Durable knowledge about the unit, its storage stack, SDK and driver behavior;
timeless phrasing, ISO dates where measurement date matters. Supersedes the
run narratives `field_findings_QD…QX.md` (kept as evidence, cited
`[field: QQ]`) and mines `analysis_store_dispatch_20261226` /
`analysis_thirdparty_emmc_dump_20261226`. Deep formats are pointed to, not
duplicated: `analysis_nor_bkuptbl_20261226`,
`analysis_backup_keys_format_20261226`, `analysis_swdl_frames_20261226`,
`m3_format_parity_20261226`, `handoff_32_constants`.

## 1. The unit

- Windows CE 7.0 build **2824**, oem_id 5, page 4 KiB, **4 cores**, ARMv7
  (wProcessorArchitecture 5, level 7, revision 2), RAM 2,177,282,048 B
  (~2 GiB) `[field: QD]`. OS images in `\Windows` dated **2020-01-09**;
  `HMIManager.exe` 2020-01-29 (50.5 MB).
- KData12 (`__GetUserKData(12)`) is **not a constant**: 11 capture sessions,
  11 distinct values (observed `0x0a6f02fa` .. `0x196f0222`). It is the current
  process's syshandle word (`kfuncs.h:370-378`), never a unit/build fingerprint.
  The SensusCapture 3.0 gate `== 0x00400002` is therefore effectively "am I
  NK/PID 2" — failing for ordinary apps on 3.2; **gate on GetVersionEx build
  2824 (stable across all 11 sessions) and never on KData12**. Only the `__`
  form is exported `[analysis: analysis_store_dispatch_20261226]`.
- GPU: `\Windows\DDI_RGX.dll` → **PowerVR Rogue "Hood"**, `Imagination
  Technologies`, GLES 3.0 `build 1.2.WINEC7@2829345`, EGL 1.4 build 1, vendor
  extensions `GL_REL_*` / `EGL_REL_get_spm_event` `[field: QF]`.
- Qt runtime 5.1.1 in **debug (`d`) builds** (`Qt5Cored.dll` …) under
  `\HDD3\Qt\Essential`; manifests declare `QtVersionRequirement: 511` and use
  the `Key = value` (space before `=`) form. `\HDD3\_Qt` (3.0 path) does not
  exist on 3.2 `[field: QD]`.
- Unit clock runs ≈ **PC+8 h**; files stamped 2011-01-01 are RTC defaults.
  Correlate captures by tick + `run_id`, never wall clock
  `[analysis: handoff_32_constants]`.
- PackageIDs — OEM: 0x0005 Weather, 0x0011 LocalSearch, 0x0017 Volvo Cars App. Community, as of the LIVE
  catalogs 2026-12-30 (`aaayd/SPAppstore-Repo` + `pengee/sensus-apps` spappstore.json — the ONLY
  authoritative ledger; local notes go stale, and a PSXensus 0xD6 claim collided with Fuel this way):
  0x5A Plex, 0x81 Sensus Capture, 0x82 SensusProbe, 0xB5 slint-showcase, 0xB9 Lysview, 0xC1 Homebrew,
  0xD0 Doom, 0xD1 SensNES, 0xD2 SenSNES9x, 0xD3 Weather, 0xD4 ihu-emmc-dump, 0xD5 RemoteLogger,
  0xD6 Fuel, 0xD7 PSXensus, 0xD9 Lichess, 0xDA Android Auto+, 0xDB CarPlay Full, 0xE0 VPN, 0x114 NORDumper.
  Free at that date: 0xD8, 0xDC…0xDF. Lurker notes: 0xD2 was claimed earlier by SensusAuto (delisted),
  0xD3 by an "IHU Probe" note, 0xD5 is claimed by Moonlight Overdrive's app.conf but live-held by
  RemoteLogger — that one still collides if Moonlight ever ships; settle it from the live catalog first.
- A `WatchDog` process with a `[WDT]` priority table runs on these units; any app's user-mode AV resets the IHU (§7).

### OS/SDK API surface (3.2 coredll, measured)

- Genuinely **absent**: toolhelp family (all 6 → *process/module snapshot
  enumeration is impossible in user mode*), `GetVolumeInformationW`,
  `GlobalMemoryStatusEx`, `GetSystemPowerStatus`, `SetFilePointerEx`,
  `GetFileSizeEx`, `MoveFileExW`, `WaitForSingleObjectEx`,
  `SetUnhandledExceptionFilter` (SEH containment must be compiler-level),
  public `GetUserKData`, `GetCurrentProcessId` (inline in `kfuncs.h`)
  `[field: QF]`.
- Present and working: `GetDeviceInformationByFileHandle` /
  `GetDeviceInformationByDeviceHandle` (DevMgr-by-handle maps `DSK0:` →
  `Drivers\BlockDevice\MMC1`), `GetPartitionInfo` (exists, but carries **no
  partition offsets** — MBR decode is the only layout source), `GetFileTime`,
  `GetDiskFreeSpaceExW`.
- `storeapi.dll` does not exist; the CE7 Store Manager API
  (`FindFirstStore`/`GetStoreInfo`/`FindFirstPartition`/`OpenPartition`)
  resolves from **coredll** `[field: QF]`.
- Trap: under `UNDER_CE`, `winbase.h` macro-maps `GetProcAddress` →
  `GetProcAddressW`; passing narrow names makes **every API look absent** —
  this poisoned one entire field census (QD) `[field: QD]`.

## 2. Storage stack reality

- **DSK0: = eMMC**, 13,434,880 × 512 B = 6,878,658,560 B (**6560 MiB**); CID class **G80MES** (Kioxia) per `ce_mmc_cid_hex` — a second unit reported SanDisk iNAND SEM08G, so suppliers vary per car `[field: QR/QV]`.
- **MBR-only**, 4 primaries all type 0x0B (FAT32-CHS-LBA), decoded bit-exact:
  p1 34,816+1,800,192 (`\SD`), p2 1,835,008+1,310,720 (**unnamed, never
  mounted** — unmounted by policy), p3 3,145,728+1,310,720 (`\SD2`),
  p4 4,456,448+6,291,456 (`\SD3`, ends 10,747,904). LBA 1 is not `EFI PART`;
  last four sectors all zeros → no backup GPT, no visible HPA fingerprint
  `[field: QR]`. Deterministic CRCs (8 sessions): MBR `0x36C05A77`, head16
  (8 KiB) `0xB8B53E24`, tail8 `0xC71C0011`, probe30@11,763,712 `0x443BD935`
  `[analysis: handoff_32_constants]`.
- Two areas live outside every partition: the **front gap** LBA 1..34,815
  (17 MiB vendor-protected zone — 9 of the first 16 sectors are unreadable,
  the same set every read; LBA 0 itself reads fine) and the **OS tail**
  10,747,904..13,434,879 (2,686,976 sectors, §5). Store-API
  `free_sectors = 0` — the tail is invisible as "unallocated" space.
- `twcache.dll` is registered as the `BlockDevice\MMC1` Dll in front of
  `mmc.dll` (profile `MMCDisk`, `Ioctl: 4`) and rejects the generic read path
  on `DSK0:` with `0x57` at every size (512/1024/2048/4096) — the 4Kn
  sector-size hypothesis is dead; this filter is also why 3.0-era
  SensusCapture dies in `openDisk()` on 3.2 `[field: QD/QF]`. Trap: `0x57`
  on an ioctl in CE is `ERROR_INVALID_FUNCTION` for a code the object never
  spoke — never evidence of "lockdown"
  `[analysis: analysis_store_dispatch_20261226]`.
- **DSK1:** USB stick. **DSK2:** 100,030,242,816 B **ATA HDD** hosting every
  `HDD2..HDD9` volume (`\HDD2` 69.4 GB user area — `HDD2\MAP_DATA` holds map
  data, >18 GB per update, exclude from any collection; `\HDD3` 12.9 GB Qt
  apps; `\HDD4` 8.0 GB VBF install lane B; `\HDD5-9` 2.7/1.6/2.1/1.07/2.1
  GB); `free_sectors` 4096, nothing hidden. **DSK3:** 1 GiB DMA RAM disk.
  **DSK4:** internal ATAPI **DVD drive, no media** (`READONLY|MEDIASENSE`) —
  source of its `0x32`s; auto-guarding zero-geometry/optical stores is sound.
- The HDD is **ATA-security-locked**; vendor driver `k.ata_hdd.dll` unlocks
  it at boot with a fleet-wide hardcoded password (deliberately not
  reproduced here — see the ihu-emmc-dump reference). Consequences: the HDD
  is only readable while the unit is powered; PC-side offline forensics
  needs that password; **never probe ATA drivers with unverified ioctls**.
- Held/absent prefixes: `DSK5-9`, `HDK0-3`, `MMC0-3`, `DRF0`, `DRF2-7` all
  answer `0x37` (present, held); `DSK10+` answers `0x02` `[field: QD]`.
- **NOR devices**: `DRF1:` = 12,582,912 B (12 MiB) BackupData area; geometry
  ioctls answer customer code `0x28000002`, so `SetFilePointer(FILE_END)` is
  the only size oracle; paged `ReadFile` works (device-manager device — not a
  store handle). `DRF2:` answers `0x37` at every observed moment (exclusive
  holder, factory-SWDL-bank owner suspected); `FTD1:` `0x37`. `FMD1:` is the
  driver-internal FAL interface (`fmd.h`) with no app-side read surface; its
  CreateFile failure honestly sets **LastError 0**. 3.0's 8 MiB NOR constant
  **truncates** 3.2 (keys live above 8 MiB).
- **Driver-stub file class** — `\Windows\{DRF,FMD,FTD,NStorageLib}.dll` (and
  `twcache.dll`, `mmc.dll`): `FindFirstFileW` succeeds with plausible sizes
  (61,440 / 32,768 / 45,056 / 418,304 / 40,960 / 102,400 B), `CreateFileW`
  fails `0x02`, attributes answer `0x2047`
  (READONLY|HIDDEN|SYSTEM|**DEVICE**|NOT_CONTENT_INDEXED) — launchable-device
  stubs; images exist only as mappings inside `device.exe`.
  `LoadLibraryEx(..., LOAD_LIBRARY_AS_DATAFILE)` **succeeds** — the sanctioned
  route to driver bytes `[field: QV/QW; analysis: handoff_32_constants §6]`.

## 3. The one sanctioned raw path — and the handle trap

- **The trap**: `fsdmgr` dispatches *generic file APIs* on
  `OpenStore`/`OpenPartition` handles into store-manager *verbs*
  (`storemain.cpp:83-139`): `ReadFile` → `STG_DismountStore`, `WriteFile` →
  `STG_FormatStore`, `FlushFileBuffers` → `STG_MountPartition`,
  `GetFileInformationByHandle` → `STG_CreatePartition`, `SetFilePointer` →
  `FindFirstPartition`; `SYNCHRONIZE` (held by every ordinary handle) is all
  `DismountStore` requires. The two field reboots of 2026-12-26 were
  self-inflicted dismounts, not lockdown — the store-lock teardown cascade
  explains the "async" death and the 922 ms stall
  `[analysis: analysis_store_dispatch_20261226]`.
- **Contract**: on any store/partition handle, `ReadFile`, `WriteFile`,
  `SetFilePointer(Ex)`, `FlushFileBuffers`, `GetFileInformationByHandle` are
  banned by construction. Only `DeviceIoControl` is permitted — it requires
  access 0 at kernel level, and `stgapi.cpp:669-688` explicitly marshals
  `SG_REQ` for untrusted callers: user-mode raw read is by design.
- **Primitive of record**: `DeviceIoControl(hStoreOrPartition,
  IOCTL_DISK_READ /*0x00075C08*/, &SG_REQ, …)`; `IOCTL_DISK_GETINFO`
  `0x00071C00`. `SG_REQ.sr_start` is a DWORD sector count — **disk-absolute
  LBAs**, verified on independent hardware — sidestepping the 32-bit
  `SetFilePointer` truncation that invalidates deep-LBA stream reads
  `[field: QM; analysis: analysis_store_dispatch_20261226 §4]`.
- **Measured per-driver ceiling**: the eMMC path takes at most ~4 sectors
  (2 KiB) per `IOCTL_DISK_READ` — an 8-sector request on `\\DSK0:` returned
  error 9 `ERROR_INVALID_BLOCK` while the same request on the USB stick and
  RAM disk returned valid MBRs; page alignment does not raise the ceiling.
  Capture must ladder: whole request → halve → per-sector retries → zero-fill
  + count (never abort on the protected front-gap sectors) `[field: QR; zone's
  existence CONFIRMED by QY — deterministic 1017 sectors, zone start
  LBA % 512 == 7, inside the E6 hole [0..34816) — and the capture lane's
  skip-continue-with-liveness-probe implemented in QZ]`. A full 6560 MiB dump
  at 4-sector chunks runs 15–40 min with the tile open (third-party datapoint).
- **Forbidden opcodes**: mmc.dll's CMD6 SWITCH ioctl (device type 4,
  function 0) programs EXT_CSD partitioning **one time** — never touch. ATA
  SECURITY: UNLOCK (0xF2) only, never DISABLE/ERASE; ~5 wrong tries
  hard-lock until power cycle. `twcache.dll` forwards unknown codes to the
  wrapped driver, so a benign answer proves nothing — allow-list only
  `[analysis: analysis_thirdparty_emmc_dump_20261226]`.
- Read-only private mmc.dll codes (third-party Ghidra-verified, gated on the
  `MMCDisk` profile via `IOCTL_DISK_DEVICE_INFO` 0x71800): `0x24000` →
  cached CID (40 B) + CSD (80 B); `0x3C000` → enhanced-area
  `{enabled, ENH_START_ADDR, size}` from cached EXT_CSD.

## 4. NOR BackupData

Format fully decoded in `[analysis: analysis_nor_bkuptbl_20261226]`
(`SPA+_BKUPTBL` table, sector descriptors, block addressing) and
`[analysis: analysis_backup_keys_format_20261226]` (envelope schema, PII
audit); tools `nor_table_decode.py`, `backup_keys_extract.py`.

- The `DRF1:` dump is the BKUPDATA area with its own `BKUP03` +
  `SPA+_BKUPTBL` block-table header — the table the community dumper walks.
- **No journal**: fixed-block allocator (block lists + byte checksum, no
  size field, no sequence/generation counter); rewrites are in-place
  erase-and-rewrite of the owning 64 KiB sector. Table structures are
  byte-identical across sessions; ~1% of payload blocks churn per session,
  self-identifying by head (`BKUP03`, `UI_BACKUP_DATA`, `VCPUEventV100`
  pages). Live-vs-stable classes are predictable (event log, radio installs,
  location, usage state churn; `*_SECURE_*` config envelopes hold steady).
- **66 named keys live on the media; the on-car library walk exposes only
  40** — the walk caps at `BK_BLOB_MAX 40` / `BK_MAX_AREAS 64` (areas 64/65,
  incl. `UI_ANDROIDAUTO @ 0xA80800`, missed). One raw `DRF1:` dump + decoder
  extracts everything. 29 of 66 enumerated areas are zero-skeleton (owner
  unknown).
- **No encryption at rest**: every `*_SECURE*` key measures 0.03–1.21
  bits/byte — "SECURE" is access policy inside the OEM library, not
  confidentiality. Anything extracted from a dump is plaintext.
- **Lazy-flush staleness**: the vendor library flushes cyclic keys lazily,
  so a raw dump taken *before* a key-walk disagrees with the walk on 2–5
  actively-written keys. Dump after the walk, or twice.
- **PII reality** (offsets-only audit, all 66 keys): VIN-shape 0, IMEI-shape
  0, email 0 — but **58 phone-shaped runs** (`TEL_CALLLIST` 30,
  `UI_HMI_UDATA` 22): cleartext UTF-16LE telephone numbers. Every NOR key
  dump must be treated as personal data.

## 5. eMMC tail — SWDL frame regions

Protocol proven offline in `[analysis: analysis_swdl_frames_20261226]`.

- Beyond the last MBR partition the disk holds **4 MiB-slot regions
  (SLOT = 8192 sectors) starting exactly at MBR partition end 10,747,904**;
  slot header = 12-byte LE `{sum32 over rest-of-slot, usize, fsize}` + raw
  LZ4 block at 0x0C; no magic, footer, or copies. Regions on the field unit:
  SWDL @10,747,904 (12 slots), SWDL2 @10,846,208 (12, A/B recovery-kernel
  banks), RAMIMAGE @10,944,512 (48), RAMIMAGE2 @11,337,728 (77, OTA banks);
  ~716 MiB beyond RAMIMAGE2 is unmapped by anyone.
- Trap: third-party region offsets **do not port across units** (empirical
  from one dump; OTA bank population varies per car) — the 3.0 special LBA
  11,763,712 decodes as frame-header *fail* here. Portable discovery is the
  frame-signature walk, not hardcoded LBAs.
- Trap: naive header-field plausibility checks **false-positive on junk
  slots** past RAMIMAGE2's end; use the G1–G5 gate cascade
  (`tools/swdl_frame_validate.py`).
- The wider `Diag.exe` `NANDMemoryMap` names 35 regions (NAVI, SHCORE,
  SNAPSHOT*, APPIMAGE*, RAMIMAGE[2]_A/_B, …), each A/B; the live bank is
  chosen by a **NOR/QSPI boot selector** that lives in no image file —
  Diag's table is filled at init.

## 6. Module identities & red herrings

- `flashlite4_arm.dll` (`\SD2\APL`, 3,989,504 B) is **Adobe Flash Lite 4** —
  a SWF runtime, *not* a flash/SWDL writer despite the name
  `[analysis: analysis_swdl_frames_20261226 §1]`. It holds an unexplained
  VIN-shaped pattern at offset 3,665,919 — sieve false-positive trap; the
  real SWDL frame writer is still unidentified.
- Vendor `SER_MSG.LOG` contains a literal `vin` token (a diag function name
  in `RcvInfo`, ~offset 43,784, plus a `VIN` token later) — naive VIN sieves
  trip on it; same offset deterministically across sessions `[field: QP]`.
- `wceshunt.dll` is present in `\Windows` (standard CE shell-utility
  extension) — ecosystem standard, no storage role, not a ROM oddity.
- CarPlay/AndroidAuto stack: `\SD2\APL` holds `DiPO.exe` (799 KB),
  `DipoClient.dll` (695 KB), `AndroidAuto.exe` (1.7 MB); `\Windows` holds
  `DipoSourceFilter.dll`, `DecoderFilterH264.dll`, `DTDVideoRenderer.dll`
  `[field: QD]`.
- Driver images (`DRF/FMD/FTD/NStorageLib`) are stub-class files (§2), and
  toolhelp + `GetVolumeInformationW` are genuinely absent (§1) — the obvious
  enumeration APIs are exactly the ones that don't work; runtime-resolve-only
  is the operating mode.
- `OTAMANAGER` registers every tile (`swName[...] id[0x...]` in the SER log) — independent install witness.

## 7. Unit behavior survival guide

- **Sleep/resume**: after an IHU sleep/resume episode, NOR/BackupData access
  runs ~4× slower for a while — a "hung tool" is usually queuing behind
  resume housekeeping, not crashed. Budget timeouts; a tile closed by power
  off ends orderly (`Exiting`) `[field: QX]`.
- **Tile update protocol**: uninstall the running tile **before** installing
  the new VBF — the live exe image is section-locked and the installer
  surfaces the failed overwrite as generic "data could not be read".
  Cold-boot is the fallback. VBF lane: one VBF at the root of a FAT32
  volume; copy → flush → re-insert → re-hash.
- **Stick FAT tears**: hard reboots with a stick inserted damage its FAT
  (garbage fragments mid-log); run `chkdsk` PC-side before reusing
  `[field: QK]`.
- **Crash forensics**: the `\HDD6` event ring names slots
  `<seq3>_<YYYYMMDDHHMMSS>_<trigger>`; `_R` (reset) slots carry the
  crash-adjacent set (`Exception.log`, `HL.TXT`, `ERROR.LOG`, `QT.TXT`,
  `QT_EXPT.TXT`, `SER_MSG.LOG`, `SW.LOG`, `IHUInfo.txt`). The app AV → reset
  cycle is normal platform behavior and `HL.TXT` names the faulting process
  — but a **kernel-level death leaves no app dump at all**; a per-line
  flushed external log is the only forensic channel for it. The ring rotates
  fast — prioritize and grab `_R` slots early `[field: QN/QO]`.
- Storage-stack misuse lights up `[ATAHDD] ASSERT(0)` storms from the kernel
  storage driver within the same minute — a distress signal next to the
  watchdog context in the exported logs `[field: QO]`.
- `\Windows\DumpFiles` yields nothing and `HKLM\System\ErrorReporting\DumpSettings` is absent — no PC-style crash dump pipeline exists on this unit `[field: QM]`.
- A store-manager **level-0 metadata walk is safe** (~133 ms); enumeration
  itself never killed anything — the escalations that did were the handle
  trap of §3 `[field: QJ]`.
- **File-open discipline (CE)**: `FILE_ATTRIBUTE_NORMAL` is valid only alone;
  older CE FSDs (incl. the vendor logging volume) answer unimplemented
  parameters — observed offenders `FILE_FLAG_SEQUENTIAL_SCAN` and
  `FILE_SHARE_DELETE` — with `0x57 ERROR_INVALID_PARAMETER`, while listing
  the same paths works. The minimal signature that works everywhere:
  `GENERIC_READ`, `READ|WRITE` share, `OPEN_EXISTING`,
  `FILE_ATTRIBUTE_NORMAL` alone `[field: QM/QN/QO]`.
- Vendor logs are **PII-dense**: `_R`/exception windows embed Bluetooth
  message records with live phone numbers and contact text — capture
  directories containing them stay gitignored, docs stay sanitized
  `[field: QO]`.

## 8. Community / corpus map

- `SensusCapture-RE/ANALYSIS.md` — the 3.0 constants baseline every 3.2 gate was compared against (gate-table format).
- **sensus-capture** (sls13n) — MIT capture/restore output formats; byte spec
  + deviation list `[analysis: m3_format_parity_20261226]`, validator
  `tools/m3_parity_check.py`. Its fail-closed identity-constant philosophy
  carries to 3.2 in `[analysis: handoff_32_constants §5]`.
- **ihu-emmc-dump** (elliotnash) — MIT whole-DSK0 dumper (1 GiB parts + CRC
  sidecars) + host carve tools; source of the 4-sector ceiling, the NAND_MAP
  region table, the mmc.dll/ATA ioctl hazard list, and the ATA unlock
  *reference*. Policy: external input — cite, never absorb; never vendor
  Volvo-derived images; the fleet password stays a reference.
- **sasdallas Sensus SDK / NORDumper** (PackageID 0x114) — the mangled-name
  dumper pattern: 12 mangled C++ exports of `NStorageLib`
  (`NBackupHandlerProxy::Instance → area mgrs 0..63 → OpenKey/GetKeySize/
  Seek/Read`) plus the `DRF1/DRF2` + `FILE_END` raw lane; def files = the
  offline-RE base for NStorageLib; documents the Unicode-only
  `GetProcAddressW` trap (§1).
- **aoihu `research-ihu-log-export.md`** — event-ring semantics,
  `HL.TXT`/`Exception.log` crash-report format, WatchDog `[WDT]`, the HDD6
  logging volume, `HDD2\MAP_DATA`.
- Data policy across all of it: captures, raw disk/NOR blobs and vendor logs
  are stick-private, never committed; only sanitized analyses live in `docs/`.
