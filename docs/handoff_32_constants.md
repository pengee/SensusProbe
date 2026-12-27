# M2 hand-off — IHU 3.2 storage constants ("here are your constants")

> **2026-12-27: content complete.** Format mirrors `SensusCapture-RE/ANALYSIS.md`;
> every constant cites its capture. Intended audience: sls13n (sensus-capture)
> and the SDK-fork dumper author. Nothing here needs the car — all values derive
> from the verified exports under `capture/` (final:
> `sensusprobe-20261227-003726-QX`). Remaining open items are community-facing
> questions, listed in §9.

## TL;DR

IHU 3.2 is readable from user mode with *zero* special privileges — but none of
3.0's fail-closed gate constants transfer. The 3.2 block stack is **MBR-only**,
`DSK0:` resolves behind the same `twcache.dll/mmc.dll` names yet answers `0x57`
to every generic read; the ONLY working user-mode raw path is
`DeviceIoControl(hStore, IOCTL_DISK_READ, SG_REQ)` on a store handle. NOR is no
longer a `0xCEB10000` VA window: it is a **12 MiB device (`DRF1:`) readable only
via `FILE_END`-paged `ReadFile`**, and `DRF2:` is permanently held (`0x37`).
The eMMC tail beyond the MBR partitions holds four 4 MiB-slot LZ4 image regions
(SWDL/SWDL2/RAMIMAGE/RAMIMAGE2) whose protocol we have now proven offline
(`docs/analysis_swdl_frames_20261226.md`). NOR BackupData keys read via
`NStorageLib` are **plaintext at rest** — offline extraction from a raw NOR dump
is feasible (details `[A][B]`).

## 1. Read primitives that WORK on 3.2 (field-proven, 8 sessions)

| Primitive | Shape | Evidence |
|---|---|---|
| eMMC raw read | `CreateFileW("\\DSK0:")` at store level then `DeviceIoControl IOCTL_DISK_READ` with scatter/gather `{nSectors, sector# → buffer}`; sizes ladder down 4 KiB→512 B (`sg_read_ladder`) | every run `raw_pass_done`; blobs `DSK0__head16.bin` (8 KiB), `DSK0__tail8.bin`, `DSK0_*_prb.bin` stable-CRC across 8 sessions |
| NOR raw read | `CreateFileW("\\DRF1:")` + **`SetFilePointer(FILE_END)` probe** then paged `ReadFile` — geometry ioctls answer `0x28000002`, do NOT trust them; size = 12,582,912 B exactly | `nor_drf1.bin` 3 sessions, `ce_nor_drf1_size = 12582912` |
| NOR keys (structured) | `NStorageLib.dll` `NBackupHandlerProxy::Instance → GetAreaMgr(0..63) → GetMaxKeyNum/GetKeyInfo` + `NBackupData OpenKey/GetKeySize/Seek/Read` (same mangled names as NORDumper) | 40/40 keys, 2,344,960 B, `failed=0` |
| BANNED by construction | ANY generic file API (`ReadFile/SetFilePointer/FlushFileBuffers/...`) on an `OpenStore`/`OpenPartition` handle — fsdmgr dispatches those into `DismountStore/FormatStore/...` (`storemain.cpp:83-139`); this caused OUR reboots, not any lockdown | `docs/analysis_store_dispatch_20261226.md` |

## 2. Gate table — every 3.0 constant, answered for 3.2

### NOR gates (nor-reader.dll)

| # | 3.0 constant | 3.2 equivalent | class |
|---|---|---|---|
| N1 | `GetUserKData(12) == 0x400002` | **not gate-able on 3.2**: reads 11 distinct values across 11 sessions (`0x0a6f02fa`..`0x196f0222`) — it is the per-process syshandle word (`kfuncs.h:370-378`), not the build word. Stable identity replacement: GetVersionEx build **2824** | measured ×11 |
| N2 | `GetModuleHandleW("DRF.dll")` | `DRF.dll` present `\Windows` 61,440 B 2020-01-09; **stub-class file** (`CreateFile` 0x02, DEVICE attr) but `LOAD_LIBRARY_AS_DATAFILE` succeeds — loader can open what apps can't | measured |
| N3 | identity `DRF1:` / `Drivers\BuiltIn\DRF` | `DRF1:` exists and READS; `DRF2:` open fails `0x37` (ERROR_SHARING) permanently — holder never releases (factory SWDL bank owner candidate); `FTD1:` also `0x37`, `FMD1:` opens (honest `LastError 0`) | measured 3/3 sessions |
| N4 | FNV-1a of `DRF_Read` first 64 B | **Not obtainable at file level** (driver images = device stubs). Replacement identity: path + size + timestamp above, or loader-as-datafile image read (open class, see §6) | doctrine change |
| N5 | config `{0x800000, 128, 0xCEB10000}` | n/a — 3.2 NOR has **no user-mode VA window**: dense VirtualQuery survey of 0xCEB00000+ finds nothing mapped (`mapping_survey.survey_dense_ceb = 0`) | measured |
| N6 | mapping base/size | replaced by device model: `DRF1:` = 12 MiB (was 8 MiB @3.0) | measured |
| N7 | 8 MiB cap / 64 KiB reads | device reads paged; geometry ioctls fail `0x28000002` — `FILE_END` seek is the size oracle | measured |

### eMMC gates (emmc-reader.dll)

| # | 3.0 constant | 3.2 equivalent | class |
|---|---|---|---|
| E1 | `0x400002` | same as N1 — varies per run; gate on build 2824 instead | measured ×11 |
| E2 | `twcache.dll` + `mmc.dll` loaded | both present `\Windows`: twcache 40,960 B, mmc 102,400 B (2020-01-09 timestamps, all DATAFILE-loadable) | measured |
| E3 | pinned `DSK_IOControl` VAs `0xEF185AC8`/`0xEECDA6D4` | **n/a on 3.2** — cross-process module snapshot restricted, images stub-classified; drop VA pinning, use §1 primitives | doctrine change |
| E4 | code/struct FNV hashes | same as N4 — not reachable at file level | doctrine change |
| E5 | identity `DSK0:` / `Drivers\BlockDevice\MMC1` | **IDENTICAL on 3.2**: `DSK0:` opens, DevMgr-by-handle resolves to `BlockDevice\MMC1` — SF's failure was `openDisk` open-flags + the 0x57 read filter downstream, NOT device naming | measured (`QF` api census + DevMgr probe) |
| E6 | geometry `6,928,990,208 B`, MBR CRC `DEDD244A`, special LBAs `0/6/16393/34816/11763712` | **`13,434,880 × 512 = 6,878,658,560 B` (6560 MiB)**; MBR sig valid `0xAA55`, **3.2 MBR CRC32 = `36C05A77`** (bytes 0..512, comparable algorithm); MBR-only (no GPT at LBA1 — `ce_gpt_lba1 fail`); 4 partitions: p0 `SD` 1,800,192 s, p1 (no name) 1,310,720 s, p2 `SD2` 1,310,720 s, p3 `SD3` 6,291,456 s; holes: [0..34816) and **[10747904..13434880)** = 2,686,976 s tail; `11763712` is NOT special on 3.2 (stable bytes `443bd935`, but frame header decode FAILS) | measured |

## 3. eMMC tail — SWDL frame regions (protocol PROVEN offline)

Grid: 4 MiB slots (8192 sectors), stride starts **exactly at MBR partition end**
(`10747904`). Slot header: `sum32` (LE-u32 additive word sum over
`slot[0x04:0x400000]`), `usize` (LZ4 decoded size), `fsize` (header + raw LZ4
block at `0x0C`); no magic/footer/copies. Regions (this unit):

| region | start LBA | slots | content |
|---|---|---|---|
| SWDL | 10747904 | 12 | SWDL kernel images (WinCE ROM, LZ4 ~1.89×) |
| SWDL2 | 10846208 | 12 | same-build A/B banks (15/17258 B stamp delta) |
| RAMIMAGE | 10944512 | 48 | OS ROM images |
| RAMIMAGE2 | 11337728 | 77 | OS ROM images (frames 4/5/6 of our old tailscan = junk slots past its end — naive field checks false-positive there; use the G1–G5 gate cascade in `tools/swdl_frame_validate.py`) |

Open (needs one full-slot read — M3 captures this for free): final `sum32`
range proof; padding policy past `fsize`; writer module unidentified
(candidates: SWDL kernel itself, QSPI bootloader — `nor_drf1.bin` unmined, or
PC-side download path). Full detail: `docs/analysis_swdl_frames_20261226.md`.

## 4. NOR layout — `nor_drf1.bin` (12 MiB) — TABLE FULLY DECODED

Full format: `docs/analysis_nor_bkuptbl_20261226.md`; tool:
`tools/nor_table_decode.py <nor_drf1.bin> [--verify inventory.json]`.
Verified: 0 structure violations ×3 sessions, geometry == car's
`GetMaxKeyNum()` 64/64, 37/40 keys name+size+CRC-exact from the table
(3 misses = capture-order live drift on actively-written keys), anchors
`TEL_SystemParam@0x1F0400`, `UI_HMI@0x151000`, `UI_COM_SECURE_SYSTEMDATA@0x105000`
predicted exactly. Summary:

- **Sector descriptor**: 32 B at `sector_base + 0xFFE0` — sector index, area
  id, sectors-in-area, block size, `"Flash\0"`, additive checksum @0x1E
  (`-(sum[0x00..0x1D]) & 0xFF`), marker `0xC0`. Authority for area identity.
- **Area header** at area base: `BKUP03` magic (37 areas on media), block
  size + `nblk=66`, `SPA+_BKUPTBL` tag @0x1A, geometry self-check u16
  `((0x7E+bs/0x100)<<8)|(0x70+nblk)` 37/37; constants `+0x18=1 +0x40=4
  +0x44=1 +0x72="TP" +0x74=0xCCCEE705`.
- **Key table** rows at `area_base + 0x80 + slot*0x80`: `name[32]` + u8
  **block list** + `sum(blocks)&0xFF`. No size field (proven absence —
  logical size comes from the blob's own header, see `[B]`).
- **Block addressing (the crux)**: block numbers index USABLE blocks only —
  `base + p*bs` for `p = 1..nblk-1`, **skipping the last `bs`-block of each
  64 KiB sector** (the descriptor block). Naive linear addressing gives 24/40;
  the rule gives 37/40.
- **Keys are plaintext and FRAGMENTED** across their block lists (that's why
  naive whole-blob byte search misses large keys). **No journal**: writes are
  in-place erase-and-rewrite of the owning 64 KiB sector — all 66 rows, 37
  headers and 170 descriptors byte-identical across 3 sessions; unclaimed
  blocks (1721/2678) are fully erased. `0x130000`-class changed blocks in
  session diffs are payload pages, not table rotation.
- **Offline bonus: 66 key rows on media vs 40 dumped on-car** — our walk
  capped at `BK_BLOB_MAX=40` (cut after area 29) and `BK_MAX_AREAS=64` missed
  areas 64/65 (`UI_ANDROIDAUTO @ 0xA80800`). One raw DRF1 dump + this tool
  extracts everything; restore-side constraints (§11 of the doc): rewrite
  owning-sector descriptor checksums, recompute block lists — no table mirror
  to update, no sequence numbers to fake.
- 29 of 66 enumerated areas are zero-skeleton (no key table) — owner unknown
  (open question).

## 4b. BackupData keys — format, sensitivity, and the 26 you can't see on-car

`docs/analysis_backup_keys_format_20261226.md` + `tools/backup_keys_extract.py`
(independently derived — same descriptor/`SPA+_BKUPTBL`/blocklist model as §4,
convergent verification: table checksums 66/66, geometry rule `R==(slots+1)*0x80`
64/64, length rule `ceil(size/R)` 40/40). Numbers: QX 37/40 byte-exact vs
recorded CRCs (3 STALE = lazy-flush drift between the raw read and the walk —
dump AFTER the walk, or twice, to get 40/40; provable: mutated-control catches
single-byte edits).

- **No encryption at rest** — every `*_SECURE_*` key measures 0.03-1.21 bits/byte.
  The vendor "SECURE" = access policy, not crypto.
- **PII reality (offsets-only audit over all 66 keys)**: VIN-shaped 0,
  IMEI-shaped 0, email 0 — but **58 phone-shaped runs (TEL_CALLLIST 30,
  UI_HMI_UDATA 22): cleartext telephone numbers in UTF-16LE**. Any community
  tool shipping key extraction inherits that responsibility; treat dumps as
  personal data. (Earlier "VIN-like inside ADB_SYS/TEL_CALLLIST" lead is
  retracted — non-maximal token-scan artifact; the two `redacted` inventory
  heads were blobs containing the literal token `vin`.)
- **The media holds 66 keys, the on-car walk exposes 40** (`BK_BLOB_MAX=40` cut
  at area 29 `AVP_ResumeInfo`; `BK_MAX_AREAS=64` misses area 64/65). The 26
  include `APS_PROFILE_1..12/_GUEST`, `UI_WLAN_SECURE`, `UI_CARPLAY`,
  `CARPLAY_BACKUP`, `UI_ANDROIDAUTO`, `HMI_VR`, `SDM_WAY`, `RDM_RCR/LRN`,
  `RTL_DAT` — extractor exports all (flagged UNVERIFIED). **Size question
  settled in the negative:** NOR holds NO size field anywhere (0/40 blobs
  contain a u32 equal to their recorded size; `GetKeySize` values come from
  the product-side registry, not the media) — offline logical sizes are
  extent upper bounds, with measured "data-ends-by" bounds documented per
  key in the analysis doc.

## 5. Fail-closed identity constants for a 3.2 capture tool

Copy this block as the tool's gate (mirrors 3.0's philosophy, 3.2 values):

```
OS build (GetVersionEx)   == 2824              # stable across ALL 11 sessions
# NOTE: do NOT gate on GetUserKData(12) - on 3.2 it is the per-process
# syshandle word and differs every run (0x0a6f02fa..0x196f0222 observed).
DSK0: sectors             == 13434880          # 6560 MiB, bytesPerSector 512
DSK0: MBR sig             == 0x0000aa55        # MBR-only: LBA1 GPT header INVALID
DSK0: MBR CRC32(0..512)   == 0x36C05A77
DSK0: head16 CRC32(8KiB)  == 0xB8B53E24        # stable across 8 sessions
DSK0: hole[1]             == 10747904 + 2686976 sectors  # SWDL tail begins at MBR end
DRF1: size                == 12582912          # FILE_END oracle ONLY (ioctls fail 0x28000002)
DRF1: magic               == "BKUP03" @0x00    # "SPA+_BKUPTBL" @0x1A
DRF2: state               == expect 0x37 sharing-violation (permanent holder)
tail8 CRC32               == 0xC71C0011        # last 4 KiB of DSK0, stable 8 sessions
MMC CID                   == (G80MES class)    # exact hex: see ce_mmc_cid_hex in QX inventory `[CID]`
nor-full.bin (3.2 set)    == 12582912          # DEVICE-sized (FILE_END oracle). 3.0's
                                               # Ihu30Format 8 MiB constant TRUNCATES 3.2
                                               # (keys above 8 MiB: UI_ANDROIDAUTO@0xA80800)
```

## 6. Driver-image reads via the loader (open class, useful to N4/E4)

`\Windows\{DRF,twcache,mmc}.dll` and `NStorageLib.dll` are DEVICE-attribute
stubs to `CreateFileW` but `LoadLibraryEx(..., LOAD_LIBRARY_AS_DATAFILE)`
**succeeds** for all three. A tool that reads module bytes through the loader
path (datafile mapping) could compute 3.2 FNV constants and RE the drivers
offline — consent discipline identical to the §1 key walk. Not yet implemented.

## 7. Platform behavior notes (survival knowledge for tool authors)

- IHU sleep/resume makes NOR access ~4× slower for a while — "hung" tools are
  usually queuing behind resume housekeeping. Budget timeouts accordingly.
- Tile app update protocol: uninstall running tile BEFORE installing new VBF
  (locked image → misleading "data could not be read").
- RTC ≈ PC+8 h; correlate runs by tick + `run_id`, not wall clock.
- Store-handle doctrine (never generic file APIs) is THE crash cause — see §1.
- **Vendor read-protect zone near eMMC LBA 0** (CONFIRMED 2026-12-27, two
  independent sources): single-sector `IOCTL_DISK_READ` fails for a run of
  sectors starting just above LBA 0 (ours: zone start LBA % 512 == 7, first
  chunk zero-fills 505 sectors then a whole all-bad window; third-party
  dumper: ~16386 sectors ≈ 8 MiB). Not a bug in the primitive — plan for it:
  zero-fill + count + a liveness probe past the window (SensusProbe QZ
  policy); an abort-on-first-all-bad reader dies inside it.

## 8. Output format & restore

Capture output format is sls13n-compatible (byte spec + deviation list:
`docs/m3_format_parity_20261226.md`); validator `tools/m3_parity_check.py`.
M3 shipped with QY (picker + cap32): `capture-<stamp>/` sessions carry
`nor-full.bin` device-sized (12,582,912 B — NOT 3.0's 8 MiB constant, keys
live above it) plus `emmc-000..025.bin` parts, `capture.txt` last. Field state
of the eMMC half: QY aborted in the §7 read-protect zone; QZ zero-fill-continues
through it (first complete eMMC capture = pending flash + trip). `emmc.txt`
sidecar = DERIVED-UNV, emit-off; community: one real 3.0 `capture.txt`+
`emmc.txt` pair settles it (open question #1).

## 9. Open questions for the community

1. Real 3.0 `capture.txt` + `emmc.txt` sample (settle sidecar semantics + restore.py tolerance of extra files).
2. Full-slot read (4 MiB) on any unit → proves `sum32` range/rule (tool prints variant table).
3. `DRF2:` holder identity (factory SWDL bank owner) — `IOCTL_STORAGE_*` query battery candidate.
4. Do `NAVI/SHCORE/APPIMAGE*/SNAPSHOT*` regions use identical slot framing where they actually live?
5. QSPI/QSPI-bootloader `nor_drf1.bin` mining — Boot Selector + possible frame writer.
6. NOR table trivia: meaning of area-header `+0x72 "TP"` / `+0x74 0xCCCEE705`, and who owns the 29 zero-skeleton areas (does `GetAreaManager(64)` expose `UI_ANDROIDAUTO` on-car too?).

## Appendix — evidence index

| Constant | Capture record |
|---|---|
| geometry/partitions/holes | `DSK0_` section, QX/QW/QV `inventory.json` |
| head16/tail8/probe30 CRCs | blobs + `ce_head_crc/ce_tail_crc/ce_probe30_crc` (stable ×8) |
| SWDL frames | `DSK0_0..6_prb.bin`, `ce_prb/ce_scan` fields; `docs/analysis_swdl_frames_20261226.md` |
| NOR | `nor_drf1.bin` ×3, `nor_bak_a*` ×40 ×3, `ce_nor_*` records |
| stub/driver class | `flash_driver_files`, `dll_census`, QV/QW findings docs |
