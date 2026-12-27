# SensusProbe

Read-only storage-inventory **and selective-capture** tile app for the Volvo SPA
Sensus IHU **3.2** — and a proven end-to-end template for building, packaging
and fielding Qt homebrew packages on that head unit (PackageID `0x00000082`,
PartNumber `00000082AA`, Lane B VBF + Lane A homebrew store).

**Why it exists.** The community capture tools (`sensus-capture`, SDK-fork
dumpers) hardcode IHU-3.0 identity gates and correctly refuse a 3.2 unit.
SensusProbe measured the 3.2 reality end-to-end on real hardware; the completed
constants hand-off is **[`docs/handoff_32_constants.md`](docs/handoff_32_constants.md)**
— start there. Platform traps and survival facts:
[`docs/platform_notes.md`](docs/platform_notes.md).

## What the app does

1. Open the tile → twelve inventory steps run (API surface, OS/build, volumes,
   crash-log forensics, block devices, flash/DRF, registry, processes, modules,
   installed packages, GPU, gated NOR walk). Failures are data; the report
   always finalizes.
2. Report + blobs auto-export to USB: `sensusprobe-<stamp>/`
   (`inventory.txt/.json`, blobs, `manifest.json`, `DONE.txt`) — every file
   CRC-verified by reopen after copy.
3. **Capture picker** (M3): all five rows visible at once (QZ — no scrolling),
   every servable row pre-checked; unservable rows stay visibly off and reject
   taps. Rows: NOR region (DRF1, device-sized 12 MiB), eMMC user area
   (6560 MiB → `emmc-000..025.bin` 256 MiB parts), SWDL tail (byte-subset of
   eMMC — auto-unchecks at START when eMMC is checked), backup keys (checking
   it IS the harvest consent — the key-walk runs at START if the census
   didn't), forensics. Capture **never auto-starts**: START is a deliberate
   tap. Output `capture-<stamp>/` is sls13n-compatible (`nor-full.bin` +
   parts + `capture.txt` integrity catalog, marker published last, second-pass
   verify; unreadable media sectors are zero-filled and counted — see
   doctrine); validate any set with
   `tools/m3_parity_check.py <dir> --profile sls13n --sectors 13434880 --nor-bytes 12582912`.
4. Every touch event is logged (`INPUT ...`) as field evidence of the tile
   input model; ignored taps log too.

## Build (WEC7 ARM via Platform Builder toolset + Qt 5.1.0 headers)

```
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="../wec7-sdk/cmake/windows.cmake" -DSENSUS_SDK_DIR="../wec7-sdk" -GNinja -DSPROBE_SW_VERSION=<VER>
cmake --build build
```

* **TRAP:** `SPROBE_SW_VERSION` is a CMake **CACHE** variable — the `-D` only
  applies on a *reconfigure*. Always include it on the configure line;
  `build_vbf.py` refuses a staged exe whose `v<VER>` literal mismatches.
  Cross-check on-unit: the tile shows `v<VER>`.
* Import discipline: static imports stay at **5 DLLs**
  (`COREDLL Qt5Core Qt5Gui QtVictoriaIF libGLESv2`); anything else is
  runtime-resolved and reported (`apisurface`). Verify on the **binary**
  (`dumpbin /IMPORTS`) — header inlines (`kfuncs.h`) silently re-add imports.
  Rationale + full table: [`docs/import_surface.md`](docs/import_surface.md).
* CE7 string rules (C1): `sp_lcpA/W` truncate with *remaining capacity*;
  appends via `catA/wcatW` take *total buffer size*.

## Package → stick → unit

```
Copy-Item build\SensusProbe.exe pkg\
python tools\make_manifest.py --view SensusProbe.exe --name SensusProbe --appver 1
python tools\build_vbf.py <VER>          # refuses reused version letters; maintains VERSIONS.md
python tools\vbf_validate.py deploy\SensusProbe-<VER>.vbf
```

Stick: FAT32, **one** VBF at root, copy → flush → re-insert → re-hash vs
source. Install: **uninstall the running tile first** (a launched exe image is
locked; overwrite fails as misleading "data could not be read") → restart →
install → verify tile reads `v<VER>`. Version letters are never reused
(ledger: `VERSIONS.md`).

## Host tests — run before flashing anything

```
powershell -ExecutionPolicy Bypass -File tools\host_build.ps1
```

Desktop MSVC + **ASAN** build of the pure cores (buffers, report, cfg parser
mirror, picker model, cap32 format engine) — includes golden fixtures of real
field files, byte-exact catalog grammar, and mutation/negative locks.

## Config file (expert lane) — `\UH10\SensusProbe-cfg.txt` (ANSI, `key=value`, CRLF, < 2 KiB)

**The field flow needs NO config file** — a bare stick plus picker taps covers
inventory, keys, forensics and capture. The cfg is the *admin lane*: diagnostics,
replays, and crash-ladder surgery. Every key below is optional; unknown keys are
ignored (fail-visible in the log).

| Key | Effect |
|---|---|
| `rd=<STORENAME>` | RAW-PASS opt-in: SG_REQ reads of that store (human gate; never automatic) |
| `probe=<lba[,...]` / `probe=tailscan` | 4 KiB header pulls at LBAs / deterministic tail scan |
| `nor=1` | Run the NOR lanes during the **census** instead of on demand at picker START (same consent, earlier; inventory gains the `nor.*` section). Optional since QZ. |
| `grab=<path[,path]>` | forensics copy list; `!` prefix = per-file PII-consent (offset-only echo) |
| `grab_ids=1` | allow copies containing ID-shaped tokens (default blocked) |
| `cap=auto` / `cap=off` | capture lane: run all targets without picker / hide picker |
| `level=N` `nostore=1` `skip=NAME` `autoguard=0` `auto=0` `reset=1` | store-census crash-ladder controls (learned-skip machinery; `reset` wipes the state file) |

## Safety doctrine (enforced by construction — do not loosen)

* Read-only toward everything except app `data\`, `\Temp`, USB sticks.
* On ANY `OpenStore`/`OpenPartition` handle, generic file APIs
  (`ReadFile/SetFilePointer/FlushFileBuffers/...`) are **banned** — fsdmgr
  dispatches them into `DismountStore/FormatStore/...`
  (`storemain.cpp:83-139`; root cause of the historical reboots:
  [`docs/analysis_store_dispatch_20261226.md`](docs/analysis_store_dispatch_20261226.md)).
  The only sanctioned raw read is `DeviceIoControl IOCTL_DISK_READ` (SG_REQ)
  via the size ladder.
* Consent gates: `rd=` (store raw), picker KEYS row + START (NOR lanes;
  `nor=1` is the same consent expressed in cfg, census-timed), `grab` (file
  copies), picker START (bulk capture). Each consented long op writes a
  `pending=` marker (store-less `NorStep`/`Cap32` classes count a death
  without blaming innocent stores).
* eMMC capture doctrine (QZ, field-driven): this device has a vendor
  read-protect zone near LBA 0 (third-party + QY field evidence). Unreadable
  sectors are zero-filled, COUNTED and reported; a run aborts only when the
  device answers NEITHER liveness probe (genuinely dead — it can never
  masquerade as data) or the zero-filled total passes 1 GiB. `capture.txt`
  certifies the container; the run log line certifies the holes.
* PII: no VIN/plate/MAC in reports; copied content passes the sieve; NOR backup
  blobs contain cleartext phone numbers — stick-private; NOR/`sys_*`/flashlite
  blobs are NEVER committed (`capture/` is gitignored).

## Deep references

| Doc | Subject |
|---|---|
| [`handoff_32_constants.md`](docs/handoff_32_constants.md) | **M2 deliverable**: 3.0 gate table completed with 3.2 values + fail-closed constant block |
| [`platform_notes.md`](docs/platform_notes.md) | unit/storage/platform facts distilled from all field work |
| [`analysis_store_dispatch_20261226.md`](docs/analysis_store_dispatch_20261226.md) | fsdmgr dispatch root cause (the handle trap) |
| [`analysis_thirdparty_emmc_dump_20261226.md`](docs/analysis_thirdparty_emmc_dump_20261226.md) | 3rd-party dump comparison |
| [`analysis_nor_bkuptbl_20261226.md`](docs/analysis_nor_bkuptbl_20261226.md) | NOR BKUPTBL/journal format (decoded) |
| [`analysis_backup_keys_format_20261226.md`](docs/analysis_backup_keys_format_20261226.md) | BackupData at-rest format + PII audit |
| [`analysis_swdl_frames_20261226.md`](docs/analysis_swdl_frames_20261226.md) | eMMC-tail SWDL slot protocol (LZ4 ROM images) |
| [`m3_format_parity_20261226.md`](docs/m3_format_parity_20261226.md) | sls13n output format byte-spec + deviations |
| [`cap32-design_20261226.md`](docs/cap32-design_20261226.md) | capture engine API contract |
| [`m3_ui_design_20261226.md`](docs/m3_ui_design_20261226.md) | picker/touch integration evidence + design |
| `VERSIONS.md` | release ledger (one line per `sw_version`, never reused) |

## Tools

```
tools/host_build.ps1        host harness (ASAN) - ALL PASS gate
tools/build_vbf.py <VER>    package VBF (version refusal + ledger)   tools/vbf_validate.py <vbf>
tools/make_manifest.py      ManifestFile.ini (UTF-16LE+BOM)          tools/make_icons.py
tools/m3_parity_check.py <dir> [--profile sls13n|sensusprobe] [--sectors N --part-mib N --nor-bytes N]
tools/nor_table_decode.py <nor_drf1.bin> [--verify inventory.json]   offline NOR table
tools/backup_keys_extract.py <nor_drf1.bin> <outdir> [--capture DIR] 66-key offline extractor
tools/swdl_frame_validate.py <image> [--assume-lba N | --scan]       SWDL slot gates (LZ4)
```
