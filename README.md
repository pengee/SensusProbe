# SensusProbe

Read-only storage-inventory **and selective-capture** tile app for the Volvo SPA
Sensus IHU **3.2** — and a proven end-to-end template for building, packaging
and fielding Qt homebrew packages on that head unit (PackageID `0x00000082`,
PartNumber `00000082AA`, Lane B VBF + Lane A homebrew store).

**M3 complete (2026-12-27):** first verified full IHU-3.2 capture on real
hardware — `capture.txt published (complete set)`: device-sized NOR + the
entire 6,560 MiB eMMC user area in 26 parts, re-read and verified from the
stick before the marker was published. All of it from a bare USB stick:
no config file, no PC attached.

**Why it exists.** The community capture tools hardcode IHU-3.0 identity gates
and correctly refuse a 3.2 unit. SensusProbe measured the 3.2 reality
end-to-end on real hardware; the completed constants hand-off is
**[`docs/handoff_32_constants.md`](docs/handoff_32_constants.md)** — start
there. Platform traps and survival facts:
[`docs/platform_notes.md`](docs/platform_notes.md).

## What it captures

| Target | Artifact | Notes |
|---|---|---|
| Full DSK0 eMMC user area — 6,560 MiB (13,434,880 sectors) | `emmc-000..025.bin` (256 MiB parts + 160 MiB tail) | vendor read-protect zone near LBA 0 survived: unreadable sectors zero-filled, counted, telemetry-logged (QZ field run: 16,386 sectors in a completed capture) |
| NOR flash device — 12,582,912 B | `nor-full.bin` | device-sized via FILE_END oracle, never a constant — 3.2 keys live above the 3.0-era 8 MiB boundary |
| Backup keys (credentials/config regions) | `nor_bak_aNN_*.bin` | BKUPTBL-driven walk on-unit; checking the picker row + START **is** the consent; offline 66-key extractor (`tools/backup_keys_extract.py`), NOR table decoder (`tools/nor_table_decode.py`) |
| Forensics | crash logs, `sys_*` artifacts | copied through the PII sieve; `!`-prefix per-file consent |
| Full inventory (12 steps) | `sensusprobe-<stamp>/` — `inventory.txt/.json`, blobs, `manifest.json`, `DONE.txt` | API surface, OS/build, volumes, crash-log forensics, block devices, flash/DRF, registry, processes, modules, installed packages, GPU, gated NOR walk |

**Raw-device scope pays off** (found analyzing the QZ capture, 2026-12-29):
beyond the MBR partition table *and* beyond the four CE banks (SWDL/RAMIMAGE,
which stop at ~`0x164000000`) sit the SH-core **SH-4 firmware banks** at byte
offsets `0x166000000`/`0x167000000` — the `SH.bin` that `cpucom.dll` demands
at init (LE-mode SH-4, base `0x80080000`, `RT_001 · Dec 21 2018` banner) —
plus the SH-core **`FGHD` sound bank** at `0x168000000` (492-B header + 17.6 MiB of raw
16-bit stereo PCM — chimes and warning sounds, no car data). All inside `emmc-022.bin`.
Partition-scoped dumps structurally miss this region; a completed
SensusProbe set contains it. Map + analysis:
[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture).

How a capture earns trust:

* **sls13n format parity** — `capture-<stamp>/` and its `capture.txt` catalog
  are byte-grammar-compatible with the community `sensus-capture` format, so a
  SensusProbe set drops straight into the existing ecosystem tooling. Validate
  any set with
  `tools/m3_parity_check.py <dir> --profile sls13n --sectors 13434880 --nor-bytes 12582912`.
* **Integrity** — every file CRC32'd on write, then the whole session
  re-read from media in a second pass; the completeness marker
  (`capture.txt`) is published LAST, and an aborted run never publishes one.
  Inventory exports CRC-verify every file by reopen too.
* **Field UX** — no config file needed for anything above (bare stick +
  taps); live progress with per-file %, whole-session % and ETA, dual bars.
* **Safety** — strictly read-only toward the unit (doctrine below); consent
  gates on every long/expensive op; crash-safe ladder so a death is recorded,
  not repeated.

## What the app does (field flow)

1. Open the tile → twelve inventory steps run (see table). Failures are data;
   the report always finalizes and auto-exports to USB.
2. The **capture picker** appears: all rows visible at once, every servable
   row pre-checked; unservable rows stay visibly off and reject taps. Rows:
   NOR region, eMMC user area, SWDL tail (byte-subset of eMMC — auto-unchecks
   at START when eMMC is checked), backup keys (unharvested? the key-walk runs
   at START — checking the row IS the consent), forensics.
3. START is a deliberate tap — capture never auto-starts. Progress line shows
   `capturing 12/27: emmc-011.bin 43%  session 38%  ETA ~31 min` with two
   bars (session + current file). Output is the sls13n-compatible
   `capture-<stamp>/` set described above.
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
field files, byte-exact catalog grammar, progress/ETA math, and
mutation/negative locks.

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
* eMMC capture doctrine (QZ, field-settled): this device carries a vendor
  read-protect zone near LBA 0 — ~8 MiB starting at `LBA % 512 == 7`
  (QZ completed capture: 16,386 unreadable sectors zero-filled and counted,
  first bad LBA `0x7`). Unreadable sectors are zero-filled, COUNTED and
  reported; a run aborts only when the device answers NEITHER liveness probe
  (genuinely dead — it can never masquerade as data) or the zero-filled total
  passes 1 GiB. `capture.txt` certifies the container; the run log line
  certifies the holes.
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
| [sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture) | downstream wiki analyzing capture content: eMMC map (SH-4 banks, FGHD, SWDL/RAMIMAGE), IPC stack, vehicle-data plane |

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
