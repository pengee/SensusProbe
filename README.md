# SensusProbe

Read-only storage-discovery tile app for the Volvo SPA Sensus IHU **3.2** (and a
general homebrew-package template). Design spec: `docs/sensusprobe-design.md` (v1.1).

**Why:** Sensus-Capture and the community dumpers hardcode IHU-3.0 storage
constants (device `DSK0:`/`Drivers\BlockDevice\MMC1`, NOR `0x800000 @ 0xCEB10000`,
`twcache.dll`/`mmc.dll` code hashes — see `../SensusCapture-RE/ANALYSIS.md`). On
a 3.2 the app installs and runs but fails at the first gate ("Unsupported IHU
storage" — observed on our unit). SensusProbe records the 3.2 equivalents of
every gate constant and exports everything to USB, verified.

## Pipeline (proven on real hardware via SensusCapture-SF)

```
build exe (MSVC CE7 ARM via a local WEC7 SDK toolchain checkout)
  └─> pkg/            ManifestFile.ini (UTF-16LE+BOM, CRLF) + exe + 4 icon slots
        └─> tools/build_vbf.py <VER>   →  SensusProbe-<VER>.vbf   (unsigned DATA/CDDB)
              └─> FAT32 stick root → car software-update → tile
```

- PackageID `0x00000082` (announce before publishing), PartNumber `00000082AA`.
- **Update protocol (learned the hard way, QF):** if the current tile has ever been launched,
  **uninstall it on the IHU before installing the new VBF** — the installer's overwrite of the
  locked `SensusProbe.exe` image fails as a misleading *"data could not be read"*. Cold-boot is
  the fallback; `SensusProbe83-QH` (fresh slot 0x83) is the pre-built no-overwrite escape lane.
- **Field escalation (QJ+):** `SensusProbe-cfg.txt` at stick root, plain ANSI/UTF-8-no-BOM
  `key=value` lines: `level=N` (0-4, default 0) gates store-census escalation, `nostore=1`
  disables it. Since QK an **auto-guard is on by default**: level>=1 never escalates stores
  whose level-0 metadata already marks them hostile-or-pointless — zero geometry (no media)
  or optical type (DVD/CDROM/ATAPI), e.g. the internal DSK4 drive. Reason is reported per
  store as `escalation: skipped_auto_*`; disable with `autoguard=0` for full manual control.
  `skip=NAME[,NAME]` is the targeted manual override, kept for a killer auto-detection
  cannot name (e.g. `skip=DSK0`) — it is NOT needed for DSK4 anymore.
  The store run log writes a `store breadcrumb:` line BEFORE every external call, so a hard
  crash (QI rebooted the IHU via mounted-partition raw reads) localizes to the last line.
  Since QK, the census also **shadow-mirrors every report line** into this same log
  (`shadow: section.key: value`) — a mid-census reboot now loses only the in-flight call,
  not the completed data. Level steps are chosen between stick re-insertions — no extra
  versions burned. **Field verdict (QK run):** the eMMC (DSK0) refuses raw reads on *every*
  path (empty reads) and partition-handle use has rebooted the unit twice - treat `level>=2`
  on DSK0 as off-limits; `docs/field_findings_QK.md` has the full picture. Reboots can tear
  the stick FAT: `chkdsk` it on a PC after any crash before reusing it.
- **Every build needs a fresh 2-letter `sw_version`** — `tools/build_vbf.py`
  refuses reused versions and maintains `VERSIONS.md`.
- `python tools/make_manifest.py --view <exe> --name <tile name> --appver N`
- `python tools/make_icons.py` regenerates the icon slots.
- Store lane (zip via private homebrew repo) shares the same `pkg/` staging;
  this repo must stay MIT-clean — `repo-tool.py` (PolyForm-NC) stays outside.

## Build (from a shell whose PATH has the WEC7 SDK bins; `../wec7-sdk` = local SDK checkout)

```
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="../wec7-sdk/cmake/windows.cmake" -DSENSUS_SDK_DIR="../wec7-sdk" -GNinja -DSPROBE_SW_VERSION=<VER>
cmake --build build
Copy-Item build\SensusProbe.exe pkg\ ; python tools\make_manifest.py --view SensusProbe.exe --name SensusProbe --appver 1
python tools\build_vbf.py <VER>
```
Link note: CE7's shipped `coredll.lib` here is trimmed - we link `corelib1.lib`
(ccore CRT: div helpers, strchr, malloc) and supply our own string copy helpers:
`lstrcpynA/W` are `sp_lcpA/W` (truncating copy, **cch = remaining capacity**) and
appends must use `catA/wcatW` (**total buffer size** as the cap arg). The old
`lstrcpyn` zero-fill-to-cch semantics + full-capacity call sites was review finding
C1. APIs not in any SDK import lib (toolhelp, `GetVolumeInformationW`,
`GetUserKData`, `SetUnhandledExceptionFilter`, ...) are resolved at runtime and
reported (`apisurface` section) instead of static-imported. **Trap (found in review
follow-up):** `kfuncs.h` inlines `GetCurrentProcessId()` to `__GetUserKData` - header
inlines silently re-add niche imports, so the rule-#1 claim must be verified on the
**binary** (`dumpbin /IMPORTS`), not the source. Current table + rationale:
`docs/import_surface.md`.

## Host tests (spec 9) - run before flashing anything

```
powershell -ExecutionPolicy Bypass -File tools\host_build.ps1
```
Desktop MSVC build of `buf.c`/`report.c`/`packages.c` + `tools/host_test.c` under
**ASAN** (falls back to /GS+RTC). Proven discriminating: with the old zero-filling
string helper it aborts with `stack-buffer-overflow ... in sp_lcpA`; with the shipped
semantics everything passes. It also caught a real manifest-parsing bug (`Key = value`
with space before `=` - the on-car manifests all use that form).

## Status (M0 → M3)

- [x] repo + packaging staging validated end-to-end (dry-run VBF packed+verified)
- [x] Qt 5.1.0 qtbase source tree installed (headers consumed via the SDK checkout)
- [x] CMake + Ninja installed
- [x] toolchain: WEC7 Platform Builder installed (+ `WINCE700`-style junction to it), CE bins in PATH
- [x] M0 build: `SampleQt.exe` (THUMB, subsystem 9, imports Qt5Core/Qt5Gui/QtVictoriaIF/libGLESv2/coredll) + **`SensusProbe-QA.vbf`** ready for stick
- [x] **M0 car test PASSED (2025-12-25, user's 3.2)**: installed, tile opened, log = `Running` +
      `DID: drawn` — cmdline ID, Qt plugins, GL context, first-frame DID ack all green;
      no `Exiting` = killed by power (normal). Chain proven end-to-end with zero custom code.
- [x] M1 build: full probe implemented (spec 4.0–4.7 + 4.9) → **withdrawn QB**,
      external review found C1 (systematic stack overruns from old-`lstrcpyn`
      semantics), C2 (no per-step containment), C3 (manifest misalignment) + H1–H3.
- [x] All review findings fixed: `sp_cat/sp_wcat` conversion of every append site,
      per-step `__try/__except` + always-finalize, aligned/terminated manifest decode,
      `GetUserKData` runtime-resolved (no niche static imports), DSK 0–31, append-mode
      stick log, GPT entry bounds, full-path DATAFILE loads, **host harness under ASAN**
      (negative+positive control, caught a real `Key = value` parsing bug)
- [x] → **QD flashed 2025-12-25: first full 3.2 inventory captured** (`capture/sensusprobe-20261225-202031-QD`,
      3/3 verified, no crashes) → decoded in **`docs/field_findings_QD.md`**: DSK0:=eMMC behind
      twcache.dll rejects all raw ioctls/512B reads (0x57) = why SF's openDisk() died; DSK2:=ATA HDD;
      CE 7.0 build 2824, 4-core ARMv7, 2 GiB, PowerVR; debug Qt 5.1.1
- [x] Round-2 fixes for QF: `GetProcAddress` wide names (QD census was 0/22 resolved - artifact),
      strict JSON (QD's json was invalid: bare `0x` numbers) + harness JSON locks, GL capture on
      exposed context, `run_summary` tail, UI overlap + 400 ms auto-refresh, **blockdev read-size
      ladder (4Kn hypothesis)** + byte-offset 3.0 special LBAs
- [x] → **`SensusProbe-QF.vbf`** sha256 `5db73535…af0613` - **FLASHED 2025-12-25 22:50, clean run**
      (`capture/sensusprobe-20261225-225022-QF`, 10/10 steps, 3/3 verified, JSON strictly valid).
      Install blocker found+fixed: **update-over-existing fails ("data could not be read") because
      the launched 0x82 exe image is locked; uninstall the tile first** (proven via QG control that
      carried the byte-identical QD exe — media-independent). See docs/field_findings_QF.md.
- [x] QF results: api census real (6/22 — toolhelp + GetVolumeInformationW **genuinely absent** on
      3.2); `__GetUserKData` present/readable (SF's `GetUserKData(12)==0x400002` gate fails on 3.2,
      as expected); DevMgr-by-handle works (`DSK0→BlockDevice\MMC1`); GPU = **PowerVR Rogue Hood,
      GLES 3.0**. **Read ladder 512..4096 all `0x57` on DSK0 → 4Kn dead; every user-mode raw path
      is closed by the twcache filter** → M2 needs GetPartitionInfo / partition-index opens
      (safe) or a consented write-capable-open sweep, else pivots to file-level / driver-stack.
- [ ] Next probe round: safe raw-access experiments (docs/field_findings_QF.md §"Raw-access status")
- [ ] M1.5: opt-in DLL collector (≤32 MiB, hashes in report) + offline RE.
      **Constraint (user): map data must be excluded by design** - a single map update
      exceeds 18 GB on this unit; collector needs a skip-list keyed on the map DB
      locations (first HDD2 directory census will pin those down).
- [ ] M2: "3.2 constants" hand-off doc for sls13n / the SDK author
- [ ] M3: selective capture (chunk+CRC, sls13n formats) + partition picker
