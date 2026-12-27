# SensusProbe — design & as-built specification (v1.3, 2026-12-27)

> **v1.3 supersedes v1.0–v1.2 wholesale.** The planning-era security-gate
> theory and the Appendix A/B of v1.1 are retired: their questions were answered
> by measurement (3.2 values: `docs/handoff_32_constants.md`; the QI/QK reboot
> root cause was our own handle misuse, not any lockdown:
> `docs/analysis_store_dispatch_20261226.md`). Field phase is **complete**
> (versions QA→QX, 8 RAW-PASS sessions, zero post-doctrine reboots); M3 is
> implemented and host-verified, awaiting a field test decision.

## 1. Goal & delivered outcome

Read-only discovery + selective capture tile app for the Volvo SPA Sensus IHU
3.2 that (a) supplies every storage constant the community capture tooling
needs — delivered as the M2 hand-off doc; (b) captures selected regions
on-unit in the community's restore-compatible format — M3 engine + picker,
host-verified (228 checks), field test pending.

## 2. Shipped architecture (actual tree)

```
src/
  main.cpp        tile shell: QVICIFBuiltInSystemUI handshake (WILL once/DID once,
                  NoDraw discipline, Suspend = report+exit), 16 ms timer, QPainter
                  GL surface, IHU_NEW tile geometry; TouchWindow (QWindow subclass,
                  no moc): TouchBegin screenPos bottom-align remap + mouse fallback,
                  every event logged INPUT raw+corrected.
  probe.c         worker-thread step machine (12 steps) -> export -> picker states
                  (SP_ST_TARGETS/SP_ST_CAPTURE); ui_snapshot status contract.
  sp.h            shared pure helpers + the picker MODEL (hit-testing, toggle,
                  subsumption, space-trim, state transitions - unit-tested).
  apisurface.c osinfo.c volumes.c forensics.c blockdev.c flash.c registry.c
  procs.c modules.c packages.c graphics.c   (the 12 inventory steps)
  store.c         store census + crash ladder + SG_REQ raw lane (sp_sg_*) +
                  cfg parsing (incl. cap=).
  spstate.c/.h    state.txt persistence: learned skips, strikes, pending markers
                  (store-less NorStep/Cap32 exemption classes).
  nor.c           consented NOR lanes (cfg nor=1 census door, or picker
                  KEYS+START on-demand door — both call step_nor_run): DRF1/DRF2 census,
                  NStorageLib BackupData key-walk (closed read-side allowlist;
                  destructive verbs banned at code-comment level), FMD/FTD record.
  logsieve.c      PII sieve for every echoed head/copied file.
  exporter.c      sensusprobe-profile USB export (.partial->publish, reopen CRC).
  cap32.c/.h      M3 capture engine (sls13n format): session planner, closed-set
                  vocabulary, part planner, capture.txt byte-exact writer,
                  publish/verify state machine, DRF1 lane + FILE_END size oracle.
  capture.c       lane glue: picker mask -> cap32_run + tail-custom file +
                  pending=Cap32 markers + .partial sweep on user cancel.
  report.c buf.c log.c
tools/            build_vbf.py vbf_validate.py make_manifest.py make_icons.py
                  host_build.ps1 host_test.c m3_parity_check.py
                  nor_table_decode.py backup_keys_extract.py swdl_frame_validate.py
```

Threading: UI never blocks; the worker parks (100 ms) waiting for picker taps;
capture runs on the same worker. All raw eMMC I/O = `IOCTL_DISK_READ` SG_REQ
(4-sector chunked, single-sector retries, counted zero-fill; an all-bad window
is liveness-probed past-the-zone and SKIPPED, not fatal — only a device silent
at both probes aborts, QZ); NOR = device-manager `ReadFile` paging (not a
store handle).

## 3. Runtime flow

```
open tile -> 12 scan steps -> inventory export (sensusprobe-<stamp>/)
        -> picker (5 rows all visible, servable rows pre-checked, KEYS row =
           harvest consent, free-space auto-uncheck; eMMC-subsumed tail row
           auto-unchecks at START, visibly)
        -> START -> capture-<stamp>/ (sls13n closed set, capture.txt LAST only for
                   complete sets) [+ keys/forensics -> sensusprobe folder]
        -> DONE + safe-eject hint
```
cfg `cap=auto` (no wait) / `cap=off` (hide). Capture never auto-starts.

## 4. Formats & persistence

* `sensusprobe-<stamp>/`: `inventory.txt/.json` (schema'd, strict JSON), blobs,
  `manifest.json` last, `DONE.txt`; validated by `m3_parity_check.py --profile
  sensusprobe`.
* `capture-<stamp>/`: byte-spec `docs/m3_format_parity_20261226.md`; `emmc.txt`
  sidecar **emit-off by default** (derived-unverified semantics until a real
  3.0 sample); `nor-full.bin` is **device-sized** (FILE_END oracle; 3.0's 8 MiB
  constant would truncate 3.2 — keys live above it).
* `SensusProbe-state.txt`: ladder/skip/pending doctrine (see `store.c` header).
  Known backlog: `SensusProbe-run.txt` is append-mode; overlapping sessions
  interleave (inventory.json remains authoritative).
* Card identity: `ce_mmc_cid_hex`; unit-clock skew ≈ PC+8 h — correlate runs by
  tick + `run_id`.

## 5. Invariants (do not regress)

1. Read-only to everything but app `data\`, `\Temp`, sticks; destructive ioctls
   and store-handle generic file APIs banned by construction.
2. Static imports = 5 DLLs, verified on the binary; header-inlined imports
   checked too.
3. Consent gates: `rd=`, picker KEYS row + START (or cfg `nor=1` census-timed),
   `grab` (+`!` PII consent), picker START (bulk capture); consented long ops
   carry pending markers with the ring-blame exemption.
4. PII: nothing ID-shaped leaves in reports; NOR keys = personal data
   (cleartext phone numbers); stick-private classes never committed.
5. Every build: fresh version letter, reconfigure with `-DSPROBE_SW_VERSION=`,
   harness ALL PASS, `vbf_validate` VALID, ledger row — before a stick is written.

## 6. Milestones

| # | Status |
|---|---|
| M0 pipeline proof | done (QA, 2025-12-25) |
| M1 inventory | done — gate checklist completed both columns (handoff doc) |
| M1.5 collector | superseded by `forensics.c` cfggrab (consented, capped, sieved) |
| M2 constants hand-off | **content-complete** `docs/handoff_32_constants.md` (publishing = operator decision) |
| M3 selective capture | **field-tested QY, hardened in QZ** (QZ not packed/flashed yet). QY proved the NOR lane end-to-end (device-sized `nor-full.bin` x2; journal-only drift between runs) and pinned the eMMC abort to the vendor read-protect zone near LBA 0 (deterministic 1017 zero-filled sectors; zone start LBA % 512 == 7). QZ payload (harness ALL PASS): per-part device base (silent LBA-0-clone showstopper + distinct-CRC lock), liveness-probe zero-fill-CONTINUE (1 GiB trust bound), first-bad-LBA/err/tier telemetry + per-file done lines, picker all-visible / no arrows / availability-gated, cfg-free keys harvest at picker START. Next trip: NOR-only validate PC-side, then full eMMC (budget 15-40 min per community 4-sector precedent). |
| Backlog candidates | **nk.bin extraction chain** (post first eMMC-target run): add `--unpack` to `swdl_frame_validate.py` — full-slot `sum32` validation (settles open q #1), LZ4-decode, write decoded `nk` from current A/B banks of RAMIMAGE/RAMIMAGE2 (+ SWDL/SWDL2 updater kernels); drf1 dump AFTER key-walk (or twice) for 40/40 freshness; loader-as-datafile driver-image reads (N4/E4 class); per-session log filenames; cross-process device.exe images (new consent class); PC-side restore drill. ~~26 keys' logical sizes~~ settled 2026-12-27: no size field exists on media — registry-side value, offline bounds documented in `analysis_backup_keys_format` |

## 7. Open questions (forward-looking)

1. Full-slot (4 MiB) read → final `sum32` range proof (`swdl_frame_validate.py`
   prints the variant table). M3's first eMMC capture does it for free.
2. One real 3.0 `capture.txt`+`emmc.txt` pair → settle sidecar/restore semantics.
3. `DRF2:` holder identity; SWDL frame writer module (kernel? QSPI boot chain?
   PC path?); do NAVI/SHCORE/APPIMAGE regions share slot framing?
4. NOR table trivia: `+0x72 "TP"` / `+0x74 0xCCCEE705`, 29 skeleton areas,
   `GetAreaManager(64)` on-car.
5. Field confirmation: tile touch delivery + bottom-align remap (`INPUT` logs)
   — **confirmed by QY** (remap exact, row taps toggle, START reliable; the
   scroll arrows were silent dead taps, deleted in QZ). Remaining: sustained
   DRF1 read timing, hours-scale eMMC dump (first-run plan in
   `docs/m3_ui_design_20261226.md`).

## Changelog
* **v1.4** (2026-12-27) — QY field result + QZ hardening set (A part-base,
  B zero-fill-continue, C telemetry, D picker; see VERSIONS QY row). cfg
  demoted to expert/diagnostic keys: picker START alone drives the full
  consented field flow.
* **v1.3** (2026-12-27) — as-built rewrite; planning-era appendices retired into
  the hand-off doc; M2 closed; M3 (picker + cap32 + SG capture lane, device-sized
  `nor-full.bin`) recorded; forward backlog consolidated.
* v1.2/v1.1/v1.0 — planning-era specs (see git history; superseded, several
  theories retracted by measurement).
