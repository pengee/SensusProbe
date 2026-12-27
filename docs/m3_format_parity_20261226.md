# M3 format parity — sls13n "sensus-capture" output spec vs SensusProbe QX (2026-12-26)

Track D deliverable. Purpose: byte-level specification of the community
`sensus-capture` (github.com/sls13n) capture-export format, audit of our QX
capture against it, and the exporter requirements for M3 ("selective capture
tool, sls13n formats + restore.py parity" — `sensusprobe-design.md` §M3).

Sources and confidence labels used throughout:

| Label | Meaning |
|---|---|
| [SRC] | Transcribed from sensus-capture MIT source on disk (`D:\DEV\VS Projects\sensus\sensus-capture\`) |
| [BIN] | String/constant extracted from shipped `CaptureWorker.exe` (`SensusCapture-RE\unpacked\`, built-in `nor-dump`/`emmc-dump` from the unpublished `sensus-dump` repo) |
| [RE] | From `SensusCapture-RE\ANALYSIS.md` (IDA notes on SF build) |
| [DERIVED-UNV] | Derived expectation — `sensus-dump` (incl. `restore.py`) is **not on disk** and GitHub `sls13n/sensus-dump` returns 404 (private/unpublished); must be re-checked if the repo ever surfaces |

CRC everywhere = **standard CRC-32** (reflected, poly `0xEDB88320`, init
`0xFFFFFFFF`, final complement) == `zlib.crc32`. Evidence: [SRC]
`Export.h::transfer` (`crc=0xffffffffUL … ~crc == entry.crc`), their own
`tests/check_capture.py` compares against `zlib.crc32`; our `buf.c::crc32_update`
is identical, and `blockdev.c` already cross-matches their MBR constant
(`MBR CRC32 DEDD244A` [BIN]) with our zlib implementation.

---

## 1. Session layout

### 1.1 On-device working set (context only)
[SRC] `LocalPaths.h::LocalPaths` + `test_catalog.cpp::checkLocalPaths`:
`<package>\data\capture\` below the app directory (never under `app\`).
`Worker.cpp::LocalSet.scan` refuses a folder containing **any** file whose
name is not `managedFile()` (see §1.4) — max 64 files total.

### 1.2 USB export session
[SRC] `Export.h::UsbExport.prepare`:

```
<usb-root>\capture-YYYYMMDD-HHMMSS          (GetLocalTime)
<usb-root>\capture-YYYYMMDD-HHMMSS-01 … -99 (collision suffix, max 100 tries)
```

- Fresh directory only: `CreateDirectoryW` must succeed; an existing path
  aborts (`Could not create USB folder`). Nothing is ever replaced.
- Free-space gate: catalog total + 2 MiB.
- Read-only volumes rejected; volume identity (`CE_VOLUME_INFO.szStoreName`)
  re-checked before **every** file and between passes (`connected()`).

### 1.3 Published session contents (IHU-3.0, parts mode = the app's only mode)
[SRC] `Ihu30Format.h::complete`, `test_catalog.cpp` fixture, [BIN] strings:

| # | File | Size | Notes |
|---|---|---|---|
| 1 | `nor-full.bin` | exactly 8 388 608 B | raw NOR image, no header/footer |
| 2–27 | `emmc-000.bin` … `emmc-025.bin` | 268 435 456 B each; last part 218 103 808 B (6608−25·256 MiB) | raw consecutive 256 MiB slices of the eMMC user area incl. hidden sectors (13 533 184 × 512 = 6 928 990 208 B) [BIN][RE] |
| 28 | `emmc.txt` | < 8192 B | eMMC metadata sidecar, §2.4 |
| 29 | `capture.txt` | < 8192 B | catalog/manifest, written & verified last, §2.1–2.3 |

Blob files carry **no header or footer** — they are pure sector ranges; all
metadata lives in `emmc.txt`/`capture.txt`. (The 256 MiB/8 MiB sizes must be
exact for `complete()` to pass [SRC].)

Part geometry formula [SRC] `Ihu30Format.h::complete`:
`parts = ceil(sectors/2048 / partMiB)`; part i is
`min(sizeMiB − i·partMiB, partMiB) · MiB`. For a 3.2 unit with DSK0 =
13 434 880 sectors (6560 MiB, our QJ census + elliotnash corroboration):
26 parts, tail 160 MiB — same code shape, different constants.

### 1.4 Filename grammar (`managedFile`) [SRC `Catalog.h`]
- `capture.txt` (11), `emmc.txt` (8), `nor-full.bin` (12), `emmc-NNN.bin`
  (12, N exactly three decimal digits) — nothing else, max length 47 chars.
- A trailing `.partial` is tolerated *as a name* (temp state) but a
  `.partial` leaf inside `capture.txt` is rejected.

---

## 2. Metadata file formats (all ASCII, CRLF line endings)

### 2.1 `capture.txt` — the catalog ("inventory"/"manifest")
Writer [SRC] `Job.h::Inventory` (via `sprintf_s`):

```
SENSUS-CAPTURE-1 <device>\r\n          ← header, device = printable ASCII 0x21..0x7E, 1..31 chars, no space
%08lX <bytes> <leaf>\r\n               ← one record per file, in publication order
```

Parser constraints that are **normative** for parity (`Catalog.h::Catalog.parse`):
- header prefix exactly `"SENSUS-CAPTURE-1 "` then device token, then CRLF;
- CRC field = **8 uppercase hex digits** (`0-9A-F`, zero-padded), one space;
- `bytes` = decimal `1 … 0xFFFFFFFF`, written unpadded by `%lu`; a zero-size
  record is invalid (parser rejects; note the parser itself would tolerate
  leading zeros — canonical output must not use them);
- `leaf` = 1..47 chars from `0x21..0x7E` (**no spaces**, no control chars), then CRLF;
- 1..63 records (`MaxFiles-1`); every record must pass `managedFile()` and be
  neither `capture.txt` nor a `.partial`;
- the whole file must be < 8192 B (`Export.h::readInventory` reads one
  8 KiB block and requires `0 < n < 8192`);
- for the IHU-3.0 backend, export additionally requires `Ihu30Format.h::complete`
  (device tag exactly `ihu-3.0`, 28 records in table order, exact sizes).

The catalog lists **every other file in the folder and nothing else**
(`readInventory` cross-checks `count == catalog.count + 1` and total bytes).
`capture.txt` never lists itself.

For the IHU-3.0 set the publication order is exactly: NOR capture, eMMC part
records as each part publishes (`Ihu30.h::Output::publish`), then
`emmc.txt` — `inventory.publish()` is the last write of a capture, so a
complete `capture.txt` **is** the completeness marker ("Published last. A
cancelled run never has a complete inventory." — `Job.h` comment).

### 2.2 `capture.txt` on USB (export marker semantics) [SRC `Export.h::run`]
1. `capture.txt` is re-read locally, parsed, completeness-checked, and
   appended to the copy list as a synthetic final entry
   (`crc32(filebytes)`, `bytes = file length`).
2. Every entry copies as `<leaf>.partial` (256 KiB chunks, running CRC),
   size+CRC must match the record, then rename `.partial → leaf`;
   `Output.begin` fails if the target **or** its `.partial` already exists
   ("Output exists (%ls or .partial). Choose a fresh directory." [BIN]).
3. Second pass re-opens every file on the stick and re-CRCs against the
   record — the final marker `capture.txt.partial` stays unpublished until
   the whole second pass is clean; only then `marker.publish()` renames it.
   Any failure aborts the run; no marker ⇒ folder is visibly incomplete.
   There is no separate DONE file.

### 2.3 Worked example (from `test_catalog.cpp` fixture, structurally exact)
```
SENSUS-CAPTURE-1 ihu-3.0␍␐
BA3B3B71 8388608 nor-full.bin␍␐
FF045123 268435456 emmc-000.bin␍␐
…
FF045123 218103808 emmc-025.bin␍␐
01020304 781 emmc.txt␍␐
```
(␍␐ = CRLF; CRC values here are fixture dummies.)

### 2.4 `emmc.txt` — eMMC sidecar (partially DERIVED-UNV)
[VERIFIED] it exists, is written by `emmc-dump`, is < 8 KiB, is listed as the
final data record in `capture.txt`, its CRC there is verified with
`zlib.crc32` by their checker, and `restore.py` parses it (`parse_manifest`).
[BIN] strings reveal its lines (format strings compiled into CaptureWorker.exe):

```
SENSUS-EMMC-1 %s %lu 512 %lu %08lX          ← magic line: tag, ?, sector size 512, sector count, a CRC
Format=%s files=%lu sectors=%lu             ← mode name ("parts"|"sparse") + counts
%lu %lu %lu %08lX                           ← per-part records (likely firstLBA sectors bytes CRC32)
IHU 3.0 DSK0: %lu x 512 bytes, MBR CRC32 DEDD244A   ← identity line (also used as an error/status string; placement in emmc.txt DERIVED-UNV)
```
Exact field order/semantics = **DERIVED-UNV** (no restore.py to confirm).

### 2.5 `--single` / `--raw` / `--sparse` modes (standalone `emmc-dump.exe`) [BIN]
CLI help recovered verbatim from the binary:
```
emmc-dump.exe [--out \volume\directory] [--parts | --single | --raw | --sparse]
Default: 256 MiB raw parts next to EXE. --part-mib 8..2048 with --parts.
--single: raw on large-file volumes, otherwise one Android sparse file.
--raw: require one raw file. --sparse: force one Android sparse file.
Keep emmc-reader.dll beside EXE. Use restore.py on PC to verify/expand.
```
Output names (UTF-16 string table of `CaptureWorker.exe`): `emmc-%03lu.bin`
(parts), **`emmc.raw`** (single raw), **`emmc.sparse`** (single Android
sparse). "Sparse image exceeds 4 GiB. Retry with --parts." ⇒ sparse is a
single-file mode guarded at 4 GiB.

Note: `--single/--raw/--sparse` outputs are **not** accepted by
`managedFile()` — the Sensus Capture *app* only ever runs
`--parts --part-mib 256` (`Ihu30.h::acquire` [SRC]). Sparse/raw sets are the
standalone-tool path consumed directly by `restore.py` ("verify/expand").

**Android sparse format** = standard AOSP sparse image [DERIVED-UNV for their
emitter, standard spec otherwise]: little-endian, 28-byte file header magic
`0x3FF27101`, major=1, block size typically 4096, 12-byte chunk headers,
chunk types `RAW 0xCAC1`, `FILECK 0xCAC2`, `CRC32 0xCAC3` (zlib CRC-32 over
chunk payload), `FILL 0xCAC4`, `HOLE 0xCAC5` (v1.3+). Their chunking policy
(sizes, whether CRC32 chunks follow every RAW) is unverified; a
spec-compliant `simg2img`/fastboot-style reader is the safe target.

---

## 3. How `restore.py` consumes the set (DERIVED-UNV — restore.py absent)
[VERIFIED] via `tests/check_capture.py` usage (their own test):
- `restore.py` lives at `sensus-dump/ihu-3.0/emmc-dump/restore.py` (repo not
  public — 404).
- It exports `parse_manifest(folder) -> (mode, extents, extra)` where
  `mode == "parts"` for the app layout and `extents` is a list of
  **3-tuples `(Path, size_bytes, crc32)`** — one per eMMC part — derived from
  `emmc.txt`, with `len(extents) == 26` for IHU-3.0.
- Their checker asserts: `capture.txt` header exactly `SENSUS-CAPTURE-1 ihu-3.0`;
  row count == `len(extents) + 2`; per row, name/size agree with
  `extents`/disk stat; `emmc.txt`'s row CRC == `zlib.crc32(emmc.txt bytes)`;
  `nor-full.bin` CRC is *not* cross-checked there (no second source).

From [BIN] strings, restore must "verify/expand": verify each part CRC against
`emmc.txt`, concatenate the 26 parts to the 6 928 990 208-byte image (or
expand `emmc.sparse` / `emmc.raw`). Everything else about restore.py is
unknown; **treat restore-parity = produce a set that satisfies the
`parse_manifest` contract shape above plus standard-AOSP sparse if sparse is
used**.

## 4. `check_capture.py` run against our QX capture (parity evidence)
Inspected first: 43 lines, operations are `read_bytes`/`stat`/`print` only —
no writes, no network. Safe to run read-only. Two runs (verdicts):

1. **As-is** (per README expects sibling `sensus-dump` checkout;
   `SENSUS_DUMP` unset on this machine):
   ```
   FileNotFoundError: ... s\sensus-dump\ihu-3.0\emmc-dump\restore.py
   ```
   → crashes at module-load, *before* touching the target dir. The checker is
   unusable on this machine at all (dependency unpublished).

2. **With a scratch stub `restore.py`** (`parse_manifest` derived as above,
   `SENSUS_DUMP` pointed at it), run against
   `SensusProbe\capture\sensusprobe-20261227-003726-QX`:
   ```
   FileNotFoundError: [Errno 2] No such file or directory:
   '...\sensusprobe-20261227-003726-QX\capture.txt'
   ```
   → **our QX layout fails their contract at line 1**: the entry point of
   their world is the `capture.txt` catalog, which we do not produce. Even
   with a stubbed restore dependency, no QX directory can pass while it lacks
   `capture.txt`/`nor-full.bin`/`emmc-NNN.bin`/`emmc.txt` (deviations D1–D4 below).
   Control run: the same stub against a synthetic sls13n-shaped scratch set
   passed the header + manifest-parse stages and only then failed on
   `incomplete part list` (their checker hard-codes 26 IHU-3.0 parts) — proof
   the failure above is layout, not plumbing.

---

## 5. QX vs sls13n audit (real QX run: `sensusprobe-20261227-003726-QX`, 66 files)

What **already matches** their doctrine (verified in `exporter.c`/`buf.c`
and against the QX bytes):

| Doctrine | sls13n | SensusProbe QX |
|---|---|---|
| CRC algorithm | zlib CRC-32 | identical (`buf.c::crc32_update`) |
| staging | `<name>.partial` → flush/close/size-check → rename | same (`copy_verified`) |
| post-copy verify | reopen from media, CRC vs record, per-file volume liveness re-check | same, incl. liveness re-check |
| chunked streaming copy | 256 KiB | 256 KiB |
| manifest integrity self-record | marker entry (crc+size) computed at export | manifest crc computed & registered (`rep_add_file`) |
| final ordering | marker published last | `manifest.json` is copied last among registered files; DONE last |
| manifest self-exclusion | `capture.txt` never lists itself | `manifest.json` never lists itself |

Deviations (D1–D11) and required M3 changes:

| # | Aspect | sls13n contract | QX today | Action for M3 |
|---|---|---|---|---|
| D1 | Catalog file | `capture.txt`, flat ASCII `"%08lX %lu leaf"` CRLF, <8 KiB | `manifest.json` JSON, lowercase `0x` hex CRC strings | **add** `capture.txt` writer (keep manifest.json for our profile) |
| D2 | File vocabulary | fixed: `nor-full.bin`, `emmc-%03d.bin`, `emmc.txt`, `capture.txt` only | semantic names (`nor_bak_aNN_*`, `sys__*`, `DSK0__*`, `nor_drf1.bin`), ≤96 chars | capture-mode blobs must use sls13n names (capture targets map to nor/emmc ranges, not forensic blobs) |
| D3 | Raw image parts | consecutive partMiB slices covering whole device, exact sizes | none (only forensic excerpts/area blobs) | implement range-partitioned bulk read → 256 MiB parts + short tail |
| D4 | Sidecar | `emmc.txt` (SENSUS-EMMC-1 …) listed last, <8 KiB | none | emit emmc.txt-style sidecar; exact body = DERIVED-UNV, see Open questions |
| D5 | Session dir name | `capture-YYYYMMDD-HHMMSS` **local time**, `-01…-99` collision retry, must-be-new | `sensusprobe-YYYYMMDD-HHMMSS` **UTC** (host archive adds `-QX`), `ERROR_ALREADY_EXISTS` tolerated | capture-mode: their name pattern + fresh-dir retry loop |
| D6 | Never replace | begin fails if target or `.partial` exists; a failed run leaves no marker, folder must be recreated | `DeleteFileW(dst)` before rename; re-export can clobber; DONE.txt written even when files<total | add refuse-existing gate for capture mode |
| D7 | Completion marker | the published `capture.txt` itself; no extra files allowed in the folder (`managedFile` closed set) | `DONE.txt` (+ stick-root live logs `SensusProbe-run.txt`, `SensusProbe-state.txt` ride along in the copied folder) | capture-mode folder must contain only catalog+listed blobs+sidecar; DONE/live logs excluded (or confined to probe-mode) |
| D8 | Fail-fast | first bad file aborts run, marker withheld | copy loop continues, reports `ok/total` | capture mode: abort + no capture.txt on first failure |
| D9 | Catalog ordering | publication order NOR → emmc-000…N → emmc.txt; export copies catalog last | manifest in registration order, manifest.json copied last, DONE written after | adopt their exact order incl. marker-last publish |
| D10 | Name charset/count | leaf 1–47 printable non-space ASCII, 1–63 records, ≤64 files/folder | names ≤96 (95 used max in QX), 62 of 64 slots — already tight | enforce ≤47 in capture mode; capture export must not share the probe's `g_files[64]` budget |
| D11 | CRC text form | `%08X` uppercase, no prefix | `"0x%08x"` quoted JSON | capture.txt writer must uppercase |

Non-deviations worth noting: device tag for a 3.2 unit cannot be `ihu-3.0`
(`check_capture.py`/`complete()` hard-code it) — **full byte-parity is
IHU-3.0-only; on 3.2 M3 targets format-parity** (grammar, naming, geometry
rule, CRC) with a new tag (e.g. `ihu-3.2`), accepting that sls13n's own
checkers reject it by design. QX geometry math confirms their formulas scale
(6560 MiB → 26 parts, 160 MiB tail).

## 6. `m3_parity_check.py` (deliverable 2) — usage & field results
`python tools/m3_parity_check.py <capture-dir> [--profile sls13n|sensusprobe|auto] [--no-hash] [--sectors N] [--part-mib N]`
Read-only. `auto` picks sls13n iff `capture.txt` exists.

- **QX, `--profile sensusprobe` (full CRC): PASS — `66 ok, 4 warn, 0 fail`**
  (4 warns = the by-design unlisted `manifest.json`/`DONE.txt`/
  `SensusProbe-run.txt`/`SensusProbe-state.txt`; all 62 listed files
  size+CRC verified; DONE.txt cross-checks 63/63 & bytes=19 735 387).
- **QX, `--profile sls13n --no-hash`: FAIL — `capture.txt not found`** (exit 1)
  — the D1–D4 verdict, matching check_capture.py's own first failure.
- **Synthetic sls13n-shaped set** (scratch, `--sectors 49152 --part-mib 8`,
  full CRC): PASS `10 ok, 0 warn, 0 fail` incl. derived
  `SENSUS-EMMC-1` sidecar detection (warn-level only, per DERIVED-UNV).
- **Negative matrix** (scratch mutations, all correctly rejected, exit 1):
  lowercase CRC; LF-not-CRLF; truncated last record; leading-zero size;
  swapped part order; stray unmanaged file; leftover `.partial`; short part.
  (Strictness note: the *leading-zero* reject is stricter than their parser —
  canonical form has no leading zeros.)

## 7. M3 exporter requirements checklist (1:1 from spec)
Must (app-to-app parity with their capture→USB pipeline):
1. **Catalog**: emit `capture.txt` = `"SENSUS-CAPTURE-1 <tag>\r\n"` +
   `sprintf("%08lX %lu %ls\r\n", crc, bytes, leaf)` per file, publication
   order, whole file < 8192 B, ≤ 63 records; never list itself.
2. **Names**: capture-output folder may contain only `nor-full.bin`,
   `emmc-%03d.bin`, `emmc.txt`, `capture.txt`; leaf ≤ 47 chars, ASCII
   `0x21–0x7E`, no spaces.
3. **Parts**: raw consecutive slices, `partMiB` (default **256**, allow
   8..2048), covering `[0, sectors·512)` with exact short tail; no
   headers/footers inside blobs; sizes recorded exactly.
4. **CRC**: zlib-compatible CRC-32 over full file content (same table as
   `crc32_update`); uppercase 8-hex in catalog.
5. **Publish protocol per file**: fresh folder only (never replace existing
   file/dir; retry `capture-<stamp>-NN` up to 99 on dir collision); write
   `<leaf>.partial`; flush+close+size-check; rename; **second pass** re-open
   from media and re-verify CRC; abort whole run on first mismatch.
6. **Marker-last**: `capture.txt` published (renamed from its `.partial`)
   only after every file verified; catalog itself verified as
   `crc32(bytes), size` before being appended to the copy set.
7. **Volume liveness** re-check before each file and each pass (their
   `connected()` semantics — store-name compare, not just path exists).
8. **Sidecar**: `emmc.txt` as last data record, < 8 KiB, with
   `SENSUS-EMMC-1`-style header + per-part records + mode line so a future
   `parse_manifest`-shaped reader gets `(mode="parts", [(path,size,crc)])`
   (exact layout DERIVED-UNV — see Open questions; keep it regenerable).
Should (restore-adjacent):
9. Optional `--sparse` target = single AOSP-sparse `emmc.sparse` (magic
   `0x3FF27101`, block 4096, `CRC32` chunks zlib) only if the volume can hold
   it (<4 GiB), else stay in parts; optional `emmc.raw` single file on
   large-file volumes. Both excluded from the app-managed set — pair them
   with their own catalog decision (see Open questions).
10. Free-space gate total+2 MiB; refuse read-only target.
Keep unchanged (already parity-grade): chunked `.partial→publish` copy, CRC
algorithm, manifest self-record, per-file liveness check.

## 8. Open questions
1. **`restore.py` exact contract** — `parse_manifest` return shape is
   [DERIVED] from `check_capture.py` alone; the field order of
   `SENSUS-EMMC-1 …` and the per-part `"%lu %lu %lu %08lX"` line in
   `emmc.txt` are unconfirmed (we can only be sure the checker validates
   names/sizes against extents and the emmc.txt CRC itself). If M3 must be
   restorable by their tool, we need the repo or a sample `capture.txt`+
   `emmc.txt` pair from a real 3.0 run (community unit) — one sample settles
   §2.4/§3 completely. **Do not guess-copy the sidecar into a release until
   confirmed.**
2. **Sparse-mode restore expectations** (chunk sizes, CRC32 chunk frequency,
   hole support) — standard AOSP assumed; unverified against their writer.
3. Does `restore.py` tolerate extra files in a folder (e.g. our DONE.txt)?
   Their device-side tool definitely does not (`managedFile` closed set);
   M3 requirement 2 follows the strict reading.
4. `SENSUS-EMMC-1`'s 2nd field (`%lu`) and trailing `%08lX` meaning (header
   CRC? MBR CRC?) — candidates only.
5. Whether a 3.2-tagged `capture.txt` (e.g. `SENSUS-CAPTURE-1 ihu-3.2`)
   should also carry a mirrored `manifest.json` for our own tooling
   (recommendation: yes, as an extra *outside* the strict sls13n folder).

Scratch artifacts (temp, not deliverables): `m3_synth/` (synthetic set),
`m3_synth_build.py`, `m3_negtest.py`, `m3_stub_dump/` (restore stub),
`cw_strings*.txt` (binary string dumps).
