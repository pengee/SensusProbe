# SensusProbe — design specification (v1.1, 2026-12-24; v1.0 same date, review folded in)

> **RETRACTION BANNER (2026-12-26, read before using this doc).** This v1.1
> predates the storemain.cpp root-cause work. Its security-gate theory
> ("3.2 lockdown / no user-mode raw path", "GetUserKData(12)==0x400002 as a
> gate", "0x57 ioctls blocked") is **retracted** — those QI/QK reboots were
> our own ReadFile-on-store-handle dismount bug. The corrected record is
> `docs/analysis_store_dispatch_20261226.md`; the primitive of record on 3.2
> is `DeviceIoControl(hStore, IOCTL_DISK_READ, SG_REQ)`. Appendix A gate
> constants from this doc must be re-verified against that file before any
> M2 hand-off use. A v1.2 rewrite is pending as the M2 hand-off document.


**Goal:** a read-only, discovery-first Qt tile app for the Volvo SPA Sensus IHU **3.2** that inventories the unit's storage stack (block devices, geometries, partition tables, flash mappings, driver identities), writes a machine-readable report + sector tables to a USB stick, and thereby supplies exactly the facts needed to build a 3.2-capable backup/capture tool (the missing "NOR support" that both sls13n's sensus-capture and the SDK-fork SBL dumper lack).

**M1 success criterion (sharp):** for **every** gate constant in the two tables of Appendix A (the 7 NOR-gate + 6 eMMC-gate constants from `SensusCapture-RE/ANALYSIS.md`), we can either *name its 3.2 equivalent* or mark it *answered by M1.5 collector + M2 offline RE* — i.e. the probe checklist **is** sls13n's gate checklist. That makes M2 a hand-off document ("here are your constants"), not a conversation.

The design deliberately copies the *proven* patterns from the community corpus instead of inventing new ones. Evidence base:

- Delivery channel (USB → DATA/CDDB VBF → QtArbiter tile) — **proven on the user's 3.2 unit** by `SensusCapture-SF.vbf` (installs, registers, launches, shows UI).
- 3.0 capture architecture + all gate constants — RE of `sensus-capture` SF release (`SensusCapture-RE/ANALYSIS.md`).
- Tile-app shell handshake on 3.x HMI — private SDK-fork `Sensus` Qt sample (runs on a 3.2).
- USB mount behavior (`\UH*` sticks) — sensus-ihu ProcessRunner evidence, sls13n `Session.h::findUsb`, the SDK-fork samples writing `\UH10`.

> **Observed on the user's 3.2 (Q0, resolved):** SF showed **“Unsupported IHU storage”** — per `Ihu30.h`, that is `openDisk()` → `INVALID_HANDLE_VALUE`, the *first* check in `supported()`, before the reader-DLL check and before any NOR/eMMC gate runs. Pinned conclusions: (a) delivery + registration + tile launch + worker start + job-status reporting all work on 3.2; (b) the very first storage touch — opening the expected raw disk device — already fails, consistent with the 3.2 block stack not being `DSK0:` as the 3.0 reader expects (identity gate E5 fails first; N-gates never reached). **Not** pinned: whether the two reader DLLs landed (their existence check is only reached when `openDisk` succeeds) — §4.9's package inventory will confirm.

---

## 1. Non-goals & safety rules

1. **Strictly read-only** toward everything except the app's own `data\` dir and USB-stick volumes. No layout-modifying ioctls, no writes to `DSK*`/`DRF*`/system paths, no registry writes, nothing network-facing in v1.
2. **No bulk reads in v1.** Per block device: geometry/ioctl metadata + a header blob sized from the device's *own reported* geometry (see §4.2 — not a blind 34×512). Full-image capture is M3, informed by probe results.
3. **Fail-closed, log-always.** Every step failure is caught, error code logged, run continues. The report is written even if half the probes fail — *absence of a device is itself a finding*.
4. **Privacy.** No VIN, plate, MAC, coordinates, contact data. Storage identities and OS builds only. (Convention borrowed from aoihu's sensitive-info guard.)
5. **Interruptible & watchdog-safe.** UI thread keeps answering the HMI handshake (16 ms timer, per the SDK-fork sample); probing runs in a worker thread checking a cancel flag between devices.
6. **Copy-of-OEM-content is opt-in and capped (M1.5 only, §4.8)** — explicitly user-triggered, ≤ 32 MiB total, SHA-256 recorded in the public report; bytes go only to the user's stick.

## 2. Distribution: two lanes, one package staging

Both lanes consume the same `pkg/` staging (manifest, icons, exe); lane choice only changes the wrapper.

| | Lane A — homebrew store (primary for iteration) | Lane B — USB VBF (proven fallback) |
|---|---|---|
| Carrier | store-hosted zip from the private repo; install + registration already working on this unit | `vbf-usb-pack` `DATA`/CDDB VBF (`vbf_pack.py pack -c SensusProbe.vbf.json`) |
| Version handling | store semantics | `sw_version` rotation ledger `QA, QB…`, **never reuse** (proven twice: silent skip + `install version match error`) |
| PC-side validation | `repo-tool.py check` / `test` | `vbf_pack.py inspect` output committed per release |
| Notes | iteration without stick dance; **`repo-tool.py` is PolyForm-Noncommercial — never vendor into this MIT repo**, use as external tool only | stick hygiene: single VBF at root, FAT32, copy → flush → re-insert → re-hash vs source |

**Package identity (both lanes):**

| Item | Value | Source |
|---|---|---|
| PackageID | `0x00000082` (0x80 FileExport, 0x81 SensusCapture; announce in OpenIHU channel) | sls13n/aoihu convention |
| Manifest | `FormatVersion=4`, `QtVersionRequirement=511`, `ViewProcessName=SensusProbe.exe`, `AppStatus="Debug"`, UTF-16LE BOM + CRLF | FORMAT.md, SensusCapture manifest |
| Manifest `PartNumber` | `"00000082AA"` — avoid `00000000AA` (SC's collision with the CarPlay part is a suspected install-hiccup factor) | INSTALLATION.md |
| Icons | `icon.png` 84×84, `otaicon.png` 84×84, `miniicon.png` 80×80, `tile.png`/appicon 176×176 | FORMAT.md |
| VBF header | unsigned `DATA`, `sw_part_number=32218469`, `ecu_address=0x1201`, dest `HDD4\z\..\..\HDD3\Qt\0x00000082\app\` (the SF dest form — the one that registers on 3.2) | FORMAT.md + SF field result |

## 3. Application architecture

```
SensusProbe/
├─ src/main.cpp              entry: qWinMain cmdline parse, QGuiApplication, tile handshake   [pattern: SDK-fork Sample.cpp]
├─ src/ShellHandshake.*      QVICIFBuiltInSystemUI WILL/DID answering, qexecId gate, IHU_NEW geometry
├─ src/ProbeWorker.*         worker thread; runs probe steps; posts progress/status strings
├─ src/probe/                platform-agnostic probe steps (each step = one function, returns key/value lines)
│   ├─ osinfo.c              kernel/version constants incl. GetUserKData index 12 (see Appendix A gate #1)
│   ├─ apisurface.c          runtime API-availability census (§4.0 — launch-safety design)
│   ├─ blockdev.c            block-device enumeration + geometry + header blobs (§4.2)
│   ├─ flash.c               DRF* probing + VirtualQuery mapping survey (no content copy in v1)
│   ├─ volumes.c             \HDD*, \SD*, \UH* enumeration, free space, RO check, write self-test
│   ├─ graphics.c            GPU DDI files + EGL query strings + projection-stack census (§4.3a)
│   ├─ modules.c             existence/size/time of key DLLs (§4.3)
│   ├─ packages.c            \HDD3\Qt\0x* + \HDD3\_Qt\0x* inventory, manifest parse (§4.9)
│   ├─ registry.c            Drivers\BuiltIn + BlockDevice + Active enumeration (read-only RegEnum*)
│   ├─ procs.c               process name list (names only)
│   └─ report.c              report writer (strict sections/KV, schema'd), CRC+hash catalog
├─ src/export/exporter.c     USB export: timestamped dir, .partial→publish per file, CRC32 verify, done-marker
│                            [design clone: sensus-capture Export.h/Catalog/Job — MIT]
├─ src/collect/collector.c   M1.5 opt-in file collector (§4.8), whitelist + 32 MiB cap
├─ src/log.c                 log to \Temp\SensusProbe.log and (if present) \UH10\SensusProbe-run.txt
├─ project/  CMakeLists.txt  SDK-fork toolchain file (WEC7 cl.exe, /MACHINE:THUMB, /NODEFAULTLIB, def→lib libs)
├─ pkg/      ManifestFile.ini, icons, SensusProbe.exe      ← shared by both distribution lanes
└─ SensusProbe.vbf.json      vbf_pack spec (version rotated per build; inspect output + sha256 sidecar committed)
```

- **Single process in v1** (probe ≪ 1 min; sls13n's worker split was for a 7 GiB job). Crash-safety via per-step exception filters (`SetUnhandledExceptionFilter` → log → report what exists).
- **No QML, no moc**: QPainter UI per the SDK-fork sample (proven on 3.2): full-screen transparent window, tile rect via `IHU_NEW` marker (318/590 else 334/587), buttons `Run probe` / `Copy to USB` / `Delete reports`, status line, progress bar.
- **Handshake rules** (from sample — critical): answer every WILL exactly once immediately (callbacks may be off-GUI-thread); one DID per pending; `NoDraw` when not drawing; on `Suspend` report and exit cleanly.

## 4. Probe steps (v1 scope)

Each step emits a report section; every failure recorded as `error=<GetLastError>`.

### 4.0 `apisurface` — launch safety made into data
Design rule (§7): only Appendix-B-proven APIs are **static imports**. Everything else — `GetDeviceInformationByFileHandle`, `IOCTL_STORAGE_*` helper families, less-common `GetVolumeInformation` variants, etc. — is resolved at runtime once at startup via `GetModuleHandleW(L"coredll.dll") + GetProcAddress` through an `apisurface` step that:
- probes a fixed candidate list (~40 names) and records `name=resolved|absent` per entry,
- every later step consults the resolved pointers and records `skipped(api_absent)` rather than crashing,
- the section doubles as free M2 data: **coredll API-surface delta 3.0→3.2**.

### 4.1 `osinfo`
Kernel/version facts: `GetUserKData` words used by the 3.0 gates (esp. index 12; 3.0 gate value `0x400002` — quantifying delta is gate #1 of Appendix A), `GetVersionEx`, `GetSystemInfo` (oemId, page size), `GlobalMemoryStatus`, `GetTickCount` (+ RTC, see §5 header).

### 4.2 `blockdev` — the heart
- Probe `DSK0:` … `DSK31:` (plus `HDK*`, `MMC*`, `RAM*` guarded) with `CreateFileW(FILE_READ_*, FILE_SHARE_READ|FILE_SHARE_WRITE)`; **on failure, retry once with `FILE_SHARE_READ` only and once without any share flags, recording which open-mode failed** — SF on the user's 3.2 failed exactly here (“Unsupported IHU storage” = `openDisk` failed), so the probe must distinguish *device absent* from *device present but exclusively held*. On success:
  - geometry first, always: `IOCTL_DISK_GET_DRIVE_GEOMETRY` (+ `_EX` where resolved via §4.0), `IOCTL_DISK_GET_LENGTH_INFO`, `IOCTL_DISK_GET_STORAGEID`, `IOCTL_DISK_GET_PARTITION_INFO`, and `CE_VOLUME_INFO` via `GetDeviceInformationByFileHandle` *(runtime-resolved)* — **these identity strings are what the 3.0 reader compared; on 3.2 we *record* them (Appendix A eMMC-gate #5)**.
  - **header blob — read geometry-derived, never assumed:** blob length = `max(first_gpt_lba + gpt_entries*entry_size, 34 sectors) × bytesPerSector` rounded sensibly, capped at 1 MiB. Read via `ReadFile` at sector-aligned byte offsets (primary — `ReadFile` is evidenced in CaptureWorker's own imports). **Fallback (vendor path, exact constants from ANALYSIS.md): the custom `{LBA, count}` request struct through `DSK_IOControl` — code `0x226404`, 512 B sectors, ≤ 128 sectors per request.** *(There is no `IOCTL_DISK_READ_SECTORS`; the two paths above are the real chain.)*
  - **GPT properly:** parse header at LBA 1 if signature valid; take the **partition-entry-array LBA/size/count from the header itself** (do not assume LBAs 2–33); read that array (again via the two paths). Record header CRC32 vs stored (a corrupt/Protective-only GPT is itself a finding).
  - Parse MBR: type/start/sectors/bootable per partition; list "apparent partitions" with sizes.
- Record per device: openable?, `bytesPerSector` (do **not** assume 512 for non-DSK), heads/sectors/cyls, total bytes, CE volume name/path, blob name + `first_lba,count` + CRC32 (§5 names blobs by content, e.g. `head-DSK0-<n>s.bin`).

### 4.3 `flash`
- Probe `DRF0:` … `DRF7:` openability + `CE_VOLUME_INFO` (3.0: `DRF1:` / `Drivers\BuiltIn\DRF` — Appendix A NOR-gate #3). Flash block size comes from geometry responses — never assume.
- **Mapping survey without reads:** `VirtualQuery` over `0xCEB00000–0xCEC00000` in 64 KiB steps **plus** a coarse 2 MiB-grid survey of `0x80000000–0xE0000000`, recording {base, size, state, protect} of *mapped* regions — a 3.0-style 8 MiB `@0xCEB10000` window (NOR-gate #6/#7) should stand out. States only, zero dereference.
- `DRF.dll` / `twcache.dll` / `mmc.dll` presence: `GetFileAttributesW` on candidate roots (`\Windows\`, `\SD2\APL\`) + `LoadLibraryEx(..., LOAD_LIBRARY_AS_DATAFILE)` success/failure (no code run) — file-side of NOR/eMMC gates #2.

### 4.3a `graphics` — unit-generation + future AA evidence
- **Generation heuristic:** existence census of `DDI_SGX.dll` (3.0-era) vs `DDI_RGX.dll` (3.1/3.2) in `\Windows` and `\SD2\APL` (community store heuristic — recorded, not assumed).
- **Live EGL facts** (UI already holds an EGL context): `eglQueryString` → `EGL_VERSION`, `EGL_CLIENT_APIS`, `EGL_EXTENSIONS`; `glGetString(GL_VENDOR/GL_RENDERER/GL_VERSION/GL_EXTENSIONS)`.
- **Projection-stack census** (files + sizes + times): `DiPO.exe`, `DipoClient.dll`, `AndroidAuto.exe`, `DipoSourceFilter.dll`, `DecoderFilterH264.dll`, `DTDVideoRenderer.dll`, `HMIManager.exe`, `layoutCreators.dat` — this makes SensusProbe also the evidence base for the fullscreen-AA end goal (patch targets known-public from `docs/carplay-fullscreen` for 3.0; this records the 3.2 counterparts).

### 4.4 `volumes`
- Root enumeration `FindFirstFileW("\\*")`; per `HDD*/SD*/UH*` volume: `GetVolumeInformation` (name, FS, serial — serials are device-correlation data, not personal), `GetDiskFreeSpaceEx`, read-only attribute.
- **USB write self-test (crux-killer):** per writable `\UH*`: mkdir `SensusProbe-selftest\`, write `test.bin` 1 MiB, flush, close, reopen, read back, CRC compare, delete; record pass/fail + error. *Definitive answer on 3.2 hardware to aoihu's open crux ("can a running app write the stick?").*

### 4.5 `modules`
- Existence + size + filetime + path (`\Windows` vs `\SD2\APL`) for the census set: `twcache.dll`, `mmc.dll`, `DRF.dll`, `flashlite4_arm.dll`, `wceshunt.dll`, `RemoteAccessLib.dll`, `InstallDataValidationLib.dll`, `bsPatchLib.dll`, `dnssd.dll`, `IVIExtension.dll`, `QtVictoriaIF.dll`, `Qt5Core.dll` (+ version resource where present), `DTS.exe`, `MapUpdate.exe`, `OTAManager.exe`.
- `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE[, pid])` — own process always; **attempt** cross-process module snapshot of the storage-driver host (device.exe) to capture *actual load addresses* of `twcache/mmc` (3.0's gates pinned literal VAs `0xEF185AC8`/`0xEECDA6D4`; if CE restricts cross-process snapshots here, mark `restricted` and let M1.5 collector + offline RE cover it — Appendix A eMMC-gate #3/#4).

### 4.6 `registry` (read-only `RegEnum*`)
Enumerate **all three** locations (active block-device registrations don't always live under BuiltIn):
- `HKLM:\Drivers\BuiltIn\*`, `HKLM:\Drivers\BlockDevice\*`, `HKLM:\Drivers\Active\*` — for each subkey: `Prefix`, `Index`, `Dll`, `Mount`, `Folder`, `FriendlyName` where present → authoritative config-side answer for which storage-class driver backs what (NOR/eMMC gate context + cross-check vs §4.2 runtime view).

### 4.7 `procs`
Process names only (names + memory where cheap) — confirms generation (DTS/MapUpdate/OTAManager/QtArbiter/AndroidAuto presence).

### 4.8 `collector` — **M1.5, opt-in, capped**
User-triggered button (`Collect DLLs → stick`), explicit second confirmation:
- whitelist only: block-driver DLL for each DSK as discovered via §4.2/§4.6 (the 3.2 `twcache/mmc` equivalents), `DRF.dll` if present, `DDI_*.dll` (GPU), `Qt5Core.dll`, `IVIExtension.dll`, `HMIManager.exe`;
- **global cap 32 MiB** (skip-with-note beyond); each file: size, SHA-256 recorded in the report; **bytes go only to the stick copy**, the public/sharable report carries hashes + metadata only;
- uses the same verified `.partial`→publish export path; cancelable; recorded in report (`collected=…/skipped(size_cap|missing)…`).
This is the step turning M2 from "infer from metadata" into "RE the real binaries, exactly as we just did with SF" — and it is also the first *copy* of OEM content, hence the explicit opt-in/cap/hash discipline. (It also self-hosts the def-file need: collected DLLs can seed import-lib generation later, §7.)

### 4.9 `packages` — installed-package inventory (promoted from v1.0 side-note)
- Walk `\HDD3\Qt\0x*` **and** `\HDD3\_Qt\0x*` (both spellings, per the SD install incident): per package dir: `ManifestFile.ini` parse (UTF-16LE aware!) → `PackageID`, `ApplicationName`, `ApplicationVersion`, `PartNumber`, `ViewProcessName`, `AppStatus`, presence of `SpaComponents\`, `languages\`, `data\` sibling, dir size.
- Purposes: confirms `0x82` free on this unit; builds a per-install history of **where registration actually wrote** (`Qt` vs `_Qt`); answers the standing SpaComponents-on-real-3.2 question (which stock apps still ship it, sizes).

## 5. Report & export format

- `reports\probe-<UTC yyyymmdd-hhmmss>\` in app `data\`:
  - `inventory.txt` — human-readable, probe order.
  - `inventory.json` — strict machine-readable writer (hand-rolled; no floats; UTF-8 LF) with **report header block**: `schema: 1`, `app: SensusProbe <ApplicationVersion>`, `vbf_sw_version: <QA…>`, `device_rtc: <ISO8601>`, `device_tick: <ms>`, `run_id: <random>` — RTC skew on CE makes cross-run correlation painful without all of these.
  - `head-DSKn-<count>s.bin` — geometry-derived header blobs (manifest records `{first_lba, sector_count, bytesPerSector, crc32}` per blob — no naming ambiguity).
  - `collected\…` (M1.5 only) + hashes in json.
  - `manifest.json` — full file list `{name, bytes, crc32}`; written **last** (publish marker, Export.h semantics).
- **Copy to USB:** `<stick>\sensusprobe-<ts>\` — 256 KiB chunked copies with on-the-fly CRC32, `.partial`→publish per file, post-copy re-open + re-read + CRC compare vs manifest (Export.h double-verify), volume re-check between files (disconnect abort). Optional one-tap autosave when exactly one writable `\UH*` detected at completion.

## 6. Logging & diagnostics
Always-on: `\Temp\SensusProbe.log` (append, line-buffered) **and** `\UH10\SensusProbe-run.txt` when a stick is present (SDK-fork precedent for both). Begin/end/error lines with tick timestamps for every step → run reconstructable from log alone even if the UI dies.

## 7. Build system & the import surface discipline

- Toolchain: WEC7 PB ARM toolset (`%WINCE_DIR%\sdk\bin\i386\{,arm}`), CMake + Ninja; toolchain file per the SDK fork's `cmake/windows.cmake`.
- Qt: **headers only** from **`qt-everywhere-opensource-src-5.1.0.zip`** (local checkout; `qtbase` headers consumed via the SDK path) + def-generated import libs; no qmake, no Qt build, no `moc` (code avoids `Q_OBJECT`).
- **Import-surface discipline (launch-safety rule #1):** the executable's *static* import list is restricted to APIs **proven present in the 3.0 corpus** (Appendix B). Everything else is runtime-resolved (§4.0) and its absence is *report data*. A missing static import kills the app at load — before any probe, log, or report — and is the single most likely way SensusProbe never starts on 3.2.
- If the SDK fork's license (no LICENSE file today) is unresolved or refused, the fallback is **not** dead: the **OpenIHU spec-route** (`ihu-genimports.py` + hand-written `.spec` prototypes — designed to need *no* DLLs at all) generates import thunks for exactly the Appendix-B surface; additionally §4.8's collector can fetch DLLs later for precise def generation. Two independent roads → the SDK fork licensing stops being a blocker, only a shortcut.

## 8. Milestones

| # | Deliverable | Proves / produces |
|---|---|---|
| **M0** | SDK-fork Qt Sample, **unmodified** (or minimal fork), staged `pkg/` → **Lane A store package** first; Lane B VBF if store lane is momentarily unavailable | full 3.2 build→package→tile pipeline with zero custom code; `\UH10\SampleQt.txt` on stick = USB-write pre-confirm |
| **M1** | SensusProbe v1 (§4.0–4.7, §4.9), report auto-copies to stick | **Appendix A acceptance table filled** (each gate constant: 3.2 value / `restricted` / `M1.5`); API-delta section; USB-write crux closed; installed-package inventory incl. `Qt`-vs-`_Qt` evidence |
| **M1.5** | Collector step + offline RE of collected driver DLLs (same workflow as SF RE) | remaining Appendix A rows (code hashes, module VAs), def/ABI material |
| **M2** | **“3.2 constants” hand-off doc** — Appendix A completed both columns, published to sls13n & the SDK author; format mirrors ANALYSIS.md | their dumper/capture "NOR update" becomes mechanical |
| **M3** | Selective capture tool (chunked, CRC'd, sparse — sls13n formats + `restore.py` parity) + partition picker from parsed GPT/MBR | the original ask: back up selected areas of a 3.2 |

## 9. Host-side testing (before any car run)
MinGW `g++` + `pwsh` host tests (sls13n `test-host.ps1` convention) for: MBR/GPT parser (fixture blobs incl. protective-MBR-only and 4 Kn-sector cases), report/manifest writer (schema conformance), CRC/export state machine (interrupt-injection), blob-naming consistency. `repo-tool.py check/test` for Lane A packages (external tool, PolyForm — never vendored).

## 10. Risks & mitigations

| Risk | Mitigation |
|---|---|
| **Missing static import → app dies at load on 3.2** | §7 discipline: Appendix-B-only static imports; §4.0 runtime census turns the failure class into data |
| HMI handshake mistakes hang the shell | copy the SDK-fork pattern exactly; M0 = their unmodified sample first |
| App crash mid-run | per-step filters, log-first ordering, .partial publishing, safe relaunch |
| Device open blocked (in-use / volume-only registrations) | record as data; §4.6 registry view gives the config-side truth; §4.0-covered fallback paths |
| Non-512 B sectors / flash block sizes | geometry-before-read rule (§4.2/4.3); no arithmetic hardcoded to 512 outside geometry plumbing |
| Cross-process module snapshot restricted on CE | expected; marked `restricted`, M1.5 collector covers Appendix A rows |
| Stick formatting quirks | self-test (§4.4) before anything bigger; FAT32 recommended; VBF lane single-VBF-at-root rule |
| PackageID collision | §4.9 inventory pre-check on-unit; 0x82 announced |
| Silent no-install from version reuse | rotation ledger (`VERSIONS.md`), vbf json regenerated per build |
| Collector perceived as OEM-content exfiltration | opt-in ×2 confirm, ≤32 MiB, hashes-public/bytes-private, whitelist, read-only elsewhere |

## 11. Repo conventions
`sensus-probe/` sibling repo, **MIT**; sensus-capture-derived export/verification patterns (MIT) credited; SDK-fork code used only if/when licensed; `repo-tool.py` external, never vendored. Per release: `vbf_pack.py inspect` output + sha256 sidecar committed (sensus-capture convention). Store lane: repo entry includes version, changelog, package hash.

## 12. Open questions

| # | Question | Answered by |
|---|---|---|
| Q0 | ~~Which status string did SF show?~~ **Answered: “Unsupported IHU storage” ⇒ `openDisk()` failed; E5 is the first failing gate; reader-DLL landing unverified (§4.9 will confirm)** | — |
| Q1 | **Sharpened:** does `DSK0:` exist at all on 3.2, and under what prefix/index does the backing storage register (e.g. `DSK1:`/`HSS*`/SSD class)? Also: does it fail open outright, or only under exclusive open? (§4.2 logs share-mode outcomes separately) | §4.2/§4.6 |
| Q2 | DRF present on 3.2? NOR mapped where/size? | §4.3 |
| Q3 | 3.2 user-area total incl. hidden sectors (3.0: 6,928,990,208 B) | §4.2 geometry |
| Q4 | QtArbiter accepts `0x82` cleanly on 3.2 (0x81 did) | M1 install |
| Q5 | `wceshunt.dll` active/listening on 3.2? (potential file-access path) | §4.5 + SDK-fork sample |
| Q6 | SDK-fork license + private 3.2 dumper scope | Discord |
| Q7 | GPU generation per DDI census (expect RGX on 3.2) | §4.3a |

---

## Appendix A — Gate-constant acceptance table (from `SensusCapture-RE/ANALYSIS.md`)

**NOR gates (nor-reader.dll)** — M1/M1.5 source for the 3.2 equivalent:

| # | 3.0 gate constant | value | probe source |
|---|---|---|---|
| N1 | OS build word `GetUserKData(12)` | `0x400002` | §4.1 osinfo |
| N2 | DRF driver loaded / present | `DRF.dll` | §4.3 file+load probe, §4.6 registry |
| N3 | device identity | `DRF1:` / `Drivers\BuiltIn\DRF` | §4.3 `CE_VOLUME_INFO` |
| N4 | `DRF_Read` first-64 B FNV-1a | `0xD6D2EB2F` | **M1.5 collector + offline RE** |
| N5 | driver config {size, blk, base} | `{0x800000, 128, 0xCEB10000}` | §4.3 VirtualQuery survey + §4.6 registry data |
| N6 | NOR mapping region | base `0xCEB10000`, size `0x800000` | §4.3 mapping survey |
| N7 | size cap / alignment window | 8 MiB, 64 KiB reads | §4.3 geometry responses |

**eMMC gates (emmc-reader.dll):**

| # | 3.0 gate constant | value | probe source |
|---|---|---|---|
| E1 | OS build word | `0x400002` | §4.1 |
| E2 | `twcache.dll` + `mmc.dll` loaded | present both | §4.3/§4.5 + §4.6 |
| E3 | pinned `DSK_IOControl` VAs | `0xEF185AC8` / `0xEECDA6D4` | §4.5 module snapshot if allowed, else **M1.5** |
| E4 | code/struct FNV hashes | `0x5825CBB2`, `0xA82391E8`, `0xFCAC280B` | **M1.5 collector + offline RE** |
| E5 | device identity | `DSK0:` / `Drivers\BlockDevice\MMC1` | §4.2 `CE_VOLUME_INFO` — **observed first failing gate in the field (“Unsupported IHU storage” on user's 3.2)** |
| E6 | geometry + MBR | user area `6,928,990,208 B`; MBR CRC32 `DEDD244A`; special LBAs `0/6/16393/34816/11763712` | §4.2 geometry + header blob (MBR CRC computed same way, comparable in report) |

**M1 exit = every row filled with `3.2: <value>` or `3.2: via M1.5 (<file>, <sha256>)` or `3.2: absent (<error>)`.**

## Appendix B — Static-import allow-list (3.0-corpus-evidenced)

From CaptureWorker/reader imports observed in ANALYSIS.md + SDK-fork sample usage:
`CreateFileW ReadFile WriteFile CloseHandle FlushFileBuffers SetFilePointer(GetLastError/SetLastError GetFileAttributesW CreateDirectoryW RemoveDirectoryW DeleteFileW MoveFileW FindFirstFileW FindNextFileW GetVolumeInformation GetDiskFreeSpaceEx RegOpenKeyEx RegEnumKeyEx RegEnumValue RegQueryValueEx RegCloseKey VirtualQuery VirtualAlloc VirtualFree GetModuleHandleW GetProcAddress GetSystemInfo GetVersionEx GetUserKData GlobalMemoryStatus GetTickCount CreateToolhelp32Snapshot Process32* Module32* OutputDebugStringW wsprintfW lstrcmpiW WideCharToMultiByte MultiByteToWideChar wcscpy_s` + QtCore/QtGui symbols used verbatim by the the SDK fork sample.
Anything outside this list → §4.0 dynamic resolution, absence = report data.

## Changelog
- **v1.2** (QS+QT): QS = harvest-max (ladder fast-forward on surviving RAW-PASS export, honest status line, `probe=tailscan`/`probe=lba,..`, gated `mmc.dll 0x24000` CID/CSD on `MMCDisk` profile only). QT = honest stamp chain (`build_vbf.py` refuses a staged exe lacking the `v<VER>` literal after the CMake-CACHE 'QP' leak mislabeled the QR/QS packs; tile UI `v<VER>` is now field-trustworthy) + **NOR harvest** (`src/nor.c`, cfg `nor=1` human gate): raw `DRF1:`/`DRF2:` device dumps (CreateFileW + SetFilePointer(FILE_END) + paged ReadFile - FILE_END mandatory, geometry ioctls answer 0x28000002 on DRF), Melco `BackupData` key-walk via `NStorageLib.dll` behind a CLOSED 12-symbol read-side allowlist, `FMD1:`/`FTD1:` open-record; every destructive verb (FMD write/erase/lock family, NBackupData Write/Fill/ClearKey/DeleteKey/Restore, mmc CMD6) is banned at code-comment level; blob heads pass the VIN sieve; all lanes fail-open, pure read-side, device-manager handles (not the QI/QK store-handle class). Provenance: sasdallas/Sensus@f0abdad NORDumper + own DRF census (docs/analysis_thirdparty_emmc_dump_20261226.md, 2026-12-27 update).
- **v1.1**: import-surface discipline + `apisurface` step (launch-killer fix); real read chain replaces fake `IOCTL_DISK_READ_SECTORS` (documented `0x226404` ≤128×512 vendor path); §7 fallback reframed (OpenIHU spec-route); new `graphics` step (SGX/RGX + EGL + projection census) incl. `IVIExtension.dll` typo fix; opt-in capped file `collector` (M1.5); `packages` step promoted; dual distribution lanes (store primary / VBF fallback, PolyForm note); geometry-derived header blobs + schema'd report header (RTC+tick, sw_version); registry: `BlockDevice` + `Active` added; correct zip artifact name; **Appendix A gate-constant acceptance table** + **Appendix B import allow-list**; Q0 added for the observed SF status string.
- v1.0: initial spec.
