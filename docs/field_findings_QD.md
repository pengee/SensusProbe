# Field findings — SensusProbe QD on the Volvo IHU 3.2 (run 20261225-202031)

Source capture: `capture/sensusprobe-20261225-202031-QD/` (3/3 files verified).
Comparison values: `SensusCapture-RE/ANALYSIS.md` (3.0). Gate IDs refer to Appendix A of the design spec.

**Validity caveat:** in QD, `api_init` passed narrow names into the macro-mapped
`GetProcAddressW` (`#ifdef UNDER_CE → GetProcAddressW`, winbase.h). So EVERY
`api_absent` in this capture is an artifact, not a fact — including the E1/E3/N3/N4
entries below. Fixed in QF (manual ASCII→WCHAR conversion, no new imports).
Everything *else* below came from statically-imported APIs and is real.

## Storage map (real, high confidence)

Registry + handle-open evidence:

| Device | Backing (Drivers\Active) | Open | I/O result |
|---|---|---|---|
| DSK0: | `Drivers\BlockDevice\MMC1` — **twcache.dll → TargetDll mmc.dll**, Profile MMCDisk, `Ioctl: 4` | **share_rw OK** | ALL ioctls `0x57` (INVALID_PARAMETER); `ReadFile(512B)=0x57`; vendor `0x226404=0x57` |
| DSK1: | `Drivers\USB\ClientDrivers\Mass_Storage_Class\6` (USB stick) | share_rw OK | `0x32` (NOT_SUPPORTED) on ioctls + read |
| DSK2: | `\Drivers\RSMLD\ClientDrivers\Class\ATA_HDD` (**physical HDD!**) | share_rw OK | `0x32` everywhere |
| DSK3: | `RSMLD\Class\DMARamDisk` | share_rw OK | `0x57` everywhere |
| DSK4: | (no Active entry — stale interface?) | share_rw OK | `0x32` everywhere |
| DSK5–9 | — | fail | `0x37` SHARING_VIOLATION (present, held) |
| DSK10–31 | — | fail | `0x02` FILE_NOT_FOUND (absent) |
| HDK0–3 | — | fail | `0x37` (present, held) |
| MMC0–3 | — | fail | `0x37` (present, held) |
| DRF0, DRF2–7 | — | fail | `0x37` |
| DRF1: | DRF driver (BuiltIn: DRF.dll, Prefix DRF) | share_rw OK | `0x28000002` on all ioctls (customer code 0x28, NOT_SUPPORTED) |

Volumes: `\SD2` 0.67 GB, `\SD3` 3.2 GB, `\HDD2` **69.4 GB** (largest — likely the
ATA HDD user area; 3.0 constant was 6 928 990 208, factor-10 apart → 3.2 grew),
`\HDD3` 12.9 GB (Qt apps), `\HDD4` 8.0 GB (VBF Lane B), HDD5–9 2.7/1.6/2.1/1.07/2.1 GB,
`\UH10` 8 GB stick (selftest ok, export target). `mapping_survey` found nothing raw-readable.

**Why SensusCapture 3.0 (`SF`) died in `openDisk()` on 3.2 — now explained:**
the 3.0 sequence `CreateFile(DSK0:) → IOCTL_GET_GEOMETRY/LENGTH → ReadFile(MBR)`
breaks immediately: geometry/length/read all fail even though the open succeeds.
On 3.0 those ioctls answered (MBR crc `DEDD244A` was readable). 3.2 inserts
**twcache.dll as the block-device Dll in front of mmc.dll** (`Ioctl: 4` filtering
mode) — the raw-disk passthrough that 3.0 relied on is gone/restricted.

**Prime hypothesis (drives the QF experiment): 4Kn media.** page_size=4096,
`0x57` on 512B access but clean opens. QF adds: read-size ladder 512/1024/2048/4096
(working size becomes bps), special 3.0 LBAs read by **byte offset** (`lba*512`) via
aligned window reads, and attempts special LBAs even with unknown total length.

## OS / platform (real)

- Windows CE 7.0 (major 7, minor 0), **build 2824**, oem_id 5, ARM v7 (arch 5,
  level 7, rev 2), **4 cores**, RAM 2 177 282 048 B (~2 GiB), 30 % loaded, page 4 KiB.
- `\Windows` images dated 2020-01-09; `HMIManager.exe` 2020-01-29 (50.5 MB!).
- GPU: `\Windows\DDI_RGX.dll` present → **PowerVR Rogue**. GL strings were empty in
  QD (captured on non-exposed context; fixed in QF → expect vendor/renderer next run).
- Qt runtime on `\HDD3\Qt\Essential`: **debug (`d`) builds** — `Qt5Cored.dll` …,
  all apps declare `QtVersionRequirement: 511` (Qt 5.1.1 on device; SDK headers 5.1.0 work).

## Installed Qt packages (real)

| PackageID | App | Notes |
|---|---|---|
| 0x00000005 | Weather 150200 (32443904AA) | 1763 files |
| 0x00000011 | LocalSearch 150200 (32443396AA) | 2041 files |
| 0x00000017 | Volvo Cars App 150200 (32479002AA) | 1541 files |
| 0x00000081 | **Sensus Capture v1 (Debug)** | still installed; reader-DLL landing checks pending QF (census was broken) |
| 0x00000082 | **SensusProbe v1 (Debug)** | QD overwrite-install worked (tile renamed, M0 orphan `SampleQt.exe` remains) |

`\HDD3\_Qt` does **not** exist on 3.2 (`root_open: 0x02`) — the 3.0 path moved/never existed.

## CarPlay / Android side (incidental)

`\SD2\APL`: `DiPO.exe` 799 KB + `DipoClient.dll` 695 KB + `AndroidAuto.exe` 1.7 MB
(dated 2011-01-01 = RTC-default stamp). `\Windows`: `DipoSourceFilter.dll`,
`DecoderFilterH264.dll`, `DTDVideoRenderer.dll`.

## Run integrity

- No `crash_*` sections, export `3/3 verified`, DONE.txt present → C2 containment
  held on the real target under a far messier workload than M0.
- Stick log appended (session marker OK).
- UI: state text printed over the title (fixed QF), progress repainted only on
  QtArbiter `did` events → looked frozen until panel switch (fixed QF: 400 ms
  auto-refresh while worker runs + final frames).

## Gate table impact (Appendix A)

| Gate | QD result | Status after QD |
|---|---|---|
| E1 `GetUserKData` exists | reported absent — **artifact** | re-measure QF |
| E2 `CreateFile(DSK0:)` | **OK, share_rw** | answered: YES |
| E3 geometry/length ioctls on DSK0 | reported api_absent (artifact for devmgr ones) — the ioctls themselves **failed 0x57** | answered: NO (fails) |
| E4 sector0 ReadFile 512B | **fails 0x57** | answered: NO with 512; QF ladder tests 4Kn |
| E5 first failing gate in SF | SF `openDisk()` — consistent with E3/E4 failing at once | corroborated |
| E6 MBR crc `DEDD244A` compare | not measurable (no read) | blocked on E4 → QF ladder |
| N1 stick enumeration `\UH*` | **works** (`\UH10`, selftest ok) | answered: YES |
| N2 vendor read `0x226404` | **fails 0x57** | answered: NO |
| N3/N4 devmgr-by-handle / partition info | api census artifact | re-measure QF |
| Q0 manifest key form | real manifests use `Key = value` (space before `=`) — harness caught | fixed in code already |
| G1 graphics GL strings | empty (capture-context bug) | re-measure QF |

## Next-round expectations (QF)

1. `apisurface` populated → true 3.0→3.2 API delta (esp. toolhelp, GetUserKData,
   GetVolumeInformationW, MoveFileExW, SetFilePointerEx).
2. `gpu_live` populated (PowerVR strings) + `GetCurrentProcessId=resolved`.
3. `readfile_ladder_ok_size: 4096` on DSK0 (+ `bps_used: 0x1000`, sector0/GPT/special-LBA
   data appearing) would prove the 4Kn path → **M2 capture tool is unblocked**.
   Failure mode is equally informative (twcache blocks all raw reads ⇒ M2 needs a
   different injection point, e.g. a driver-stack change package or RSMLD angle).
4. `inventory.json`/`manifest.json` parse strictly (host-locked).
5. `run_summary` tail always present.
