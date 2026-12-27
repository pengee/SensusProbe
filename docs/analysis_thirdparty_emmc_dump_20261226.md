# Third-party review: `ihu-emmc-dump` (elliotnash) — cross-intel for SensusProbe/M2

Reviewed 2026-12-26 at `D:\DEV\VS Projects\sensus\ihu-emmc-dump` (MIT repo,
self-described "almost entirely LLM-written", owner-tested on ONE 3.2). It is
a VBF tile that copies the **whole DSK0 eMMC user area (6560 MiB) to a USB
stick** in 1 GiB parts with CRC32 sidecars, and host tools to carve the OS
images out of the dump. PackageID `0xD4`; the author's ID map for this unit
ecosystem: `0xC1` Homebrew, `0xD2` SensusAuto, `0xD3` "IHU Probe" (their
measurement tool), `0xD4` the dumper. **Our `0x82` does not clash.**

Everything below labeled *their claim* is their evidence, not yet ours —
but several claims independently reproduce our field results, which raises
trust a lot.

## 1. Corroborations of our core findings (strongest value)

| Topic | Their claim / usage | Our field state |
|---|---|---|
| Raw-read primitive | `DeviceIoControl(h, IOCTL_DISK_READ=0x75C08, SG_REQ)`, `sr_start` **disk-absolute**, `sr_status` checked | QM confirmed identical primitive; disk-absolute LBAs confirmed |
| Handle discipline | `CreateFileW(L"DSK0:", GENERIC_READ, READ\|WRITE share, OPEN_EXISTING, 0, NULL)` — **no ReadFile on the disk handle**, only ioctls | We reach the same driver via `OpenStore` handles; our QI/QK lesson (no generic file APIs on store handles) mirrored independently |
| DSK0 geometry | 6560 MiB = **13,434,880 × 512** (SanDisk iNAND SEM08G) | QJ census `DSK0_.sectors = 13,434,880` — bit-exact match |
| Stick writes | plain `CreateFileW` GENERIC_WRITE + `FlushFileBuffers`, FAT32 1 GiB parts | same minimal-open lesson as QO |
| Safety posture | read-only ioctl allow-list in code, output-path guard (\UH only), view-only tile (no service ⇒ cannot boot-loop) | mirrors our QM design rules |
| VBF container | `vbf_version 2.5`, `ecu_address 0x1201`, part-number-style header | identical to our packaging |

## 2. New constants (fill our Appendix A directly)

### 2a. Per-store read ceiling — adopted into QR rev2
*Their claim* (measured via their IHU Probe on a 3.2, worked around in
`dump.c`): the **eMMC driver path accepts at most 4 sectors (2 KiB) per
`IOCTL_DISK_READ`**; page alignment does not raise the ceiling. Larger
requests fail. Their recovery ladder: retry chunk → halve → single sectors
→ zero-fill + count.

Cross-check with our data: QM read **16 sectors in one SG_REQ** fine — but
that was **DSK1_ (USB driver)**, not DSK0. Not a contradiction; the ceiling
is per-driver. Consequence for us: QR rev2's `sg_read_ladder()` now mirrors
their shape (fast path → per-sector with retries → zero-fill + report
`ce_head_bad_`/`ce_tail_bad_`/`ce_probe30_bad_`), so a 4-sector-capped DSK0
can no longer lose the trip.

### 2b. The "hole" is the OS tail — reframes probe30 and tail8
Their full-dump-observed region table (sectors, `SLOT = 0x400000 B = 8192
sectors`; 12-byte LE header `{sum32 over rest-of-slot, decoded size, frame
size}` + raw LZ4; same inner format the unit's VBFs use):

| region | top sector | size (sectors) | what |
|---|---|---|---|
| SWDL | 10,747,904 | 98,304 | recovery CE kernel, bank A |
| SWDL2 | 10,846,208 | 98,304 | recovery CE kernel, bank B |
| RAMIMAGE | 10,944,512 | 393,216 | main M-CPU WinCE OS, OTA bank A |
| RAMIMAGE2 | 11,337,728 | 630,784 (→ ends 11,968,512) | main OS, OTA bank B |

Our QJ store map: DSK0 partitioned sum ends at **10,713,088**, hole of
2,721,792 sectors to disk end — their regions sit **inside our hole**,
starting 34,816 sectors (17 MiB) after the last partition. The tail beyond
RAMIMAGE2 (11,968,512..13,434,879, ~716 MiB) is mapped by nobody — our tail8
still earns its keep (backup-GPT/HPA check).

**probe30 reframe:** our SensusCapture-RE constant LBA **11,763,712 =
RAMIMAGE2 top + 52 × 8192** exactly — on 3.2 it should land on a
frame-table slot boundary inside RAMIMAGE2, not on any 3.0-era structure.
QR rev2 decodes the 12-byte header on-device (`ce_probe30_fsize/usize/sum32`
+ `framehdr ok/fail` with their plausibility bounds) — a direct on-unit test
of their table. A `framehdr ok` from a *different car than theirs* validates
their NAND_MAP against independent hardware.

### 2c. Unreadable sectors near the start
*Their claim:* 16386 sectors "near the very start" wouldn't read even singly
— zeroed, counted, logged. Our DSK0 `head16` (with `ce_head_bad_`) will show
whether LBA 0..15 specifically survive (their README implies the MBR decoded
for them, so the bad run may start above 0). Unknown mechanism (vendor
read-protect?) — record it as a known zone, not a bug in our primitive.

### 2d. mmc.dll private (read-only) ioctl codes — hazard-list material
Ghidra-verified by them on SWDL 09.54, gated on profile `"MMCDisk"`
(via `IOCTL_DISK_DEVICE_INFO` = 0x71800):
* `0x24000` → 120 B = cached **CID (40 B) + CSD (80 B)** from mmcbus — exact
  eMMC part identity; a nice future DSK0 census field (QS candidate).
* `0x3C000` → ≥12 B = enhanced-area `{enabled, ENH_START_ADDR, size}` from
  cached EXT_CSD — could explain any user-area sizing surprises.
* **NEVER touch mmc.dll's CMD6 SWITCH ioctl** (device type 4, function 0):
  programs EXT_CSD partitioning — **one-time**. Add to our "forbidden
  opcodes" list (our allow-list never had it; now documented why).
They also warn: `twcache.dll` passes unknown codes to the wrapped driver,
and `k.ata_hdd.dll` has **private, dangerous** codes — do not probe ATA
drivers with unverified codes. (Strong addition to our fail-closed ioctl
policy rationale.)

### 2e. ATA HDD (DSK2) unlock — the locked-disk mystery has a mundane answer
*Their claim:* the HDD is ATA-security-locked; `k.ata_hdd.dll` unlocks at
boot with a **fleet-wide hardcoded password**: the driver stores a 32-byte
ASCII constant and sends its **bitwise complement** as the ATA SECURITY
password (USER id 0; MASTER = 26-byte prefix + `"Master"`). Their
`tools/ata-password.py` finds the constant in a full DSK0 dump (~5.5 GB in,
inside the NK tail) and prints the binary password. **Not duplicated here on
purpose** — this is a fleet-wide secret; the repo reference suffices. Rules
they state: SECURITY UNLOCK (0xF2) only, never DISABLE/ERASE, ~5 wrong tries
hard-lock until power cycle.
Implications for us: (a) explains why the unit must boot to read the HDD —
M1.5's in-car file collection stays the right approach; (b) offline PC-side
HDD forensics is possible with that password + any SATA adapter, should we
ever pull the drive; (c) do NOT publish or reuse the password beyond our own
car.

### 2f. NANDMemoryMap / Diag.exe (context for later static work)
35 named regions (SWDL, NAVI, SHCORE, SNAPSHOT*, RAMIMAGE[2]_A/_B,
APPIMAGE1/2, SPEECH_DB, FRSOUND, ANCPARAM, ANIMATION*, SCREEN*, FPGA2), each
A/B; live bank chosen by a **NOR boot selector** (not in any image); the real
offset table is in the QSPI/NOR bootloader — Diag.exe's table is filled at
init. Useful when we eventually static-analyze RAMIMAGE modules (which QR's
probe30 cross-check will have confirmed).

## 3. Discrepancies / open questions
1. **4-sector ceiling**: **SETTLED (QZ field, 2026-12-27): no ceiling on our
   DSK0.** Full-run tier counts `tiers 4s=3354622 1s=6` — the 4-sector path
   served 3.35M chunks (the entire device except the protect zone); per-sector
   recovery fired only at the zone's window edges (6 sectors rescued), and
   their claimed 4-sector fast path matches our experience. A 256 KiB ladder
   would buy nothing here.
2. Whether their bad-sector zone includes LBA 0 (see §2c).
   **CONFIRMED OURS (QY field, 2026-12-27):** zone starts ABOVE 0 - the
   first two capture attempts zero-filled exactly 1017 sectors then died at
   a fully-unreadable 256 KiB window (= 505 partial + 512 window, so zone
   start LBA % 512 == 7; LBA 0..6 readable). QZ applied their adopted
   §4 policy for real and the zone is now MEASURED ON OUR UNIT: the completed
   run zero-filled `16386` sectors with `first bad LBA=0x00000007
   err=0x00000009` — byte-for-byte their §2c zone size (16386) and start
   signature (LBA %512 == 7). Accounting closes: 4098 failed 4-sector
   windows x4 = 16392 = 6 recovered-via-1s + 16386 zero-filled; liveness
   probes past the window answered alive every time, zero aborts, capture
   completed with the full closed set. Their zone claim: fully reproduced.
3. Their `disk_open` uses `CreateFileW("DSK0:")` (no storeapi at all). We
   have proven `OpenStore` + ioctl on 3.2 (QM, DSK1_). Both paths presumably
   reach the same driver; for M2 prefer **our proven path** (OpenStore),
   noting the CreateFile variant as an independently-worked second route.
4. Their dump reportedly ran 15–40 min on 4-sector chunks with the tile
   open — a live data point for M2's budget expectations (a full DSK0 via
   our stick pipeline is plausible, not just theoretical).

## 4. Patterns adopted / backlog
* **Adopted (QR rev2):** chunked read ladder + bad-sector counts; probe30
  frame-header on-device decode.
* **Backlog (QS):** CID/CSD census fields via `0x24000` behind a strict
  `MMCDisk` profile gate; optionally `0x3C000`. Allow-list grows by exactly
  two read-only codes, both third-party Ghidra-verified.
* **Backlog (M2 hand-off):** resumable 1 GiB part files + CRC sidecars;
  zero-fill-and-count instead of abort; their `disk_profile` gate pattern.
* **Policy:** never vendor their (or any) Volvo-derived images; ATA password
  stays a reference, not a copy; their repo is external input — cite, don't
  absorb.

---

## Update 2026-12-27: second external source - sasdallas/Sensus@f0abdad "NORDumper"

The community reports that "a modified ihu-emmc-dump dumps the NOR" are now
plausibly explained by a *different* base: Samuel Stuart shipped a working NOR
dumper inside his Sensus SDK (`tools/NORDumper`, PackageID 0x114, 2026-12-26
13:26). It never touches `ihuemmc` primitives - the NOR lives behind the Melco
**DRF driver** and the **NStorageLib** backup subsystem:

* Raw lane: `CreateFileW(L"DRF1:") -> \UH10\BKUPDATA.BIN` and
  `CreateFileW(L"DRF2:") -> \UH10\NOR.BIN`; size via `SetFilePointer(FILE_END)`
  (geometry ioctls unsupported), 4 KiB paged `ReadFile`, zero-fill on error.
* Key lane: `LoadLibraryW("NStorageLib.dll")` + `GetProcAddressW` on 12 mangled
  C++ entry points (Unicode-only GPA trap documented) walking
  `NBackupHandlerProxy::Instance()` -> area managers 0..63 (`NBackupDev`:
  FlashSect/Cyclic/Shutdown/Image/FlashPart/SD/AU) -> per-key
  `OpenKey/GetKeySize/Seek/Read` -> `areaNN_<key>.bin`.
* `NStorageLib` also exposes `NBlockDevice` (Open/Read/Seek/GetSectorSize/...)
  and richer area types (`NBackupKeyInfo`: areaId/keyName/offset/size).

Our own telemetry (20261226 captures, `step_flash` DRF open-matrix)
corroborates the shape and adds two facts his code cannot see:
`DRF1:` opens (`share_rw`) but every disk-class geometry ioctl answers
`0x28000002` - so the FILE_END sizing is not a shortcut, it is the only path;
and `DRF2:` answers `0x37 ERROR_SHARING_VIOLATION` in all modes on our unit -
an exclusive holder exists, so the raw NOR lane may be a door that is sometimes
locked (his dumper asks "Continue?" - the author knew). `FMD1:` (active,
`Drivers\BuiltIn\FMD`) turned out to be the WinCE FMD *driver-internal* FAL
interface (C:\WINCE700 `public\COMMON\oak\inc\fmd.h`: FMD_Init/ReadSector +
LOCK/SET-family ioctls, no app-side read surface) - demoted to open-record.

Adopted (cited, not absorbed): both lanes are reimplemented in our
`src/nor.c` (QT) under the `nor=1` human gate with our caps/CRC/PII-sieve
discipline and a CLOSED read-side symbol allowlist; every write/erase/lock/
delete symbol is banned in code comment (CMD6 ritual). Same policy as the
ihu-emmc-dump review: third-party repos are external input - never vendored,
their Volvo-derived content never committed.

