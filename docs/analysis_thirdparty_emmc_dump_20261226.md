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
1. **4-sector ceiling**: not yet measured on our unit's DSK0; QR rev2's
   ladder makes capture success independent of the answer, and the report
   will show which path was used (fast path vs per-sector: inferable from
   `ce_*_bad` presence + blob CRCs).
2. Whether their bad-sector zone includes LBA 0 (see §2c).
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
