# SWDL frame-table protocol — IHU 3.2 eMMC tail

**Track C analysis, 2026-12-26.** Inputs: the seven 4 KiB frame-header captures from run
`sensusprobe-20261227-003726-QX` (`DSK0_0_prb.bin` … `DSK0_6_prb.bin`, plus `DSK0__head16.bin`,
`DSK0__tail8.bin`, `DSK0__probe30.bin`), the assigned RE target
`sys_cfg_flashlite4_arm.dll.bin` (IDA/Hex-Rays), and the vendored community decoders in
`ihu-emmc-dump/tools/lib/`. Output: `tools/swdl_frame_validate.py`.

Evidence classes used below:

| tag | meaning |
|---|---|
| **[P]** | **Proven here** — reproducible from our own captures with `tools/swdl_frame_validate.py` |
| **[C]** | **Corroborated** — community code that demonstrably unwraps real 3.2 dumps (`ceframes.py`, `extract-regions.py`); independent of our read path |
| **[I]** | **Inferred** — reasoned from the above, not directly verified by us |

> PII: no string literal from any capture or from the DLL is quoted here. Strings are
> referenced by offset/RVA and by *kind* only. The VIN-like field at file offset 3,665,919 of
> the DLL was never read out or reproduced.

---

## 0. Headline

1. The tail of `DSK0:` holds **fixed 4 MiB slots**, each a **12-byte header**
   `{sum32, usize, fsize}` followed by a **raw LZ4 block**; the concatenation of every slot's
   decoded output is a flat Windows CE 7 ROM (`nk.bin`). **[P]+[C]**
2. The payload starts at slot offset **0x0C**, not after any longer header, and there is
   **no magic word anywhere** — locating frames is a gate-chain problem, not a search. **[P]**
3. Payload codec is **LZ4 block format** (not zlib/deflate, not LZO). Observed
   `usize/fsize` = 1.892…1.899 across the four real frames. **[P]**
4. `sum32` is an **additive 32-bit sum of little-endian words over the whole rest of the slot**,
   so it **cannot be verified from a 4 KiB capture** — a full 4 MiB slot read is required. **[P]**
   (range/algorithm **[C]**, settled on-device by the variant table in the tool.)
5. Of the 7 tailscan run-starts: **4 are real frames** (SWDL, SWDL2, RAMIMAGE, RAMIMAGE2),
   **3 are false positives** of the plausibility heuristic; the LZ4 self-parse gate rejects all
   three cleanly and accepts all four. **[P]**
6. **`flashlite4_arm.dll` is not a flash/SWDL writer.** It is Adobe **Flash Lite 4** (a SWF
   media runtime). The component that writes these frames is still unidentified. **[P]**

---

## 1. Assigned RE target: `flashlite4_arm.dll` is a red herring

IDA (ARM32 WinCE PE, auto-analysis complete; DB kept outside the repo under
`%LOCALAPPDATA%\Temp\opencode\swdl\`):

| property | value |
|---|---|
| file size / MD5 / SHA-256 | 3,989,504 B / `5640bbc9…` / `a6913647…cc47d117` |
| image base / size | `0x10000000` / `0x3D2000` |
| segments | `.text` `0x10001000-0x102E0000` (rx), `.rdata`, `.idata` (0x1D4 B), `.data`, `.pdata` |
| functions / strings | 14,276 / 6,584 |
| exports (ord 1-8) | the eight `FI_*` names, identical to `SasdallasSensusSDK/def/flashlite4_arm.def`; `DllEntryPoint` at `0x102C9A64` |

Why it cannot be the frame writer **[P]**:

* `FI_GetVersion` (`0x10127960`) decompiles to a `return` of a four-part runtime version string
  at RVA `0x2F6700` — an Adobe SWF runtime version, not an OEM build tag.
* Imports: **116 total, all from `COREDLL`**. The only file-adjacent imports are `fopen` and
  `SystemTimeToFileTime`. There is **no `CreateFile`, no `WriteFile`, no `DeviceIoControl`,
  no storage/`DRF_*` import** — the module physically cannot open `DSK0:` or issue a storage
  or DRF ioctl (`include/sensus/drf.h` in the SDK is the separate `DRF.DLL` NOR surface,
  `DRF_Open/Read/Write/Seek/IOControl`; this DLL does not import any of it).
* String classes present: SWF tag/atom names (e.g. RVA `0x2ED97A`, `0x315624`), RTMP/`Net*`
  status strings (`0x30190C`, `0x303040`), a product-tag string at RVA `0x2F62E4`, and an
  embedded inflate/deflate (zlib) name set at RVAs `0x31C276` / `0x33F0DF`.
  That is a media runtime with a bundled decompressor for compressed SWF — it explains the
  "flash" in the filename and nothing more.

Consequence: the frame protocol below was **not** recovered from this binary. It was recovered
from the captured slot bytes + independent community decoders. Identifying the writer needs a
module inside the SWDL kernel image itself (see §8).

---

## 2. Where the frames live (our unit, `DSK0:` = 13,434,880 sectors, 512 B)

MBR (`DSK0__head16.bin`, signature `0xAA55`, no GPT — LBA 1 is zeroed) **[P]**:

| part | type | start | end (excl) |
|---|---|---|---|
| 1 | 0x0B | 34,816 | 1,835,008 |
| 2 | 0x0B | 1,835,008 | 3,145,728 |
| 3 | 0x0B | 3,145,728 | 4,456,448 |
| 4 | 0x0B | 4,456,448 | **10,747,904** |

Tail = **10,747,904 … 13,434,879** = 2,686,976 sectors = **328 slots of 4 MiB exactly**,
no backup GPT in the last 8 sectors (all zero) **[P]**.

Region map (names/ids from the `NANDMemoryMap` in the SWDL `Diag.exe`, per community **[C]**;
offsets are the observed frame-table starts, confirmed by our independent on-device scan **[P]**):

| region | start LBA | slots (alloc) | end LBA | our evidence |
|---|---|---|---|---|
| `SWDL` (id 0x09) — recovery kernel, bank A | 10,747,904 | 12 | 10,846,208 | frame 0 **[P]** |
| `SWDL2` (id 0x0c) — recovery kernel, bank B | 10,846,208 | 12 | 10,944,512 | frame 1 **[P]** |
| `RAMIMAGE` (0x39/0x3f) — main CE OS, OTA bank A | 10,944,512 | 48 | 11,337,728 | frame 2 **[P]** |
| `RAMIMAGE2` (0x3c/0x42) — main CE OS, OTA bank B | 11,337,728 | 77 | 11,968,512 | frame 3 **[P]** |
| unmapped by the community table | 11,968,512 | 179 | 13,434,880 | ~716 MiB, unexplored |

* Every region start is an exact multiple of 8,192 sectors (4 MiB) and the four allocations are
  contiguous **[P]**.
* Frames 4/5/6 (LBA 11,804,672 / 11,829,248 / 11,927,552) are **slots 57 / 60 / 72 of
  RAMIMAGE2** - i.e. *past* that region's last valid frame on this unit **[P]**.
* `probe30` LBA 11,763,712 = RAMIMAGE2 + 52 slots: **not a frame** here (field sanity fails,
  `fsize=0xD4092132`) **[P]**. Its blob is 81.5 % zero bytes whose first 64 bytes disassemble as
  a chain of Thumb conditional branches — leftover tail-of-code data, not a slot header **[P]**.
  So RAMIMAGE2's table ends before slot 52 on our unit **[P]**.

---

## 3. Frame header struct

Slot = fixed **0x400000 B (8,192 sectors)**. Header = **12 bytes**, all fields `u32` LE:

| off | size | field | meaning | class |
|---|---|---|---|---|
| `0x00` | 4 | `sum32` | additive checksum of the slot's LE words **after this field**, i.e. `slot[0x04 : 0x400000]` (§4) | **[C]** + device-consistent **[P]** |
| `0x04` | 4 | `usize` | size the LZ4 block decodes to (bytes) | **[P]** |
| `0x08` | 4 | `fsize` | bytes of the slot in use = 12-byte header **+** LZ4 block; the block occupies `[0x0C, fsize)` | **[P]** |
| `0x0C` | `fsize-12` | payload | raw LZ4 block (§5) | **[P]** |
| `fsize` | `0x400000-fsize` | padding | fixed-size slot padding; **covered by `sum32`** | **[P]** that it exists (fsize < slot), content unknown |

Properties, with the evidence that establishes each:

* **No magic, no signature, no version, no frame index, no CRC32 field.** The first byte after
  `fsize` is the *first token byte of the LZ4 stream*: at slot offset `0x0C` the four real frames
  all carry the identical 12 bytes `5F FE 03 00 EA 00 01 00 28 DF 45 43` (stream, not fields)
  that decode to the identical first bytes of their ROM images; interpreting them as header fields produces nonsense constants (`0x0003FE5F`,
  `0x000100EA`, `0x4345DF28`) that are identical across frames only because the *image heads* are
  identical. **[P]**
* **One copy of the header only** — no mirror, no footer, no per-region index inside the tail.
  Nothing in the captured 4 KiB window carries a second `{sum32,usize,fsize}` triple, and frame
  order is simply LBA order. **[P]** for the window; **[C]** for the whole slot (the community
  unwalker needs nothing else to rebuild byte-exact `nk.bin`s).
* **Payload start = 0x0C, proven by brute force.** Decoding the window as an LZ4 block from every
  offset in `0x00…0x120`: only `0x0C` and `0x15` (a sequence boundary *inside* the stream) parse
  ≥ 4,000 bytes without a structural error, and only `0x0C` yields an image whose word 0 is an
  ARM branch landing on `0x1000`. All other offsets fail within a few sequences. Same result on
  all four real frames. **[P]**
* **Region/frame arithmetic:** `usize` ≈ 7.9 MB > 4 MiB slot, so an image necessarily spans
  several slots; a CE ROM with 307 (SWDL) / 407 (RAMIMAGE) modules is ≫ 7.9 MB, so each region
  holds *many* frames — up to 12 / 12 / 48 / 77 by allocation. **[C]**/**[I]**
* **Erase-block alignment:** none is visible or needed at this layer — the tail is written as
  4 MiB slots of 512-byte sectors through the CE storage driver; eMMC FAT handles real erase
  geometry internally, and nothing in the header refers to an erase block. **[I]**

---

## 4. Checksum

```
sum32 = ( Σ  u32_le( slot[4 + 4k ] ) )  mod 2^32        k = 0 … (slot-4)/4 - 1
        with a zero-padded tail if the range length is not a multiple of 4
```

* Range **starts at 0x04** (so it covers `usize`, `fsize`, the LZ4 block **and the padding**) and
  **ends at the slot end** `0x400000`. All region allocations are slot-aligned, so there is no
  truncation case at a region's last frame. **[C]**, arithmetic check **[P]**
* It is a plain additive word sum — **not** CRC-32, **not** byte-wise. Note the word
  granularity: a byte-rotated or byte-summed variant will *not* match. **[C]**
* **Not verifiable from our captures.** With 4 KiB we hold 0.1 % of the checksummed range. Worse,
  no checksum confined to our window is even possible: frames 0 and 1 differ in only 20 bytes of
  the first 4 KiB, and the word-sum delta of that window is `0x024550AE`, while their stored
  fields differ by `0x05F7278C` — so **the checksummed range provably extends past 4 KiB** **[P]**.
  (The upper end — the slot end — is the community rule **[C]**; our reads cannot yet pin it.)
* `tools/swdl_frame_validate.py` therefore prints, on a full slot whose stored `sum32` disagrees,
  a variant table (`sum32 slot[4:slot]`, `sum32 slot[4:fsize]`, header-inclusive, `crc32` ×2)
  and flags any variant that matches. One full slot read on the next capture definitively settles
  the rule; nothing else about the format is sensitive to it.

There is **no per-chunk CRC** inside a slot: the LZ4 block is not sub-framed (no block headers,
no magic, no per-block checksums) — see §5. **[P]** for the window. The only outer integrity
layer is this single per-slot `sum32`.

---

## 5. Payload codec: raw LZ4 block

Identification evidence **[P]**:

* The window at `+0x0C` parses as an LZ4 block end-to-end: 836 sequences over 4,083 bytes
  (frames 0/1), 610 sequences (frames 2/3), with **every match offset pointing inside the
  already-produced history** — the one structural invariant that random/compressed-by-another-
  codec data violates immediately (see §6 gate table: the three false positives die at
  block offsets 1, 9 and 3).
* Decoded output is a coherent Windows CE ROM head:
  * image word 0 = `0xEA0003FE` = `B #0x1000` (entry branch) — all four frames;
  * at `+0x1000`: `BL` → `B #0x7A08` (frames 0/1) / `B #0xC728` (frames 2/3), then
    `MOV R0,#0xD3 / MSR CPSR_c,R0 / MOV R0,#0 / MCR p15,0,R0,c1,c0,0` and a set/way
    cache-clean loop built on `CLZ` — textbook WinCE OAL startup (SVC mode, IRQ/FIQ off,
    MMU/cache off);
  * a WinCE kernel-module name string at decoded `+0x10EC` (frames 0/1) / `+0x1700`
    (frames 2/3), a second kernel-module name class at `+0x2A38` / `+0x30C0`, and UTF-16
    diagnostic strings further in. (Kinds only, per the PII rule.)
* No container magic precedes the block (`0x184D2204` LZ4-frame, `ZV`, etc. absent) and no
  block-size field exists ⇒ **LZ4 *block* format**, block boundary = `fsize`, 16-bit match
  offsets ⇒ standard ≤ 64 KiB window. **[P]**
* zlib/deflate is **not** in play on this path. (The only zlib we find in the whole investigation
  is the inflate bundled inside Flash Lite, §1 — unrelated.) **[P]**

Local ratio in the head window is high (4.23× on frames 0/1) because the ROM head is a 4 KiB
zero run; the slot-wide ratio from the headers is 1.892-1.899.

Cross-check on the A/B banks (decoded prefixes, our captures) **[P]**:

| pair | common decoded bytes | differing | first difference |
|---|---|---|---|
| frame 0 vs 1 (SWDL / SWDL2) | 17,258 | **15** | image `+0x44` |
| frame 2 vs 3 (RAMIMAGE / RAMIMAGE2) | 12,920 | **39** | image `+0x44` |
| frame 0 vs 2 (recovery kernel vs main OS) | 12,920 | 5,545 | image `+0x44` |

So each A/B pair carries the *same build*, and the two banks differ only inside a small
structure at image offset `+0x40` (which repeats a 3-byte value twice, then flag bytes) — the
only per-bank stamp visible in the image. Kernel module-name strings sit at decoded `+0x10EC`
(recovery kernel) / `+0x1700` (main OS), a second module-name class at `+0x2A38` / `+0x30C0`.

---

## 6. Finding and validating frames in a full dump

There is no magic to search for, so the reader walks the tail on the 4 MiB grid and applies, in
order (cost first, power second):

| # | gate | cost | measured on our 7 captures |
|---|---|---|---|
| G1 | field sanity: `12 < fsize ≤ 0x400000` and `0 < usize ≤ 64 MiB` | 12 B | passes **7/7** — useless alone (this is exactly why the on-device tailscan produced 3 false positives) |
| G2 | **LZ4 self-parse** of `[0x0C, min(fsize, window))`: every match offset must point back into produced history; truncation-at-window-edge is *not* failure | ≤ 4 KiB | passes **4/7**; rejects 4/5/6 at block offsets 1, 9, 3. Also rejects random data carrying a plausible header (tested) |
| G3 | decoded-prefix shape: word 0 is an ARM `B`/`BL` to a 4 KiB-aligned entry (observed `0x1000`) | ≤ 4 KiB | passes **4/7**; kills the alternate clean-parse start at `0x15` |
| G4 | `sum32(slot[4:0x400000]) == sum32` | **full 4 MiB slot** | 0/7 attempted (we hold 4 KiB); authoritative gate for a full dump |
| G5 | strict decode and `len(decoded) == usize` | `fsize` bytes | not attempted (needs `fsize`) |

Algorithm for a capture tool / analysis pass:

```python
SLOT = 0x400000; SEC = 512
for slot_lba in range(10747904, total_sectors, SLOT // SEC):     # 4 MiB grid over the tail
    h = read(slot_lba, 12)                # 1 sector is enough for G1
    sum32_f, usize, fsize = unpack("<3I", h)
    if not (12 < fsize <= SLOT and 0 < usize <= 64<<20): continue          # G1
    win = read(slot_lba, 4096)
    if not lz4_selfparse(win, 12, min(fsize, len(win))): continue          # G2
    if not arm_entry_shape(lz4_partial_decode(win)): continue              # G3  (drop for
                                                                           #   non-ROM frames)
    slot = read(slot_lba, SLOT)                                            # 8192 sectors
    if sum32(slot[4:]) != sum32_f: continue                                # G4
    region_run.append(slot_lba)          # frames are contiguous inside a region:
                                         # a run of SLOT-spaced hits == one region
```

Practical notes **[P]**/**[I]**:

* Start the walk at `max(MBR partition end)` — on 3.2 that is *exactly* `SWDL` (10,747,904), so
  a device-side scan that steps 8,192 sectors from the last partition end covers the whole OS
  tail in 328 single-sector reads (this is what `probe=tailscan` does).
* Coalesce SLOT-spaced hits into runs = regions, **and record run lengths**. The current device
  build records only run *starts* (`ce_scanN_start`), so our captures cannot say how many frames
  each region actually has — that number is worth having (see §9).
* A frame in the *middle* of a region is indistinguishable from the region's first frame; region
  identity comes from the position in the map above (the real table lives in NOR/QSPI boot
  geometry, not in the image) **[C]**, and which bank is live is a NOR *Boot Selector* value, not
  an image property **[C]**.
* The full-frame byte range to verify one frame is **`slot_lba … slot_lba + 8191`**
  (4 MiB). The tool prints exactly this for each frame it cannot conclude on.

---

## 7. Frame inventory — the seven captured run-starts

| # | LBA | byte offset | region / slot | `sum32` | `usize` | `fsize` | pad | usize/fsize | verdict |
|---|---|---|---|---|---|---|---|---|---|
| 0 | 10,747,904 | 0x148000000 | SWDL slot 0 | `0x45BCB474` | 7,934,674 | 4,191,481 | 2,823 | 1.8930 | **FRAME** (G1-G3 pass; G4 needs slot) |
| 1 | 10,846,208 | 0x14B000000 | SWDL2 slot 0 | `0x4BB3DC00` | 7,936,591 | 4,193,641 | 663 | 1.8925 | **FRAME** |
| 2 | 10,944,512 | 0x14E000000 | RAMIMAGE slot 0 | `0x26CAAE16` | 7,962,408 | 4,191,957 | 2,347 | 1.8994 | **FRAME** |
| 3 | 11,337,728 | 0x15A000000 | RAMIMAGE2 slot 0 | `0xFBC32B60` | 7,946,324 | 4,192,025 | 2,279 | 1.8956 | **FRAME** |
| 4 | 11,804,672 | 0x168400000 | RAMIMAGE2 slot 57 | `0xFFFFFFFD` | 3 | 65,533 | – | 0.0000 | **NOT A FRAME** — LZ4 offset invalid at block +1 |
| 5 | 11,829,248 | 0x169000000 | RAMIMAGE2 slot 60 | `0x00160057` | 1,376,349 | 1,966,178 | – | 0.7000 | **NOT A FRAME** — LZ4 offset invalid at block +9 |
| 6 | 11,927,552 | 0x16C000000 | RAMIMAGE2 slot 72 | `0x00016956` | 49 | 2,836 | – | 0.0173 | **NOT A FRAME** — match offset 0 at block +3 |
| — | 11,763,712 | 0x167000000 | `probe30` (RAMIMAGE2 slot 52) | `0x6312D109` | 590,074,377 | 3,557,368,114 | – | – | **NOT A FRAME** — G1 fail |

Checksum verdict on the 7 headers: **0/7 verifiable** with 4 KiB captures (by construction, §4);
**4/7** clear every gate that can run on 4 KiB and **3/7** are refuted at ≤ 4 KiB. All reads were
re-run across 5 separate capture runs (QO/QT/QV/QW/QX) with byte-identical SHA-256 for every
overlapping blob, so the captures are a stable read, not a fluke **[P]**.

What the frames *are*: SWDL/SWDL2 = the software-download **recovery kernel** (307 modules,
carries the dealer service tools), RAMIMAGE/RAMIMAGE2 = the **main M-CPU Windows CE 7 OS**
(407 modules), A/B OTA banks **[C]**. Locally we corroborate the class: each frame's decoded head
is a WinCE ROM entry stub with kernel module-name strings **[P]**.

---

## 8. Who writes the frames — still open

`flashlite4_arm.dll` is excluded (§1). Remaining candidates, in the order I would chase them:

1. **Inside the SWDL recovery kernel** (`Diag.exe` / `UGW.exe` per the community `NANDMemoryMap`
   finding): that kernel is itself stored in these slots, so its writer code is in the very
   images we can unwrap once we can read a whole region. Nothing in the FAT partitions is it.
2. **The QSPI/NOR bootloader**: the community's note is that the absolute offsets "live in the
   QSPI bootloader too". Our `nor_drf1.bin` (12 MiB, `crc32 0xE4062B49`) and the 40 backup-area
   blobs are captured but not yet mined for a `NANDMemoryMap`-shaped table or the Boot Selector.
3. **A PC-side factory/dealer path** (UDS/CAN or a dedicated download mode) — consistent with the
   region name "software download" and with the absence of any writer on the HMI filesystem.

Reading `include/sensus/drf.h` (SDK) rules nothing in and nothing out: `DRF.DLL` exposes
`DRF_Open/Read/Write/Seek/IOControl` for the **NOR data-resident-flash** areas, a different store
from the `DSK0:` user-area slots that carry these frames. **[P]**

---

## 9. Implications for M3 (capture) — what to read per frame

**Restore-verify needs the whole slot, not the payload.** `sum32` covers `slot[0x04:0x400000]`,
which includes the padding past `fsize`; and any future *write* must preserve or recompute over
that padding, because the checksum is over it (this is also why a partial-slot rewrite is only
safe if you keep the slot's original tail bytes).

Per real frame, minimum useful read set:

| purpose | read | size |
|---|---|---|
| identify + G1-G3 (already have) | `LBA … LBA+7` | 4 KiB |
| `usize`/`fsize` + G2/G3 + decoded hash | `LBA … LBA + (fsize+511)/512` | ≈ `fsize` ≈ 4 MiB |
| full G4 checksum verify (authoritative) | `LBA … LBA+8191` | 4 MiB (8,192 sectors) |
| rebuild an image (`nk.bin`) | all SLOT-spaced frames of the region, from its start to the first non-frame | 12/12/48/77 × 4 MiB worst case |

Concrete M3 recommendations:

1. **Read whole slots for the four region starts first** (4 × 4 MiB = 16 MiB) — that gives the
   first authoritative `sum32` result, which both validates §4 and lets the tool's variant table
   confirm the exact rule. Everything else can be decided afterwards.
2. **Slot-header sweep of the tail** (328 × 1 sector, then a 4 KiB G2 read for each survivor) to
   get run *lengths*: how many frames each of SWDL/SWDL2/RAMIMAGE/RAMIMAGE2 actually holds on a
   given unit, and whether anything real lives in the 179 slots after RAMIMAGE2.
3. Respect the 3.2 read limits already measured by this project: the eMMC accepts small
   multi-sector reads (4-8 sectors); ladder down and count zero-filled sectors, and keep the
   per-blob `bad` counters — the frame tables themselves are large contiguous reads where a
   silent gap would look like a corrupt checksum.
4. **A/B bank comparison is a cheap health check** (SWDL vs SWDL2, RAMIMAGE vs RAMIMAGE2): on a
   unit with matching banks the decoded images differ in ~15-39 bytes out of the first 16 KiB,
   all inside the per-bank stamp at image offset `+0x40`. Divergence outside that stamp means the
   two banks really hold different builds - worth recording after any service event.

## 10. Constants for the M2 hand-off

```
sector                        512 B
slot (frame stride)           0x400000 B  =  8192 sectors  =  4 MiB
slot grid alignment           multiple of 0x400000 from LBA 0
header                        12 B, LE u32 {sum32, usize, fsize} at slot+0
LZ4 block                     slot + 0x0C  ..  slot + fsize      (fsize includes the header)
sum32                         Σ u32_le over slot[0x04 : 0x400000] mod 2^32, zero-padded tail
codec                         raw LZ4 block (no magic, no sub-framing, ≤64 KiB match window)
gate bounds                   12 < fsize <= 0x400000 ; 0 < usize <= 0x04000000
observed usize                0x007912D2 .. 0x00797F28   (7.57-7.59 MiB)
observed fsize                0x003FF4F9 .. 0x003FFD69   (slot minus 663..2823 bytes)
observed usize/fsize          1.892 .. 1.899
tail (our 3.2 unit)           LBA 10747904 .. 13434879   = 328 slots
region starts (LBA)           10747904 SWDL | 10846208 SWDL2 | 10944512 RAMIMAGE | 11337728 RAMIMAGE2
region ends (LBA, alloc)      10846208     | 10944512       | 11337728          | 11968512
decoded ROM entry             word0 = 0xEA0003FE (B), OAL startup at +0x1000
read needed to validate one frame   8192 sectors from the frame LBA
```

## 11. Open questions

1. **`sum32` range/algorithm is [C], not [P]** — one full-slot read settles it (tool prints the
   variant table). Sub-question: for a region's *last* frame, does the writer sum to the slot end
   or to the region end? (Immaterial here, because every allocation is slot-aligned.)
2. **Padding content** past `fsize`: erased `0x00`, `0xFF`, or stale bytes? Determines whether a
   rewrite can regenerate padding or must preserve it byte-exactly.
3. **Frames per region on a given unit** — our scan recorded run starts only. Needed to size an
   unwrap and to know where each region truly ends (RAMIMAGE2 < 52 frames here).
4. **The writer** — §8. Blocking for any future *write* work; not blocking for read/verify.
5. **`NANDMemoryMap` + Boot Selector in NOR/QSPI** — the on-device source of region offsets and of
   the live-bank bit. Our NOR captures exist and are unmined.
6. **The other ~716 MiB of tail** after RAMIMAGE2 — mapped by nobody; our three false-positive
   slots show it contains unframed leftover data. Worth one header sweep before assuming it is dead.
7. Whether non-OS regions (`NAVI`, `SHCORE`, `APPIMAGE1/2`, `SNAPSHOT*`, …) use the same slot
   framing where they live (they are not in the user-area tail).

## 12. Repro

```powershell
# the seven captured run-starts (standalone 4 KiB captures, labelled with their LBAs)
$lb = 10747904,10846208,10944512,11337728,11804672,11829248,11927552
0..6 | ForEach-Object { python tools\swdl_frame_validate.py `
    "capture\sensusprobe-20261227-003726-QX\DSK0_${_}_prb.bin" --assume-lba $lb[$_] }

# one frame, fully validated, once a whole slot is captured
python tools\swdl_frame_validate.py DSK0.img --lba 10747904 -v

# walk a region / the whole tail from a full dump
python tools\swdl_frame_validate.py DSK0.img --lba 10747904 --scan --count 12
python tools\swdl_frame_validate.py DSK0.img --lba 10747904 --scan --count 328 --allow-gaps --json
```

Exit codes: `0` valid · `1` inconclusive (needs more bytes; the report prints the exact LBA
range) · `2` invalid/not a frame · `3` usage/IO error. The tool is read-only, stdlib-only, and
does not write anywhere.
