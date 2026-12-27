# NOR BackupData on-media format — `BKUP03` areas and the `SPA+_BKUPTBL` key table

**Date:** 2026-12-26 (final checks 2026-12-27)
**Author:** offline decode track (SensusProbe)
**Artifact decoded:** `nor_drf1.bin` — the raw `DRF1:` backup-area image (12 582 912 B = `0xC00000`)
**Companion tool:** [`tools/nor_table_decode.py`](../tools/nor_table_decode.py)
**Ownership:** this document covers the **table and journal/area structure only**.
The fields inside a single backup blob (per-key envelope header, sequence, payload framing)
belong to the parallel blob-envelope track and are deliberately **not** interpreted here.

Every claim below is tagged:

| tag | meaning |
|---|---|
| **PROVEN** | held on all three captures, all 66 areas / all 66 key entries / all 170 live sectors |
| **INFERRED** | consistent with all evidence, but only one vendor implementation observed; a rule we assume rather than proved |

---

## 1. Evidence base

| capture | `nor_drf1.bin` crc32 | live sectors | areas | key rows in tables | blobs dumped on car | verified by this decode |
|---|---|---:|---:|---:|---:|---:|
| `sensusprobe-20261226-230054-QV` | `0x7b2492af` | 170 / 192 | 66 | 66 | 37 files (mangled names) | 34 / 40 (+3 unpairable, 3 stale) |
| `sensusprobe-20261227-001113-QW` | `0x853c8636` | 170 / 192 | 66 | 66 | 40 | **38 / 40** (2 stale) |
| `sensusprobe-20261227-003726-QX` | `0xe4062b49` | 170 / 192 | 66 | 66 | 40 | **37 / 40** (3 stale) |

Independent inputs used to confirm field semantics (read-only, no bytes copied out of the capture dirs):

* `capture/*/inventory.json` → `sections.nor`: `ce_nor_k<KEYNUM>_{name,size,crc,head}`,
  `ce_nor_area<idx>_{id,slots}`, `ce_nor_drf1_{size,crc,head}`, `ce_nor_bk_{areas,dumped,bytes}`.
* `src/nor.c` → `BK_KEYNUM(a,s) = a*100000 + s`, `BK_MAX_AREAS 64`, `BK_BLOB_MAX 40`.
* `SasdallasSensusSDK/include/sensus/NStorageLib/NBackupKeyInfo.h` → key-name[32] + block/offset record shape.
* `SasdallasSensusSDK/def/NStorage.def` → `SectMng` / `AuMng` / `CheckAreaHeader` / `FlushSeqNum` export names
  (these motivated the search for the per-sector descriptor, which is what §3 documents).

All three images carry 170 assigned sectors (`0x000000`–`0xA9FFFF`, 11 141 120 B) and 22 fully
erased sectors (`0xAA0000`–`0xBFFFFF`). Area geometry, all 66 area headers, all 66 key rows and all
170 sector descriptors are **byte-identical across the three captures**; only key payload blocks
differ (§9).

---

## 2. Structure at a glance

```
nor_drf1.bin  (0xC00000)
└── 192 × 64 KiB sectors, managed by NStorage "SectMng"
    ├── sector 0..169 : assigned to one backup AREA each
    │   └── last 32 bytes of every sector  ──►  SECTOR DESCRIPTOR (§3)
    │        sector index · area id · nsec of area · block size · "Flash" · counter · 0xC0
    └── sector 170..191 : erased (never assigned)

AREA = contiguous run of whole sectors (66 areas, ids 0..65)
├── block 0  (first `bs` bytes at area base)
│   ├── 0x00..0x7F  AREA HEADER "BKUP03" + "SPA+_BKUPTBL" (§4)
│   └── 0x80..bs-1  KEY TABLE: bs/0x80 - 1 slots of 0x80 B (§5)  == NBackupAreaMng::GetMaxKeyNum()
└── blocks 1..nblk-1 : key payload blocks, EXCEPT the last block of every 64 KiB sector,
                       which is reserved for the sector descriptor and is not addressable (§6)
```

`bs` (block size) ∈ {`0x400`, `0x800`, `0x1000`, `0x2000`, `0x4000`, `0x8000`}; one 64 KiB sector
holds `0x10000/bs` blocks, of which the last one is the descriptor block.

---

## 3. Sector descriptor (PROVEN)

Location: the last 32 bytes of every 64 KiB sector, i.e. `sector_base + 0xFFE0`.
170 of 192 sectors are live; the 22 erased ones contain `0xFF` here like everywhere else.
Identical in QV, QW and QX (0 differing out of 192).

Sample — sector `0x0` (area 0, `bs = 0x1000`) at `0x0000FFE0`:

```
00 00 04 ff ff ff ff ff 00 00 00 00 00 00 00 00
00 00 00 00 10 00 00 00 46 6c 61 73 68 00 03 c0
```

Sample — sector `0x29` (area 22, `bs = 0x2000`) at `0x29FFE0`:

```
29 16 0d ff ff ff ff ff 00 00 00 00 00 00 00 00
00 00 00 00 20 00 00 00 46 6c 61 73 68 00 ab c0
```

| off | size | field | value / rule | tag |
|---:|---:|---|---|---|
| `0x00` | u8 | sector index | equals the physical sector number in the image, 0-based | **PROVEN** 170/170 |
| `0x01` | u8 | area id | 0…65; the authority for "which area is this sector" | **PROVEN** |
| `0x02` | u8 | sectors in area | constant across the area's run and equal to the run length | **PROVEN** 66/66 |
| `0x03` | 5 B | (unwritten) | always `FF FF FF FF FF` | **PROVEN** |
| `0x08` | 12 B | (zero) | always `00` | **PROVEN** |
| `0x14` | u32 | **block size** | `0x400`…`0x8000`; matches the header field at `+0x10` where present | **PROVEN** 66/66 areas |
| `0x18` | 6 B | identity tag | `"Flash\0"` | **PROVEN** 170/170 |
| `0x1E` | u8 | **checksum** | `(-sum(bytes 0x00..0x1D)) & 0xFF` | **PROVEN** 510/510 records (170 × 3 captures) |
| `0x1F` | u8 | sum marker | `0xC0`; with the checksum above, `sum(32 bytes) & 0xFF == 0xC0` always | **PROVEN** 510/510 |

Notes:

* Because the checksum only covers the mutable leading bytes, `byte[0x1E]` **looks** like a counter:
  inside an area only `byte[0x00]` changes, so the checksum steps down by 1 per sector and its start
  value is set by the area id / nsec / block size. It is a checksum, not a generation counter, and it
  is identical in all three captures.
* The often-guessed invariant `sum(32 bytes) == 0xC000 (mod 2^16)` is **false**: the observed full
  sums are `0x7C0` (7 records), `0x8C0` (128) and `0x9C0` (35). Only the low byte is invariant (`0xC0`).
* Every descriptor block is otherwise completely erased: for all 170 descriptor blocks the bytes
  *before* the 32-byte record are all `0xFF` (**PROVEN**). The descriptor block is never used for data.
* Consequence used by the decoder: the descriptor gives area identity **and** geometry even for the
  29 areas whose own header is unformatted (§4), and it is what makes the block numbering of §6 work.

---

## 4. Area header at the area base (PROVEN)

Location: the first `0x80` bytes of block 0 of every area (all 66 areas have one).

Area 0 header, `0x00000000`:

```
00: 42 4b 55 50 30 33 ff ff  ff ff ff ff ff ff ff ff     "BKUP03" + unwritten
10: 00 10 00 00 40 00 00 00  01 00 00 00 ff ff ff ff     bs=0x1000 nblk=0x40 1 0xFFFFFFFF
```

Area 0 header, `0x00000060` (tail of the header):

```
60: ff ff ff ff ff ff ff ff  ff ff ff ff ff ff ff ff
70: b0 8e 54 50 05 e7 ce cc  ff ff ff ff ff ff ff ff     geometry-check | "TP" | 0xCCCEE705
```

| off | size | field | value | tag |
|---:|---:|---|---|---|
| `0x00` | 6 B | magic | `"BKUP03"` — present in 37 areas, erased (`FF`) in the other 29 | **PROVEN** |
| `0x06` | 10 B | (unwritten) | `FF` ×10 in all 66 | **PROVEN** |
| `0x10` | u32 | **block size** `bs` | `0x400`…`0x8000`; `0xFFFFFFFF` in the 29 unformatted areas | **PROVEN** |
| `0x14` | u32 | **block count** `nblk` | `bs * nblk == nsec * 0x10000` for all 37 | **PROVEN** |
| `0x18` | u32 | always `1` | `1` in the 37 formatted, `0xFFFFFFFF` in the 29 others | **PROVEN** |
| `0x1C` | u32 | (unwritten) | `0xFFFFFFFF` in all 66 | **PROVEN** |
| `0x20` | 12 B | **table magic** | `"SPA+_BKUPTBL"` in **all 66** areas (written at format time) | **PROVEN** |
| `0x2C` | 20 B | (zero) | `00` ×20 in all 66 | **PROVEN** |
| `0x40` | u32 | always `4` | all 66 | **PROVEN** |
| `0x44` | u32 | always `1` | all 66 | **PROVEN** |
| `0x48` | 40 B | (unwritten) | `FF` ×40 in all 66 | **PROVEN** |
| `0x70` | u16 | geometry check | `((0x7E + bs/0x100) & 0xFF) << 8 \| ((0x70 + nblk) & 0xFF)` — 37/37 exact | **PROVEN** (formula), purpose **INFERRED** (self-test of geometry) |
| `0x72` | u16 | `0x5054` (`"TP"`) | constant in the 37 formatted areas, `FFFF` in the 29 others | **PROVEN** value, meaning unknown |
| `0x74` | u32 | `0xCCCEE705` | constant in **all 66** headers (not a CRC of the header or of the magic strings) | **PROVEN** value, meaning unknown |

Two header kinds (**PROVEN**):

* **formatted area** (37): magic + geometry present, key table follows.
* **skeleton area** (29): the format-time part (`"SPA+_BKUPTBL"`, zeros, `4`, `1`, `0xCCCEE705`) is
  programmed but magic/geometry/table are erased. Geometry must then be taken from the sector
  descriptor. Skeleton areas carry **no keys** in all three captures. Ids: 1, 3, 6, 19, 36, 37, 38,
  40–56, 60, 61, 62, 63, 65. (**INFERRED**: reserved areas allocated by the format, never used by
  this vehicle's software — candidates for options/regions this build does not own.)

`SPA+_BKUPTBL` occurs exactly 66 times in the image and `BKUP03` exactly 37 times, all at area bases:
**there is no mirror/backup copy of any table** (**PROVEN**).

Byte-level staging (**PROVEN** by census, **INFERRED** cause): since `0x2C..0x3F` are programmed
`00` while `0x00..0x1F` are still `FF` in skeleton areas, headers are written in at least two
passes — a format pass that stamps identity/type on all 66 areas, and a later pass that fills
magic + geometry when the first key is created (legal NOR bit-clearing on top of the erased page).

---

## 5. Key table slot record (PROVEN)

Location: `area_base + 0x80 + slot * 0x80`, `slot` = 0-based. Capacity `bs/0x80 - 1` slots, which is
**exactly** what the car reports as `NBackupAreaMng::GetMaxKeyNum()` — cross-checked for 64/64 areas
the on-car loop enumerated (§8). The list is terminated by an erased slot: for all 37 formatted
areas, every byte after the last used slot up to the end of block 0 is `0xFF` (**PROVEN**).

Sample, area 22 slot 0 (`0x00290080`): name field `"UI_NAVI_SECURE"`, block bytes `01 02 03 00 …`,
`0x7F = 0x06`. Area 22 slot 11 (`0x00290600`): `"HWM_DAT"`, first block byte `0x58` = 88.

| off | size | field | rule | tag |
|---:|---:|---|---|---|
| `0x00` | 32 B | key name | printable ASCII, NUL padded, NUL terminated | **PROVEN** 66/66 |
| `0x20` | ≤95 B | block list | one **u8 per block**, 1-based into the area's usable blocks (§6), terminated by `0x00` | **PROVEN** |
| `0x7F` | u8 | checksum | `sum(block numbers) & 0xFF` — 66/66 exact | **PROVEN** |

Properties observed for all 66 rows:

* `nblocks == ceil(live_size / bs)` where `live_size` is `ce_nor_k<KEYNUM>_size` — exact for all 40
  keys the car dumped (**PROVEN** on 40; **INFERRED** as the general rule).
* The block list is a single ascending run; a key's blocks are never shared with another key
  (0 blocks claimed twice) and never cross an area boundary (**PROVEN**).
* `keynum == area_id * 100000 + slot`, slot being the row index (0-based). Matches the inventory for
  40/40 dumped keys and continues to hold for the 26 rows the car never dumped (**PROVEN** for 40,
  consistent for the rest).
* The table stores **no byte size** — only blocks: after the `0x00` terminator the rest of the record
  up to `+0x7F` is all `00` in 66/66 rows of all three captures, and no 4-byte window of any record
  equals the key's live size (tested against the 40 keys whose size is known) — **PROVEN** absence.
  The logical size must therefore come from the blob envelope (other track) or `GetKeyInfo` on the car.
* Longest observed block list is 83 numbers (`SDM_WAY`, area 39), i.e. the `0x20..0x7E` field
  (`≤ 95` blocks) has headroom; no escape encoding for longer lists was observed (**INFERRED**: 95
  blocks × `0x8000` is the practical per-key maximum).

Slot numbering starts at 0, which is why the on-car key numbers look sparse
(`0`, `200000`, `500001`, `2200011`, …): unused slots are simply absent, not present-but-deleted.

---

## 6. Block number → absolute offset (the crux, PROVEN)

```
usable(area, n) = address of the n-th usable block, n is 1-based
blocks = [ area.base + p*area.bs for p in 1 .. area.nblk-1
                 if (area.base + p*area.bs) % 0x10000 != 0x10000 - area.bs ]
offset = usable[ n - 1 ]
key data = concat( image[b : b+bs] for b in blocks[n-1 for n in block_list] )   # then trim to live size
```

Rules, in words:

1. Block 0 is the table block and is never data (no key list ever contains 0 — **PROVEN**).
2. Numbering counts **usable blocks only**: the last `bs`-sized block of every 64 KiB sector is the
   descriptor block and is skipped, so the numbering is a dense `1 .. len(usable)` with
   `len(usable) = nblk - 1 - nsec` (area 0: `64 - 1 - 4 = 59`, area 22: `104 - 1 - 13 = 90`)
   — **PROVEN** by the CRC agreement below.
3. `bs * nblk` equals the area byte size exactly; the descriptor block is inside the `nblk` count
   but outside the numbering (**PROVEN** 37/37).

Why this is settled, not guessed:

* Under the naive model (`base + n*bs`, no descriptor skip) only **24 / 40** on-car blobs match their
  reported CRC. Under the model above, **37 / 40** match bit-exactly in QX, 38/40 in QW, 34/40 in QV
  (QV loses 3 keys only to mangled blob file names). The remaining 3 fail for a data-freshness
  reason, not an addressing reason (§9).
* Independent anchors from the on-car inventory land exactly where the model says they should:
  `TEL_SystemParam` → `0x1F0400` (area 15 block 1), `UI_HMI` → `0x151000` (area 9 block 1),
  `UI_COM_SECURE_SYSTEMDATA` → `0x105000` (area 5 blocks **41–42**, i.e. it starts across the sector
  boundary where the skipped descriptor block would otherwise shift it).
* Allocation is bump-style: within an area the used blocks are a dense prefix `1..N` in slot order,
  with `max(block) == sum(nblocks of all keys)` (**PROVEN** on 66/66; **INFERRED**: the library
  appends and never reuses a hole in place).

---

## 7. Area map (all 66)

Generated by `tools/nor_table_decode.py` (QX; identical in QV/QW). `data blocks` = addressable
payload blocks = `nblk - 1 - nsec`. `GetMaxKeyNum` is what the car's `NBackupAreaMng` reported
(`ce_nor_area<idx>_slots`) and equals `bs/0x80 - 1`.

| id | base | sectors | block size | nblk | data blocks | keys | header | GetMaxKeyNum |
|---:|---|---:|---:|---:|---:|---:|---|---:|
| 0 | `0x000000` | 4 | `0x1000` | 64 | 59 | 1 | BKUP03 | `0x1F` |
| 1 | `0x040000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 2 | `0x050000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 3 | `0x060000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 4 | `0x070000` | 8 | `0x2000` | 64 | 55 | 1 | BKUP03 | `0x3F` |
| 5 | `0x0F0000` | 2 | `0x800` | 64 | 61 | 2 | BKUP03 | `0xF` |
| 6 | `0x110000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 7 | `0x120000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 8 | `0x130000` | 2 | `0x800` | 64 | 61 | 1 | BKUP03 | `0xF` |
| 9 | `0x150000` | 1 | `0x1000` | 16 | 14 | 1 | BKUP03 | `0x1F` |
| 10 | `0x160000` | 1 | `0x800` | 32 | 30 | 1 | BKUP03 | `0xF` |
| 11 | `0x170000` | 5 | `0x1000` | 80 | 74 | 1 | BKUP03 | `0x1F` |
| 12 | `0x1C0000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 13 | `0x1D0000` | 1 | `0x2000` | 8 | 6 | 1 | BKUP03 | `0x3F` |
| 14 | `0x1E0000` | 1 | `0x2000` | 8 | 6 | 1 | BKUP03 | `0x3F` |
| 15 | `0x1F0000` | 1 | `0x400` | 64 | 62 | 3 | BKUP03 | `0x7` |
| 16 | `0x200000` | 3 | `0x800` | 96 | 92 | 1 | BKUP03 | `0xF` |
| 17 | `0x230000` | 1 | `0x800` | 32 | 30 | 1 | BKUP03 | `0xF` |
| 18 | `0x240000` | 2 | `0x800` | 64 | 61 | 1 | BKUP03 | `0xF` |
| 19 | `0x260000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 20 | `0x270000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 21 | `0x280000` | 1 | `0x1000` | 16 | 14 | 1 | BKUP03 | `0x1F` |
| 22 | `0x290000` | 13 | `0x2000` | 104 | 90 | 12 | BKUP03 | `0x3F` |
| 23 | `0x360000` | 1 | `0x800` | 32 | 30 | 1 | BKUP03 | `0xF` |
| 24 | `0x370000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 25 | `0x380000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 26 | `0x390000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 27 | `0x3A0000` | 1 | `0x800` | 32 | 30 | 1 | BKUP03 | `0xF` |
| 28 | `0x3B0000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 29 | `0x3C0000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 30 | `0x3D0000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 31 | `0x3E0000` | 2 | `0x2000` | 16 | 13 | 13 | BKUP03 | `0x3F` |
| 32 | `0x400000` | 12 | `0x8000` | 24 | 11 | 1 | BKUP03 | `0xFF` |
| 33 | `0x4C0000` | 1 | `0x800` | 32 | 30 | 1 | BKUP03 | `0xF` |
| 34 | `0x4D0000` | 1 | `0x400` | 64 | 62 | 1 | BKUP03 | `0x7` |
| 35 | `0x4E0000` | 1 | `0x2000` | 8 | 6 | 1 | BKUP03 | `0x3F` |
| 36 | `0x4F0000` | 1 | `0x4000` | 4 | 2 | 0 | skeleton | `0x7F` |
| 37 | `0x500000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 38 | `0x510000` | 17 | `0x8000` | 34 | 16 | 0 | skeleton | `0xFF` |
| 39 | `0x620000` | 6 | `0x1000` | 96 | 89 | 2 | BKUP03 | `0x1F` |
| 40 | `0x680000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 41 | `0x690000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 42 | `0x6A0000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 43 | `0x6B0000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 44 | `0x6C0000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 45 | `0x6D0000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 46 | `0x6E0000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 47 | `0x6F0000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 48 | `0x700000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 49 | `0x710000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 50 | `0x720000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 51 | `0x730000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 52 | `0x740000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 53 | `0x750000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 54 | `0x760000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 55 | `0x770000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 56 | `0x780000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 57 | `0x790000` | 8 | `0x1000` | 128 | 119 | 2 | BKUP03 | `0x1F` |
| 58 | `0x810000` | 2 | `0x800` | 64 | 61 | 1 | BKUP03 | `0xF` |
| 59 | `0x830000` | 1 | `0x800` | 32 | 30 | 2 | BKUP03 | `0xF` |
| 60 | `0x840000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 61 | `0x850000` | 1 | `0x800` | 32 | 30 | 0 | skeleton | `0xF` |
| 62 | `0x860000` | 3 | `0x8000` | 6 | 2 | 0 | skeleton | `0xFF` |
| 63 | `0x890000` | 31 | `0x8000` | 62 | 30 | 0 | skeleton | `0xFF` |
| 64 | `0xA80000` | 1 | `0x800` | 32 | 30 | 1 | BKUP03 | — (never enumerated) |
| 65 | `0xA90000` | 1 | `0x400` | 64 | 62 | 0 | skeleton | — (never enumerated) |

Totals: 66 areas = 11 141 120 B assigned; 2 678 usable payload blocks; 957 claimed by keys;
1 721 free (all of them completely erased, §9).

---

## 8. Key map (all 66 rows, QX)

`offset` = absolute image offset of the first block of the key; `on media` = `nblocks * bs`.
The live (logical) size is not in the table; `dumped` means the on-car reader also produced a blob
whose CRC this offline decode reproduces byte-for-byte (§9).

| keynum | name | area | slot | offset | blocks | block size | on-media extent | status on car |
|---:|---|---:|---:|---|---|---:|---:|---|
| 0 | `VCPUEventLog_000` | 0 | 0 | `0x001000` | 1-49 | `0x1000` | `0x31000` | dumped |
| 200000 | `UI_Diag_000` | 2 | 0 | `0x050400` | 1 | `0x400` | `0x400` | dumped |
| 400000 | `TEL_MSG_SET` | 4 | 0 | `0x072000` | 1-49 | `0x2000` | `0x62000` | dumped |
| 500000 | `UI_COM_SECURE_USERDATA` | 5 | 0 | `0x0F0800` | 1-40 | `0x800` | `0x14000` | dumped |
| 500001 | `UI_COM_SECURE_SYSTEMDATA` | 5 | 1 | `0x105000` | 41-42 | `0x800` | `0x1000` | dumped |
| 700000 | `TEL_SCALL_DIAG_PARAM` | 7 | 0 | `0x120400` | 1-10 | `0x400` | `0x2800` | dumped |
| 800000 | `UI_HMI_UDATA` | 8 | 0 | `0x130800` | 1-47 | `0x800` | `0x17800` | dumped |
| 900000 | `UI_HMI` | 9 | 0 | `0x151000` | 1-4 | `0x1000` | `0x4000` | dumped |
| 1000000 | `UI_HMI_SECURE` | 10 | 0 | `0x160800` | 1-26 | `0x800` | `0xD000` | dumped |
| 1100000 | `UI_HMI_LOCAL_CONFIG` | 11 | 0 | `0x171000` | 1-64 | `0x1000` | `0x40000` | dumped |
| 1200000 | `RadioSirius` | 12 | 0 | `0x1C0400` | 1-47 | `0x400` | `0xBC00` | dumped |
| 1300000 | `UI_BT_SECURE` | 13 | 0 | `0x1D2000` | 1-4 | `0x2000` | `0x8000` | dumped |
| 1400000 | `TEL_CALLLIST` | 14 | 0 | `0x1E2000` | 1-6 | `0x2000` | `0xC000` | dumped |
| 1500000 | `TEL_SystemParam` | 15 | 0 | `0x1F0400` | 1 | `0x400` | `0x400` | dumped |
| 1500001 | `TEL_SCALL_PARAM` | 15 | 1 | `0x1F0800` | 2 | `0x400` | `0x400` | dumped |
| 1500002 | `TEL_ECALL_PARAM` | 15 | 2 | `0x1F0C00` | 3 | `0x400` | `0x400` | dumped |
| 1600000 | `UI_Radio` | 16 | 0 | `0x200800` | 1-62 | `0x800` | `0x1F000` | dumped |
| 1700000 | `RadioDB1` | 17 | 0 | `0x230800` | 1-30 | `0x800` | `0xF000` | dumped |
| 1800000 | `RadioDB2` | 18 | 0 | `0x240800` | 1-49 | `0x800` | `0x18800` | dumped |
| 2000000 | `ADB_SYS` | 20 | 0 | `0x270400` | 1-4 | `0x400` | `0x1000` | dumped |
| 2100000 | `UI_HMI_CPM` | 21 | 0 | `0x281000` | 1 | `0x1000` | `0x1000` | dumped |
| 2200000 | `UI_NAVI_SECURE` | 22 | 0 | `0x292000` | 1-3 | `0x2000` | `0x6000` | dumped |
| 2200001 | `RTG_DAT` | 22 | 1 | `0x298000` | 4 | `0x2000` | `0x2000` | dumped |
| 2200002 | `RTG_RERT` | 22 | 2 | `0x29A000` | 5 | `0x2000` | `0x2000` | dumped |
| 2200003 | `RTP_RCD` | 22 | 3 | `0x29C000` | 6 | `0x2000` | `0x2000` | dumped |
| 2200004 | `RTP_RWI` | 22 | 4 | `0x2A0000` | 7-14 | `0x2000` | `0x10000` | dumped |
| 2200005 | `TDM_MEM` | 22 | 5 | `0x2B2000` | 15-50 | `0x2000` | `0x48000` | dumped |
| 2200006 | `LOC_DAT` | 22 | 6 | `0x304000` | 51-52 | `0x2000` | `0x4000` | dumped |
| 2200007 | `PDM_DAT` | 22 | 7 | `0x308000` | 53 | `0x2000` | `0x2000` | dumped |
| 2200008 | `LOC_DAT2` | 22 | 8 | `0x30A000` | 54 | `0x2000` | `0x2000` | dumped |
| 2200009 | `REM_AREA` | 22 | 9 | `0x30C000` | 55-67 | `0x2000` | `0x1A000` | dumped |
| 2200010 | `LDM_DAT` | 22 | 10 | `0x32A000` | 68-87 | `0x2000` | `0x28000` | dumped |
| 2200011 | `HWM_DAT` | 22 | 11 | `0x358000` | 88 | `0x2000` | `0x2000` | dumped |
| 2300000 | `MAPUPDATE_DAT` | 23 | 0 | `0x360800` | 1 | `0x800` | `0x800` | dumped |
| 2400000 | `UI_TV` | 24 | 0 | `0x370400` | 1-37 | `0x400` | `0x9400` | dumped |
| 2500000 | `TVDB1` | 25 | 0 | `0x380400` | 1-36 | `0x400` | `0x9000` | dumped |
| 2600000 | `TVDB2` | 26 | 0 | `0x390400` | 1-12 | `0x400` | `0x3000` | dumped |
| 2700000 | `UI_DTS_PARAM` | 27 | 0 | `0x3A0800` | 1 | `0x800` | `0x800` | dumped |
| 2800000 | `RadioUDCtrl` | 28 | 0 | `0x3B0400` | 1 | `0x400` | `0x400` | dumped |
| 2900000 | `AVP_ResumeInfo` | 29 | 0 | `0x3C0400` | 1-13 | `0x400` | `0x3400` | dumped |
| 3000000 | `AVP_GenerationInfo` | 30 | 0 | `0x3D0400` | 1-4 | `0x400` | `0x1000` | **never dumped** |
| 3100000 | `APS_PROFILE_1` | 31 | 0 | `0x3E2000` | 1 | `0x2000` | `0x2000` | **never dumped** |
| 3100001 | `APS_PROFILE_2` | 31 | 1 | `0x3E4000` | 2 | `0x2000` | `0x2000` | **never dumped** |
| 3100002 | `APS_PROFILE_3` | 31 | 2 | `0x3E6000` | 3 | `0x2000` | `0x2000` | **never dumped** |
| 3100003 | `APS_PROFILE_4` | 31 | 3 | `0x3E8000` | 4 | `0x2000` | `0x2000` | **never dumped** |
| 3100004 | `APS_PROFILE_5` | 31 | 4 | `0x3EA000` | 5 | `0x2000` | `0x2000` | **never dumped** |
| 3100005 | `APS_PROFILE_6` | 31 | 5 | `0x3EC000` | 6 | `0x2000` | `0x2000` | **never dumped** |
| 3100006 | `APS_PROFILE_7` | 31 | 6 | `0x3F0000` | 7 | `0x2000` | `0x2000` | **never dumped** |
| 3100007 | `APS_PROFILE_8` | 31 | 7 | `0x3F2000` | 8 | `0x2000` | `0x2000` | **never dumped** |
| 3100008 | `APS_PROFILE_9` | 31 | 8 | `0x3F4000` | 9 | `0x2000` | `0x2000` | **never dumped** |
| 3100009 | `APS_PROFILE_10` | 31 | 9 | `0x3F6000` | 10 | `0x2000` | `0x2000` | **never dumped** |
| 3100010 | `APS_PROFILE_11` | 31 | 10 | `0x3F8000` | 11 | `0x2000` | `0x2000` | **never dumped** |
| 3100011 | `APS_PROFILE_12` | 31 | 11 | `0x3FA000` | 12 | `0x2000` | `0x2000` | **never dumped** |
| 3100012 | `APS_PROFILE_GUEST` | 31 | 12 | `0x3FC000` | 13 | `0x2000` | `0x2000` | **never dumped** |
| 3200000 | `HMI_VR` | 32 | 0 | `0x410000` | 1-11 | `0x8000` | `0x58000` | **never dumped** |
| 3300000 | `UI_WLAN_SECURE` | 33 | 0 | `0x4C0800` | 1 | `0x800` | `0x800` | **never dumped** |
| 3400000 | `NSIRIUS_MPFA` | 34 | 0 | `0x4D0400` | 1 | `0x400` | `0x400` | **never dumped** |
| 3500000 | `QT_Arbiter_ResumeInfo` | 35 | 0 | `0x4E2000` | 1 | `0x2000` | `0x2000` | **never dumped** |
| 3900000 | `SDM_WAY` | 39 | 0 | `0x621000` | 1-83 | `0x1000` | `0x53000` | **never dumped** |
| 3900001 | `UI_NAVI_SECURE3` | 39 | 1 | `0x679000` | 84-85 | `0x1000` | `0x2000` | **never dumped** |
| 5700000 | `RDM_RCR` | 57 | 0 | `0x791000` | 1-48 | `0x1000` | `0x30000` | **never dumped** |
| 5700001 | `RDM_LRN` | 57 | 1 | `0x7C4000` | 49-106 | `0x1000` | `0x3A000` | **never dumped** |
| 5800000 | `RTL_DAT` | 58 | 0 | `0x810800` | 1-45 | `0x800` | `0x16800` | **never dumped** |
| 5900000 | `UI_CARPLAY` | 59 | 0 | `0x830800` | 1 | `0x800` | `0x800` | **never dumped** |
| 5900001 | `CARPLAY_BACKUP` | 59 | 1 | `0x831000` | 2 | `0x800` | `0x800` | **never dumped** (extent fully erased) |
| 6400000 | `UI_ANDROIDAUTO` | 64 | 0 | `0xA80800` | 1 | `0x800` | `0x800` | **outside the API loop** |

The 26 rows the car never dumped are **not** empty slots: 25 of them hold real programmed data
(non-erased fractions measured 39 %–100 % of the extent; e.g. `UI_WLAN_SECURE` 2042/2048 bytes,
`QT_Arbiter_ResumeInfo` 8188/8192, `HMI_VR` 139 991/360 448). Only `CARPLAY_BACKUP` (area 59 slot 1)
is fully erased. Total offline-only payload = **1 362 944 B**.

---

## 9. Journal / write rules — what the media actually does

**There is no block-level journal.** Evidence:

1. **No superseded generations anywhere.** Of 2 678 usable payload blocks, 957 are claimed by the 66
   key rows and **all 1 721 unclaimed blocks are completely erased (`0xFF`)** (PROVEN, QX). A journal
   or copy-on-write scheme would leave old generations in unclaimed blocks.
2. **No rotation.** Every key's block list is byte-identical in QV, QW and QX (0 changes across 66
   rows × 3 captures), and all 66 area headers and all 170 sector descriptors are identical too. Only
   key payload blocks change between sessions (30 changed 4 KiB pages QV→QW, 44 QW→QX; all of them in
   payload blocks or in the payload part of a 4 KiB page that also contains a table block — no table
   byte ever changed).
3. **No sequence/version field in the structure.** The only structural byte that varies with position,
   the descriptor's `0x1E`, is an additive checksum (§3) — not a generation counter — and it is
   identical across captures. So **the table gives no way to order captures or detect a rewrite**
   (PROVEN absence for the structures; per-blob counters belong to the blob-envelope track).
4. **Writes are in place.** Keys are updated inside their existing blocks; between captures most
   changed 4 KiB pages are erase-and-rewrite (`mixed` bit patterns), consistent with a NOR driver
   that erases the owning 64 KiB sector and reprograms it rather than journalling.

**Freshness rule (important, PROVEN by example).** The raw media can lag what `NStorageLib` returns:

| capture | key | media vs on-car blob | differing bytes | note |
|---|---|---|---:|---|
| QX | `ADB_SYS` (area 20) | stale | 4 | `0x1C`, `0x1D`, `0x180`, `0x181`. In QW this key verified exactly (media crc `0xcc539079`); the block was rewritten to `0x29b2d480` by QX, which is neither QW's nor QX's API value |
| QX | `LOC_DAT` (area 22) | stale | 71 | stale in **all three** captures; media crc `0xaa0a47dd` (QW) → `0xb0e9ef60` (QX), API said `0xa0293f3b` |
| QX | `LOC_DAT2` (area 22) | stale | 2 | `0x00`, `0x0C`. Media is byte-identical in QW and QX (`0x2739d45e`) and never held the API value (`0xe553a4aa`); the API bits are a strict subset of the media bits, i.e. a later NOR program would clear exactly those bits |
| QW | `LOC_DAT`, `LOC_DAT2` | stale | — | same two keys |
| QV | `UI_Radio`, `UI_NAVI_SECURE`, `LOC_DAT` | stale | — | different set |

For these three keys the API-reported blob bytes exist **nowhere** in either image (verbatim search),
so they were not relocated — the on-car API returned a value the media had not committed yet
(write-back cache / a write that landed after the `DRF1:` dump). `LOC_DAT` is stale in *all three*
sessions while other keys in the *same area and sectors* (`PDM_DAT`, `REM_AREA`, `LDM_DAT`, …) verify
bit-exactly, which rules out an addressing error. The stale set is not stable across sessions, so it
is a timing artifact of the capture order (API reads first, raw dump after), not a table problem.

---

## 10. Verification results

Command (`--verify` checks name, size and `zlib.crc32` of the blocks the table names against
`ce_nor_k<KEYNUM>_{name,size,crc}`, and also cross-checks `ce_nor_area*_slots`):

```
python tools/nor_table_decode.py capture/sensusprobe-20261227-003726-QX/nor_drf1.bin \
        --verify capture/sensusprobe-20261227-003726-QX/inventory.json
```

| check | QV | QW | QX |
|---|---|---|---|
| structure violations (descriptors, headers, slot checksums, geometry) | 0 | 0 | 0 |
| exact name + size + crc32 match | 34 / 40 | **38 / 40** | **37 / 40** |
| unpairable blob file (mangled names, QV only) | 3 | 0 | 0 |
| stale media (§9) | 3 | 2 | 3 |
| decoded geometry == `GetMaxKeyNum()` | 64 / 64 | 64 / 64 | 64 / 64 |
| key rows decoded / keys the car dumped | 66 / 40 | 66 / 40 | 66 / 40 |
| areas on media never enumerated by the on-car loop | 64, 65 | 64, 65 | 64, 65 |

Cross-checks that tie the media to the live API:

* `sum(ce_nor_k*_size) = 2 344 960 B == ce_nor_bk_bytes` — the 40 dumped blobs are exactly the
  inventory's key bytes (**PROVEN**).
* `ce_nor_drf1_head` equals the first 48 bytes of the image, i.e. area 0's `BKUP03` header (**PROVEN**).
* `ce_nor_area<idx>_id == idx` for all 64 reported areas, so `KEYNUM = area*100000 + slot` uses the
  same index as the media area id (§5).

Why only 40 of 66 keys were dumped on car (explains, not a decode gap): `src/nor.c` caps
`BK_BLOB_MAX 40` and breaks out of the per-area loop when the cap is hit — the cap landed exactly
after area 29, so every key in areas 30…63 was skipped; areas 64 and 65 were additionally outside
`BK_MAX_AREAS 64`. **The offline decode recovers all 66.**

---

## 11. Implications for offline extract / restore

**Extract (read path)**

* One raw `nor_drf1.bin` is enough: parse the descriptors → areas → tables → block lists, no
  content search needed. A content search is strictly weaker (it found 24 verbatim where the table
  model lands 37).
* The table gives 66 keys, i.e. **26 keys / 1.36 MB that no on-car dump ever produced**, including
  the whole `APS_PROFILE_*` set, `HMI_VR`, `SDM_WAY`, `RDM_RCR`, `RDM_LRN`, `RTL_DAT`,
  `UI_CARPLAY`/`CARPLAY_BACKUP`, `UI_ANDROIDAUTO`, `NSIRIUS_MPFA`, `UI_WLAN_SECURE`,
  `QT_Arbiter_ResumeInfo`, `AVP_GenerationInfo`.
* Block extraction yields `nblocks * bs` bytes; the logical size must come from the blob envelope
  (parallel track) — the fractions above show why trimming matters (`SDM_WAY`: 6 % non-erased data
  inside a 0x53000 extent).
* Treat the extracted bytes as "as committed to NOR": actively written keys (`LOC_DAT*`, `ADB_SYS`)
  may be one generation behind what `NStorageLib` returns. If bit-exact fidelity against a live read
  matters, re-check per key with `--verify` and treat `STALE` as "media older than the API view".

**Restore (write path)**

* Erase granularity is the 64 KiB sector; a sector is shared by up to `0x10000/bs` blocks
  (e.g. 8 blocks in area 22, 16 in area 0) and therefore often by **several keys**. Any rewrite of a
  sector must reprogram *all* keys in that sector plus the 32-byte descriptor at `+0xFFE0`.
* The descriptor is mandatory per sector (area id + nsec + block size) and its own checksum
  (`byte[0x1E] = -(sum of 0x00..0x1D) & 0xFF`, §3) must be recomputed if any of it changes; a sector
  without a valid descriptor loses its area identity, and the areas of a run are not recoverable from
  each other.
* The block-0 table has **no mirror**: erasing an area's first sector destroys the area's key list.
  Because the header sits at a fixed address and is fully decoded here, it can be reprogrammed
  byte-exactly; the geometry-check u16 at `+0x70` (§4) is the library's own self-test of that
  reprogramming.
* Table edits must respect NOR programming: a **new** slot after the last entry sits in erased space
  and can be programmed in place (that is how the library adds keys); shrinking a list is done by
  programming a `0x00` terminator; **changing** an existing block list to different numbers generally
  requires erasing and rewriting the owning sector, because programming can only clear bits.
* Keep `sum(blocks) & 0xFF` in `+0x7F` consistent and recompute the `+0x70` geometry u16 if geometry
  changes — otherwise `CheckAreaHeader`-style validation will reject the area (**INFERRED** from the
  formula, since the field is only a function of `bs`/`nblk`).
* Growing a key beyond its current block count means either taking free blocks that follow it in the
  same area (free blocks exist: 1 721 across the image, all erased) and updating the block list, or
  reformatting the area; there is no journal to absorb the growth.

---

## 12. Open questions

1. Header `+0x72` = `"TP"` (`0x5054`) and `+0x74` = `0xCCCEE705`: constants present even in skeleton
   headers; candidates are a format/version tag and a structure magic. Not a CRC of the header, of
   `"BKUP03"` or of `"SPA+_BKUPTBL"`.
2. Header `+0x18` = 1 and `+0x40` = 4 / `+0x44` = 1: constant everywhere; likely version/type fields,
   probably the same values `CheckAreaHeader()` compares against.
3. Descriptor: why must the low byte of the record sum be exactly `0xC0` (rather than `0`), and are the
   five erased bytes at `0x03..0x07` a field the library may start using (e.g. a generation counter
   that is currently never written)?
4. 29 skeleton areas (incl. the 17-sector area 38, the 31-sector area 63, and area 36): allocated but
   unused on this vehicle. Which optional subsystems own them, and would they be formatted on other
   builds?
5. Areas 64/65 exist on media but are beyond `BK_MAX_AREAS 64`; `GetAreaManager(64)` was never asked
   for. Worth a car-side probe to confirm the API really exposes them (which would also make
   `UI_ANDROIDAUTO` dumpable on car).
6. Logical sizes of the 26 never-dumped keys: needs the blob envelope (other track) to trim extents.
7. How long the write-back window is for keys like `LOC_DAT` (i.e. how much of a live session's key
   history never reaches NOR), and whether a clean power-down flushes it — that determines how stale an
   offline restore would be.

---

## 13. Tool

[`tools/nor_table_decode.py`](../tools/nor_table_decode.py) — stdlib only, read-only, never writes
blob bytes anywhere.

```
python tools/nor_table_decode.py <nor_drf1.bin> [--verify <inventory.json>] [--area N] [--key PREFIX] [--json]
```

* default: image summary, per-rule structural self-check (violations printed if any), the 66-area map
  and the 66-key map with offsets, block lists and on-media extents
* `--verify`: per-key `name` / `size` / `zlib.crc32(extracted blocks)` vs `ce_nor_k*_crc`, plus the
  `GetMaxKeyNum()` geometry cross-check and the areas the on-car loop never visited; exit code 0 only
  when every key matches (so `37/40` exits 2 with the three `STALE` rows explained)
* `--area N` / `--key PREFIX` restrict both tables; `--json` emits the same map (plus `verify`) as JSON
* states: `OK`, `STALE` (blob matches `ce_nor_k*_crc`, media holds different bytes), `BLOB-CRC`
  (blob itself no longer matches its reported crc), `NAME`, `NO-BLOB` (no unambiguous blob file)

Enforced rules (each one is asserted on every parse):

| check | where |
|---|---|
| descriptor: erased gap, zero gap, `"Flash\0"` tag, `0xC0` marker, additive checksum, sector index == physical sector | §3 |
| area sector run contiguous, `nsec` field == run length | §3 |
| header `bs * nblk == nsec * 0x10000`, geometry-check u16 at `+0x70` | §4 |
| row name printable, block list non-empty, `+0x7F == sum(blocks) & 0xFF` | §5 |
| row count within `bs/0x80 - 1`, block numbers within the area's data blocks | §5, §6 |
| valid rows appearing after the end of the table (silent truncation guard) | §5 |

These checks are negative-tested: flipping the descriptor checksum, moving a descriptor's area id,
breaking the identity tag, doubling a header block size, corrupting a row checksum, pointing a row at a
non-existent block and blanking a row name each raise the expected violation, while a hand-built
synthetic area decodes cleanly. Degenerate inputs (empty, all-`FF`, all-`00`, random, 7-byte file)
parse without exceptions.

The rules in this document are the ones the tool enforces; if a future capture violates one of them
the tool reports it as a structure violation rather than silently decoding.
