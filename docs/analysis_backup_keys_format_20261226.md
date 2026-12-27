# BackupData keys at rest in the NOR `DRF1:` capture — empirical map, envelope schema, PII audit

Status: **COMPLETE** (all gates run; numbers below are measured, not estimated).
Author: Track B subagent. Analysis dates: 2026-12-26 / 2026-12-27.
Deliverable tool: `tools/backup_keys_extract.py` (rewritten on the model proven here).
Inputs (read-only): `capture/sensusprobe-20261226-230054-QV`, `capture/sensusprobe-20261227-001113-QW`,
`capture/sensusprobe-20261227-003726-QX` — each `nor_drf1.bin` (12,582,912 B, QX crc32 `0xe4062b49`)
+ 40 `nor_bak_aNN_<KEY>.bin` + `inventory.json` (`sections.nor`).
QX image facts: 192 × 64 KiB erase sectors, 170 with live metadata, `0xAA..0xBF` erased.

**Hygiene held throughout:** offsets / sizes / CRCs / magics / structure only. No payload bytes and no
content strings are quoted anywhere in this file; personal-data findings are given as key + offset only.
No blob was copied out of the capture directory; `tools/backup_keys_extract.py` refuses to write into a
capture directory. Two inventory heads were already `redacted` by the on-carrier PII gate and stay that way.

---

## 0. Corrections to inherited (unverified) leads

| Inherited lead | Verdict | Evidence |
|---|---|---|
| region base `0xB0000`, 4 KiB journal slot pages, `BKUP03` @+0x18, seq @+0x1C, crc @+0x20, size @+0x34 | **FALSE** | pages `0xB0000..0xB2000` are zero; `BKUP03` occurs exactly 37× and only at offset `0x00` of 37 erase-sector starts; none of those fields exist |
| "27 blobs verbatim-locatable" | **SUPERSEDED** | 37/40 have a byte-exact copy at a computable offset, plus 26 further keys the library walk never read (§5); the old count was limited by searching only whole-blob matches inside single sectors |
| envelope: magic @0, version @0x20, crc @0x24, UTF-16 path @0x28..0x5F | **FALSE** | magic is `char[16]`; `+0x10` is a u32 that is `0x20` in all 14 instances; no crc field; path is at `+0x14` (§7) |
| per-sector "journal page" theory for the 0x20 tail | **PARTLY / reframed** | the tail is not a journal: it is a fixed 32-byte **erase-sector descriptor** (§2) |
| earlier Track B extractor model (`BKUP03` page = area base, fixed-point reserved-block map, "ROTATED" starts) | **FALSE** | that model verified 35/40 with heuristic rotation; the descriptor+blocklist model verifies 37/40 with zero heuristics and predicts every offset before any content search |

---

## 1. Bottom line

1. The at-rest layout is fully decoded and deterministic: **sector descriptor → area geometry → key table → block list** (§2–§3). Given only the raw image, every key's location is computed, not searched for.
2. **37/40** (QX), **38/40** (QW) and **37/40** (QV) enumerated keys reproduce **byte-identically** from the
   raw image, and **35/40 are byte-exact in all three sessions** (the union of the three stale sets is only
   5 keys: `ADB_SYS`, `LOC_DAT`, `LOC_DAT2`, `UI_Radio`, `UI_NAVI_SECURE`). The failures are **not** a model
   gap: they are generation skew between the raw dump and the library read (§11).
3. The image contains **66 named keys**, not 40. The carrier probe stopped because of its own caps (`BK_BLOB_MAX 40`, `BK_MAX_AREAS 64`); 26 keys are sitting in NOR unread (§5).
4. **No BackupData key is encrypted at rest.** Every key named `*_SECURE*` has near-zero Shannon entropy (0.03–1.21 bits/byte), i.e. plaintext structured data (§9).
5. Storage is a **fixed-block allocator, not a journal**: a key's extent is a contiguous, zero-terminated block list with a single-byte checksum, and no revision/generation counter is visible in the entry (§3, §11).
6. The `*_SECURE` naming is access control in the OEM library, not confidentiality — anything extracted from the stick is readable (relevant to every downstream doc/PR policy).

---

## 2. Physical layer: the erase-sector descriptor (PROVEN)

Every live sector carries a 32-byte descriptor at `sector_base + 0xFFE0`. In QX, 170 of the 192 sectors
parse; the remaining 22 (`0xAA..0xBF`) are all-`FF` (erased). The descriptors cover 66 distinct areas.

| offset | field | observed value / rule | status |
|---|---|---|---|
| `+0x00` | u8 sector index | `== sector number mod 256` | PROVEN 170/170 |
| `+0x01` | u8 area id | 0…65 | PROVEN 170/170 |
| `+0x02` | u8 sectors in this area | `== len(area's sector list)` | PROVEN 170/170 |
| `+0x03` | u8[5] | always `FF FF FF FF FF` | PROVEN 170/170 |
| `+0x08` | u8[12] | always `00 × 12` | PROVEN 170/170 |
| `+0x14` | u32 LE **R** — reserved bytes per sector | `{0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000}` | PROVEN |
| `+0x18` | char[6] | `"Flash\0"` | PROVEN 170/170 |
| `+0x1E` | u8 descriptor checksum | `== (-sum(+0x00..+0x1D)) & 0xFF` (two's complement of the byte sum; `sum(+0x00..+0x1F) & 0xFF == 0xC0`) | PROVEN 170/170 |
| `+0x1F` | u8 | always `0xC0` = 192, the device's sector count | PROVEN 170/170 |

`+0x1E` was first read as "sectors left in the area" (it happens to decrease by one per sector inside an
area, and matches that rule on 4/170 sectors only); the checksum rule above is the one that holds 170/170,
so the earlier reading is **retracted**.

**Reserved-size rule (PROVEN, 64/64 areas that the library also reports):**

```
R == (area_slots + 1) * 0x80          area_slots = ce_nor_area<area>_slots (library's own slot count)
```

i.e. the reserved tail is one 0x80 slot per area key slot plus one, and it is exactly the granularity the
allocator uses (§3). Areas 64/65 have no `ce_nor_area*_slots` (never queried by the library, see §5) and
therefore no cross-check.

**Usable window per sector:** `[sector_base, sector_base + 0x10000 - R)`. The reserved `R` bytes sit at the
*end* of the sector (the descriptor is the last 32 of them).

---

## 3. Key table and addressing (PROVEN)

* The area's **first sector** carries `SPA+_BKUPTBL` at `sector_base + 0x20` — PROVEN, 66/66 areas
  (66 occurrences total, every one at `sector offset 0x20`).
* 37 of those first sectors additionally start with the page magic `BKUP03` at `+0x00`
  (`BKUP03` occurs exactly 37× in the whole image and nowhere else). It marks table pages that were
  written through the current write path; it is **not** required to read the table.
* Key entries follow at `sector_base + 0x80 + slot * 0x80`, `slot` = 0,1,2… in library key order:

| entry offset | field | notes | status |
|---|---|---|---|
| `+0x00` | `char name[32]` | ASCII, NUL terminated, NUL padded | PROVEN 66/66 |
| `+0x20` | `u8 blocklist[]` | physical block numbers, terminated by `0x00`, capacity 95 | PROVEN 66/66 |
| `+0x7F` | u8 checksum | `== sum(blocklist) & 0xFF` | PROVEN **66/66** |

**Addressing model:**

```
blocks-per-sector   N  = (0x10000 - R) / R
logical(b)             = (b / N) * (0x10000 - R) + (b % N) * R      # area logical space = sector windows concatenated
key logical offset     = logical(blocklist[0])
key physical span      = gather(logical(blocklist[0]) , size)       # walks sectors in ascending order
blocks needed          = ceil(size / R)                             # PROVEN 40/40 sized keys
```

Validation (QX, computed with no reference to blob bytes):

* blocklist length `== ceil(size/R)` — **40/40** sized keys;
* extents are contiguous runs — **66/66**;
* entry checksum — **66/66**;
* **content check that does not use the geometry**: the first non-filler 0x200 bytes of each captured blob
  (`head needle`) occur in the image at exactly the predicted physical offset for **32/32** pinnable keys.
  The only 3 misses are `ADB_SYS`, `LOC_DAT`, `LOC_DAT2` — exactly the 3 keys the crc gate calls `STALE`
  (§11), and 5 keys (`LDM_DAT`, `HWM_DAT`, `TVDB2`, `TVDB1`, `UI_HMI_CPM`) contain only `00`/`FF` so content
  search cannot pin them at all (geometry pins them uniquely);
* whole-blob verbatim search is the **weaker** test and only finds **22/40** blobs, because 11 of the 40
  extents cross a sector window and are therefore *not contiguous* in the image (§3 worked example) — this
  is precisely the artefact behind the earlier "27 blobs locatable" note; that count is superseded;
* predicted bytes hash to the recorded `ce_nor_k*_crc` for **37/40** keys (§13).

Worked example — `TEL_MSG_SET` (area 4, 8 sectors `0x07..0x0E`, R=`0x2000`, N=7):
blocklist starts at block 1, `size 0x61800` → `logical = logical(1) = 0x2000` → first physical
`0x07*0x10000 + 0x2000 = 0x72000`. **The blob is not contiguous in the image** — the reserved tail of each
sector splits it into 8 runs:

```
0x72000 +0xC000   (tail of sector 0x07 window)
0x80000 +0xE000   (sector 0x08 window, full)
0x90000 +0xE000   (0x09)
0xA0000 +0xE000   (0x0A)
0xB0000 +0xE000   (0x0B)
0xC0000 +0xE000   (0x0C)
0xD0000 +0xE000   (0x0D)
0xE0000 +0x1800   (head of sector 0x0E window)     total 0x61800
```

Two-span case `UI_HMI_UDATA` (a8, R=`0x800`): `0x130800 +0xF000`, then `0x140000 +0x8800`.
`extract_report.json` records every span per key (`spans`, `n_spans`).

**No journal.** There is no per-record header, sequence number, generation counter or CRC in the entry.
Rewrites therefore reuse the block extent in place (the vendor library's lazy-flush model, `NBackupDev.h`:
cyclic keys "periodically flushed", shutdown-class keys "flushed on shutdown only"). This is what makes the
stale-key evidence in §11 conclusive: the block map is correct, the *content* in NOR is an older image.

---

## 4. Copy map — the 40 keys the carrier walk reads

`blk` = blocks in extent; `logical` = offset in the area's logical space; `phys` = **first** physical run in
`nor_drf1.bin` (keys spanning more than one sector window continue at the next sector's window base — see
§3; the exact per-key span list is in `extract_report.json`).
`H` = Shannon entropy (bits/byte). `sessions` = crc equality over QV→QW→QX. `QX` = extractor verdict.

| key | area/slot | size | blk | R | logical | phys | header / magic | H | sessions | QX |
|---|---|---|---|---|---|---|---|---|---|---|
| VCPUEventLog_000 | 0/0 | 0x31000 | 49 | 0x1000 | 0x1000 | 0x1000 | ASCII tag `VCPUEvLogV100` | 5.87 | CHANGED both | EXACT |
| UI_Diag_000 | 2/0 | 0x400 | 1 | 0x400 | 0x400 | 0x50400 | `UI_DiagV101` | 0.62 | stable | EXACT |
| TEL_MSG_SET | 4/0 | 0x61800 | 49 | 0x2000 | 0x2000 | 0x72000 | UTF-16 label head | 0.97 | stable | EXACT |
| UI_COM_SECURE_USERDATA | 5/0 | 0x14000 | 40 | 0x800 | 0x800 | 0xf0800 | `UI_BACKUP_DATA` env | 0.03 | stable | EXACT |
| UI_COM_SECURE_SYSTEMDATA | 5/1 | 0x1000 | 2 | 0x800 | 0x14800 | 0x105000 | `UI_BACKUP_DATA` env | 0.18 | stable | EXACT |
| TEL_SCALL_DIAG_PARAM | 7/0 | 0x2800 | 10 | 0x400 | 0x400 | 0x120400 | `E004.2_<date>` | 0.04 | stable | EXACT |
| UI_HMI_UDATA | 8/0 | 0x17800 | 47 | 0x800 | 0x800 | 0x130800 | `UI_BACKUP_DATA` env | 0.23 | CHANGED both | EXACT |
| UI_HMI | 9/0 | 0x4000 | 4 | 0x1000 | 0x1000 | 0x151000 | `UI_BACKUP_DATA` env | 0.09 | stable | EXACT |
| UI_HMI_SECURE | 10/0 | 0xd000 | 26 | 0x800 | 0x800 | 0x160800 | `UI_BACKUP_DATA` env | 0.21 | CHANGED QW→QX | EXACT |
| UI_HMI_LOCAL_CONFIG | 11/0 | 0x40000 | 64 | 0x1000 | 0x1000 | 0x171000 | `UI_BACKUP_DATA` env | 1.02 | CHANGED QW→QX | EXACT |
| RadioSirius | 12/0 | 0xbc00 | 47 | 0x400 | 0x400 | 0x1c0400 | `0x1673` record head | 1.53 | CHANGED both | EXACT |
| UI_BT_SECURE | 13/0 | 0x8000 | 4 | 0x2000 | 0x2000 | 0x1d2000 | `UI_BACKUP_DATA` env | 0.13 | CHANGED both | EXACT |
| TEL_CALLLIST | 14/0 | 0xc000 | 6 | 0x2000 | 0x2000 | 0x1e2000 | UTF-16 id head | 1.32 | CHANGED QW→QX | EXACT |
| TEL_SystemParam | 15/0 | 0x400 | 1 | 0x400 | 0x400 | 0x1f0400 | zero head | 0.42 | stable | EXACT |
| TEL_SCALL_PARAM | 15/1 | 0x400 | 1 | 0x400 | 0x800 | 0x1f0800 | `E004.2_<date>` | 0.16 | stable | EXACT |
| TEL_ECALL_PARAM | 15/2 | 0x400 | 1 | 0x400 | 0xc00 | 0x1f0c00 | `E004.2_<date>` | 0.16 | stable | EXACT |
| UI_Radio | 16/0 | 0x1f000 | 62 | 0x800 | 0x800 | 0x200800 | binary | 1.67 | CHANGED both | EXACT |
| RadioDB1 | 17/0 | 0xf000 | 30 | 0x800 | 0x800 | 0x230800 | `0x1673` record head | 1.46 | CHANGED both | EXACT |
| RadioDB2 | 18/0 | 0x18800 | 49 | 0x800 | 0x800 | 0x240800 | `0x1673` record head | 0.65 | CHANGED both | EXACT |
| ADB_SYS | 20/0 | 0x1000 | 4 | 0x400 | 0x400 | 0x270400 | date-stamp head | 1.14 | CHANGED both | **STALE 4 B** |
| UI_HMI_CPM | 21/0 | 0x1000 | 1 | 0x1000 | 0x1000 | 0x281000 | zero head | 0.81 | stable | EXACT |
| UI_NAVI_SECURE | 22/0 | 0x5800 | 3 | 0x2000 | 0x2000 | 0x292000 | `UI_BACKUP_DATA` env | 1.21 | CHANGED both | EXACT |
| RTG_DAT | 22/1 | 0x1000 | 1 | 0x2000 | 0x8000 | 0x298000 | `RTG_DAT` | 0.27 | stable | EXACT |
| RTG_RERT | 22/2 | 0x1000 | 1 | 0x2000 | 0xa000 | 0x29a000 | `RERT0001` | 0.13 | stable | EXACT |
| RTP_RCD | 22/3 | 0x1000 | 1 | 0x2000 | 0xc000 | 0x29c000 | `RTP_RCD` @+0x08 | 1.92 | stable | EXACT |
| RTP_RWI | 22/4 | 0x10000 | 8 | 0x2000 | 0xe000 | 0x2a0000 | binary | 0.01 | stable | EXACT |
| TDM_MEM | 22/5 | 0x48000 | 36 | 0x2000 | 0x1e000 | 0x2b2000 | `TDM_BK_0.15` | 0.71 | stable | EXACT |
| LOC_DAT | 22/6 | 0x4000 | 2 | 0x2000 | 0x66000 | 0x304000 | UTF-16 head | 3.83 | CHANGED both | **STALE 71 B** |
| PDM_DAT | 22/7 | 0x1000 | 1 | 0x2000 | 0x6a000 | 0x308000 | binary | 0.86 | CHANGED QW→QX | EXACT |
| LOC_DAT2 | 22/8 | 0x400 | 1 | 0x2000 | 0x6c000 | 0x30a000 | UTF-16 head | 0.86 | CHANGED QV→QW | **STALE 2 B** |
| REM_AREA | 22/9 | 0x19000 | 13 | 0x2000 | 0x6e000 | 0x30c000 | `REM_` @+0x0c | 0.46 | stable | EXACT |
| LDM_DAT | 22/10 | 0x28000 | 20 | 0x2000 | 0x88000 | 0x32a000 | blank `FF` | 0.00 | stable | EXACT |
| HWM_DAT | 22/11 | 0x400 | 1 | 0x2000 | 0xb0000 | 0x358000 | blank `FF` | 0.00 | stable | EXACT |
| MAPUPDATE_DAT | 23/0 | 0x800 | 1 | 0x800 | 0x800 | 0x360800 | `MapUpdateP_v1.02` | 0.22 | stable | EXACT |
| UI_TV | 24/0 | 0x9400 | 37 | 0x400 | 0x400 | 0x370400 | binary | 0.25 | stable | EXACT |
| TVDB1 | 25/0 | 0x9000 | 36 | 0x400 | 0x400 | 0x380400 | blank `00` | 0.04 | stable | EXACT |
| TVDB2 | 26/0 | 0x3000 | 12 | 0x400 | 0x400 | 0x390400 | blank `FF` | 0.00 | stable | EXACT |
| UI_DTS_PARAM | 27/0 | 0x800 | 1 | 0x800 | 0x800 | 0x3a0800 | `UI_BACKUP_DATA` env | 0.36 | CHANGED QV→QW | EXACT |
| RadioUDCtrl | 28/0 | 0x400 | 1 | 0x400 | 0x400 | 0x3b0400 | `0x1673` record head | 0.11 | CHANGED both | EXACT |
| AVP_ResumeInfo | 29/0 | 0x3400 | 13 | 0x400 | 0x400 | 0x3c0400 | binary | 1.52 | CHANGED QW→QX | EXACT |

Geometry per area (first sector, sector count, R, library slot count) is reproduced by
`python tools/backup_keys_extract.py <img> <dir> --sectormap`. All 66 areas carry `SPA+_BKUPTBL` in their
first sector; **37 areas hold the 66 key entries**, and **29 areas hold none**:
`1, 3, 6, 19, 36, 37, 38, 40…56, 60, 61, 62, 63, 65`. Most are single-sector, but three are large and
empty: area 38 (17 sectors), area 63 (31 sectors), area 62 (3 sectors) — provisioned space with no key
entry (their payload, if any, is not addressable through the key table).

---

## 5. 26 keys present at rest that the carrier probe never read

The walk is bounded by `BK_MAX_AREAS 64` and `BK_BLOB_MAX 40` (`src/nor.c`), and all three sessions report
exactly `ce_nor_bk_areas=64, ce_nor_bk_dumped=40, ce_nor_bk_failed=0`. The arithmetic closes: the areas that
do hold keys, in walk order, contain 1+1+1+2+1+1+1+1+1+1+1+1+3+1+1+1+1+1+12+1+1+1+1+1+1+1 = **exactly 40**
entries through area 29 — the cap is reached on the last key of area 29 (`AVP_ResumeInfo`), so every key in
areas 30 and above was skipped, and areas 64/65 were never even visited (`BK_MAX_AREAS 64`). The table shows
26 more valid entries (checksums valid, extents allocated, payload present). `size` here is the **extent
upper bound** (the entry stores no size field; only the library's `GetKeySize` knows the exact length).

| key | area/slot | blk | R | drf1 phys | size ≤ | header | H |
|---|---|---|---|---|---|---|---|
| AVP_GenerationInfo | 30/0 | 4 | 0x400 | 0x3d0400 | 4096 | UTF-16 head | 2.06 |
| APS_PROFILE_1 … _12, _GUEST (13 keys) | 31/0…12 | 1 each | 0x2000 | 0x3e2000 step 0x2000 → 0x3fc000 | 8192 each | binary | 1.42…1.52 |
| HMI_VR | 32/0 | 11 | 0x8000 | 0x410000 | 360448 | binary | 1.63 |
| UI_WLAN_SECURE | 33/0 | 1 | 0x800 | 0x4c0800 | 2048 | `UI_BACKUP_DATA` env | 0.19 |
| NSIRIUS_MPFA | 34/0 | 1 | 0x400 | 0x4d0400 | 1024 | binary | 0.58 |
| QT_Arbiter_ResumeInfo | 35/0 | 1 | 0x2000 | 0x4e2000 | 8192 | `UI_BACKUP_DATA` env | 0.09 |
| SDM_WAY | 39/0 | 83 | 0x1000 | 0x621000 | 339968 | binary | 0.36 |
| UI_NAVI_SECURE3 | 39/1 | 2 | 0x1000 | 0x679000 | 8192 | `UI_BACKUP_DATA` env | 0.86 |
| RDM_RCR | 57/0 | 48 | 0x1000 | 0x791000 | 196608 | binary | 1.91 |
| RDM_LRN | 57/1 | 58 | 0x1000 | 0x7c4000 | 237568 | binary | 0.93 |
| RTL_DAT | 58/0 | 45 | 0x800 | 0x810800 | 92160 | binary | 1.87 |
| UI_CARPLAY | 59/0 | 1 | 0x800 | 0x830800 | 2048 | `UI_BACKUP_DATA` env | 0.18 |
| CARPLAY_BACKUP | 59/1 | 1 | 0x800 | 0x831000 | 2048 | blank `FF` | 0.00 |
| UI_ANDROIDAUTO | 64/0 | 1 | 0x800 | 0xa80800 | 2048 | `UI_BACKUP_DATA` env | 0.41 |

Notes: areas 31 (user profiles), 33 (WLAN), 59/64 (CarPlay / Android Auto) and 39/57/58 (nav/traffic/route
data) are exactly the areas most likely to hold identifying material, and they are the ones the current
caps skip. Area 64 is also outside `BK_MAX_AREAS`, so raising only `BK_BLOB_MAX` would still miss it.
`APS_PROFILE_3…12` share one crc (`0x0ebf4437`) — empty profile slots pre-filled with identical content.

---

## 6. Payload header taxonomy (40 keys)

| class | count | keys |
|---|---|---|
| `UI_BACKUP_DATA` envelope | 9 | UI_COM_SECURE_USERDATA, UI_COM_SECURE_SYSTEMDATA, UI_HMI_UDATA, UI_HMI, UI_HMI_SECURE, UI_HMI_LOCAL_CONFIG, UI_BT_SECURE, UI_NAVI_SECURE, UI_DTS_PARAM |
| own ASCII tag | 9 | VCPUEventLog_000, UI_Diag_000, TEL_SCALL_DIAG_PARAM, TEL_SCALL_PARAM, TEL_ECALL_PARAM, RTG_DAT, RTG_RERT, TDM_MEM, MAPUPDATE_DAT |
| ASCII tag not at offset 0 | 2 | RTP_RCD (`+0x08`), REM_AREA (`+0x0c`) |
| `0x1673` record head (Radio family) | 4 | RadioSirius, RadioDB1, RadioDB2, RadioUDCtrl |
| UTF-16 head | 4 | TEL_MSG_SET, TEL_CALLLIST, LOC_DAT, LOC_DAT2 |
| date-stamp head | 1 | ADB_SYS |
| blank / never-written constant | 6 | LDM_DAT, HWM_DAT, TVDB2 (`FF`), TVDB1 (`00`), PDM_DAT (`FF` head), UI_HMI_CPM / TEL_SystemParam (zero head) |
| opaque binary | rest | UI_Radio, RTP_RWI, UI_TV, AVP_ResumeInfo |

Blank keys verify byte-for-byte as constants, which proves the raw device and the library agree on erased
data — the library does **not** invent a zero-fill for erased blocks it never wrote (`FF` stays `FF`).

---

## 7. `UI_BACKUP_DATA` envelope schema

14 instances in QX = the 9 enumerated keys + 5 of the un-enumerated ones (every envelope in the image is a
table entry; no orphan envelopes). PROVEN layout:

```
+0x00  char[16]  "UI_BACKUP_DATA", NUL padded (+0x0E/+0x0F are always 00)
+0x10  u32 LE    0x00000020                          -- same value in all 14 instances
+0x14  u16[]     store path, UTF-16LE, NUL-NUL terminated (3..15 UTF-16 chars observed)
+..    zero padding
+0x34  or +0x200   first non-zero payload byte       -- two variants, see below
```

| instance | area | path chars | terminator | first payload byte |
|---|---|---|---|---|
| 0xf0800 UI_COM_SECURE_USERDATA | 5 | 15 | 0x32 | 0x200 |
| 0x105000 UI_COM_SECURE_SYSTEMDATA | 5 | 15 | 0x32 | 0x200 |
| 0x130800 UI_HMI_UDATA | 8 | 3 | 0x1a | 0x34 |
| 0x151000 UI_HMI | 9 | 3 | 0x1a | 0x34 |
| 0x160800 UI_HMI_SECURE | 10 | 3 | 0x1a | 0x34 |
| 0x171000 UI_HMI_LOCAL_CONFIG | 11 | 3 | 0x1a | 0x34 |
| 0x1d2000 UI_BT_SECURE | 13 | 8 | 0x24 | 0x34 |
| 0x292000 UI_NAVI_SECURE | 22 | 7 | 0x22 | 0x34 |
| 0x3a0800 UI_DTS_PARAM | 27 | 3 | 0x1a | 0x200 |
| 0x4c0800 UI_WLAN_SECURE | 33 | 4 | 0x1c | 0x200 |
| 0x4e2000 QT_Arbiter_ResumeInfo | 35 | 9 | 0x26 | 0x200 |
| 0x679000 UI_NAVI_SECURE3 | 39 | 7 | 0x22 | 0x34 |
| 0x830800 UI_CARPLAY | 59 | 4 | 0x1c | 0x200 |
| 0xa80800 UI_ANDROIDAUTO | 64 | 11 | 0x2a | 0x200 |

**PROVEN:** magic, the `0x20` constant at `+0x10`, the UTF-16LE path position, absence of any CRC/size in
the envelope, payload is whatever follows up to `GetKeySize`.
**INFERRED (not proven):** `+0x10` is a header/version constant rather than a length — a length reading is
contradicted by paths that run past `0x20`. The two padding variants (`0x34` vs `0x200`) look like two
store-path buffer sizes; nothing in the envelope marks which variant a key uses, and it does not correlate
with area, size or write time. Resolving this needs Track A's decoded table or `GetKeyInfo` semantics.

---

## 8. Envelope vs storage: where the length comes from

The 0x80-byte entry holds no size field, and the envelope holds no size field either. The only length
authorities are (a) `NBackupData::GetKeySize` on the device and (b) the extent length (`blocklist` count ×
R) as an upper bound. This is why the embedded manifest in the extractor carries sizes, and why the 26
un-enumerated keys are exported as extent-sized with `size_source = "extent-upper-bound"`.

---

## 9. Entropy audit — no encryption at rest (66/66 keys)

Method: Shannon entropy per key (all 66, including the recovered ones). Highest values in the whole set:
`VCPUEventLog_000` 5.87 (binary/compressed event log, not crypto), `LOC_DAT` 3.83, `RTP_RCD` 1.92,
`RDM_RCR` 1.91, `RTL_DAT` 1.87, `UI_Radio` 1.67. Nothing approaches the ≥7.0 bits/byte band that encrypted
data would require. The whole `nor_drf1.bin` sits at ≈0.9 because most of it is reserved/padding space.

| key (name claims secrecy) | H (bits/byte) | verdict |
|---|---|---|
| UI_COM_SECURE_USERDATA | 0.03 | plaintext, structured |
| UI_COM_SECURE_SYSTEMDATA | 0.18 | plaintext, structured |
| UI_HMI_SECURE | 0.21 | plaintext, structured |
| UI_BT_SECURE | 0.13 | plaintext, structured |
| UI_NAVI_SECURE | 1.21 | plaintext, structured |

No key reaches the ≥7.0 bits/byte band that encrypted or compressed-then-encrypted data would require, and
no key carries a key-derivation or wrapper structure. **`SECURE` = OEM access-class naming, not
confidentiality.** Consequence for the project: extracted key material must be treated as cleartext PII at
all times; there is no "it's encrypted on the stick" mitigation.

---

## 10. Stability across three sessions (QV → QW → QX, joined on area+slot, not filename)

| verdict | count |
|---|---|
| identical crc in all three sessions | 22 |
| changed between QV and QW only | 2 (LOC_DAT2, UI_DTS_PARAM) |
| changed between QW and QX only | 5 (UI_HMI_SECURE, UI_HMI_LOCAL_CONFIG, TEL_CALLLIST, PDM_DAT, AVP_ResumeInfo) |
| changed in both intervals | 11 (VCPUEventLog_000, UI_HMI_UDATA, RadioSirius, UI_BT_SECURE, UI_Radio, RadioDB1, RadioDB2, ADB_SYS, UI_NAVI_SECURE, LOC_DAT, RadioUDCtrl) |

Sizes never change (fixed `GetKeySize`), only content. The 18 volatile keys are the live/UI/nav/radio class;
the 22 stable ones are parameter/diagnostic/blank class. QV's blob filenames differ from QW/QX (the old
`bk_san` naming bug), which is why the join must be on `area+slot`.

---

## 11. Why the 3 non-reproducing keys cannot be reproduced from the image

Root cause, in the carrier code: `step_nor()` calls `dump_raw_device(L"DRF1:", …)` (`src/nor.c:554`)
**before** `lane_backupdata()` (`src/nor.c:556`), and `NBackupDev.h` documents lazy flushing (cyclic keys
flushed periodically, shutdown-class keys on shutdown only). So for hot keys the raw image is a snapshot
taken *before* the library read, and the CRC the probe recorded belongs to the newer content.

Measured evidence (QX), with the differing offsets — byte values never shown:

| key | recorded crc | image-geometry crc | differing bytes | offsets in blob |
|---|---|---|---|---|
| ADB_SYS | `0xa8f26fcb` | `0x29b2d480` | 4 | `0x1c`, `0x1d`, `0x180`, `0x181` (two u16 fields — a tick that advanced) |
| LOC_DAT | `0xa0293f3b` | `0xb0e9ef60` | 71 | scattered (`0x0`, `0x8..0xf`, `0xa4`… ) — head + record table region |
| LOC_DAT2 | `0xe553a4aa` | `0x2739d45e` | 2 | `0x0`, `0xc` |

Cross-checks that rule out a model error:

* the same geometry reproduces every *other* key in those areas byte-exactly (`PDM_DAT`, `REM_AREA`,
  `LDM_DAT`, `HWM_DAT`, `RTG_*`, `RTP_*`, `TDM_MEM` in area 22; `UI_HMI_CPM` in area 21);
* a full-image content search finds **no** byte-identical copy of these three blobs anywhere in QX
  (they are not relocated — they simply are not in the image yet);
* the same run on the QW image yields 38/40 with only `LOC_DAT`/`LOC_DAT2` stale, and QV yields 37/40 with
  a *different* stale set (`UI_Radio`, `UI_NAVI_SECURE`, `LOC_DAT`) — consistent with random flush timing,
  inconsistent with a layout gap;
* one flipped bit in the image is caught and localised (`--mutate-at`, §13), so the crc gate is real.

Practical fixes (carrier side, not applied in this track): dump `DRF1:` **after** the key walk, or dump it
twice (before/after) and prefer the post-walk copy; or flush before the raw dump if a flush is ever allowed.
Until then the honest expectation for a single-session extraction is **37–38/40**, and 40/40 requires two
captures of the same session.

---

## 12. PII-offset audit (offsets only — nothing quoted)

Method (all sieves use **maximal** runs, so a long token is never mis-counted as several identifiers):

| sieve | definition |
|---|---|
| carrier gate | `ls_id_hit()` from `src/logsieve.h`: case-insensitive token `vin`, ASCII + UTF-16LE + UTF-16BE |
| VIN-shape | maximal run of `[A-HJ-NPR-Z0-9]` of length **exactly 17**, ASCII and UTF-16LE (real VIN syntax) |
| IMEI-shape | maximal run of **15 digits**, not zero-leading, **Luhn-valid** |
| phone-shape | maximal run of 7…14 digits (ASCII and UTF-16LE) |
| id-like | maximal run of ≥9 `[A-Z0-9-]` containing both letters and digits |

Scanned: all **66** keys (40 captured blobs + the 26 recovered by the extractor).

**(a) the carrier's own gate — explains the two `redacted` inventory heads exactly:**

| key | token hits | blob offsets (enc) | drf1 offsets | inventory head |
|---|---|---|---|---|
| RadioSirius (a12) | 3 | `0x136c` (16), `0x1492` (16), `0x136b` (BE) | `0x1c176c`, `0x1c1892` | `redacted` |
| RadioDB2 (a18) | 4 | `0x127a`, `0x2422` (16), `0x1279`, `0x2421` (BE) | `0x241a7a`, `0x242c22` | `redacted` |

2/2 in both directions: only these two blobs contain the token, and only these two heads were redacted.
**Caveat:** the gate is a *token* scan, so `redacted` proves the bytes `vin` occurred — it is not proof that
a VIN value is present. Both hits sit inside Radio record bodies (field-name-shaped occurrences).

**(b) VIN-shape: 0 hits in 66/66 keys.** No VIN value exists in any key payload of this vehicle session.
The earlier Track B note claiming VIN-shaped runs in `ADB_SYS` / `TEL_CALLLIST` was a **false positive** of a
non-maximal pattern (it also accepted `I`/`O` and matched inside longer tokens) and is hereby retracted.

**(c) IMEI-shape: 0 hits. Email-shape: 0 hits.** (Digits occur only inside the shapes below.)

**(d) phone-shape — 58 hits, and this is the real exposure:**

| key | hits | digit-length / encoding detail | first blob offsets |
|---|---|---|---|
| TEL_CALLLIST (a14) | **30** | 26 × 11 digits, 4 × 10 digits, all UTF-16LE | `0x26a`, `0x52a` … |
| UI_HMI_UDATA (a08) | **22** | 14 × 11 digits, 8 × 8 digits, all UTF-16LE | `0x9c0`, `0xa32` … |
| UI_Diag_000 (a02) | 1 | 8 digits ASCII (`0x504d4`) | `0xd4` |
| TEL_SCALL_DIAG_PARAM (a07) | 1 | 8 digits ASCII | `0x7` |
| TEL_SCALL_PARAM (a15/1) | 1 | 8 digits ASCII | `0x7` |
| TEL_ECALL_PARAM (a15/2) | 1 | 8 digits ASCII | `0x7` |
| ADB_SYS (a20) | 1 | 8 digits ASCII (date field) | `0x0` |
| SDM_WAY (a39/0, un-enumerated) | 1 | 8 digits ASCII | `0xa3d` |

10–11-digit UTF-16LE runs in `TEL_CALLLIST` (call history) and `UI_HMI_UDATA` (user profile) are
**telephone numbers**, stored in cleartext (§9). The six 8-digit ASCII hits sit in date fields — confirmed
for `ADB_SYS` (date-stamp head) and the three `E004.2_<date>` heads; `UI_Diag_000 +0xd4` and
`SDM_WAY +0x4` are 8-digit runs whose date semantics were not individually confirmed.

**(e) id-like tokens — 39 hits in 14 keys:**

| key | hits | first blob offsets |
|---|---|---|
| UI_HMI_UDATA (a08) | 14 | `0x99f2`, `0x9b1a`, `0x9b4a` … |
| RTP_RCD (a22/3) | 4 | `0x1c`, `0x3c`, `0x140` … |
| SDM_WAY (a39/0, un-enumerated) | 4 | `0xa3d`, `0x1e4d`, `0x157cd` … |
| LOC_DAT (a22/6) | 2 | `0x21d`, `0x2215` |
| REM_AREA (a22/9) | 2 | `0x58`, `0x78` |
| UI_NAVI_SECURE3 (a39/1, un-enumerated) | 2 | `0x8d9`, `0xcd9` |
| RDM_RCR (a57/0, un-enumerated) | 2 | `0x64`, `0x84` |
| RDM_LRN (a57/1, un-enumerated) | 2 | `0x44`, `0x64` |
| RTL_DAT (a58/0, un-enumerated) | 2 | `0x5c`, `0x7c` |
| UI_ANDROIDAUTO (a64/0, un-enumerated) | 2 | `0x5b8`, `0x5d8` |
| RTP_RWI (a22/4) | 1 | `0xd` |
| TDM_MEM (a22/5) | 1 | `0x15` |
| PDM_DAT (a22/7) | 1 | `0x315` |

Also flagged (not an identifier shape, but high-entropy opaque material worth a note):
`UI_HMI_LOCAL_CONFIG` holds four maximal uppercase-alphanumeric runs of **55 / 78 / 55 / 78** characters at
blob `0xae1`, `0x125f4`, `0x206b5`, `0x321c8` → drf1 `0x171ae1`, `0x1845f4`, `0x1936b5`, `0x1a61c8`; inside
two of them sit packed 14-digit ASCII runs at stride 8. These are config tokens / numeric tables, far from
VIN syntax, but they are the largest unlabelled identifier-shaped objects in the set.

**Bottom line for project policy.** With §5 (26 further keys readable, incl. user profiles in area 31 and
CarPlay / Android Auto pairing in areas 59/64) and §9 (no encryption at rest), a stick copy of `DRF1:` is a
**cleartext PII copy**: confirmed telephone numbers in `TEL_CALLLIST` and `UI_HMI_UDATA`, plus account/device
identifier-shaped tokens in 14 keys. No VIN was found in this session, but absence here is not a property of
the format — the format carries whatever the vehicles write, so the redaction/consent gates must stay.


---

## 13. Extractor: `tools/backup_keys_extract.py`

```
python tools/backup_keys_extract.py <nor_drf1.bin> <outdir> [--list keys.txt]
                                    [--capture <capture-dir>] [--manifest-from <inventory.json>]
                                    [--report out.json] [--no-write] [--sectormap]
                                    [--mutate-at <hexoff>] [--quiet]
```

* **Discovery is 100 % content-driven**: area geometry from the erase-sector descriptors, key locations from
  the in-image `SPA+_BKUPTBL` entries (name + blocklist + checksum). It never reads the capture's
  `nor_bak_*.bin` files unless `--capture` is given, and it never imports Track A's
  `tools/nor_table_decode.py`.
* Sizes/CRCs for self-verification come from the embedded 40-key manifest (mirrored from QX
  `inventory.json`), or from `--manifest-from <inventory.json>` to verify another session. Keys found in
  the image but absent from the manifest are exported and flagged `UNVERIFIED`.
* Statuses: `EXACT` (crc32 == recorded crc), `STALE` (image older than the read; `--capture` adds the
  differing-byte count and first divergence), `UNVERIFIED`, `NO_TABLE_ENTRY`.
* Writes `<area>_<slot>_<name>.bin` plus `extract_report.json` (offsets, spans, crcs, entropy, PII-token
  offsets, header class). Refuses to write inside a capture directory. Prints no payload bytes.
* `--help` states that production use will switch to the table-driven path once Track A's decoder lands,
  and that STALE is a capture-ordering artefact rather than a decode failure.

Measured verification (this run):

| session | keys in scope | manifest keys | EXACT | STALE | byte-identical to capture blobs | entry checksums |
|---|---|---|---|---|---|---|
| QX | 66 | 40 | **37/40** | 3 (ADB_SYS 4 B, LOC_DAT 71 B, LOC_DAT2 2 B) | **37/40** | 66/66 |
| QW | 66 | 40 | **38/40** | 2 (LOC_DAT 45 B, LOC_DAT2 2 B) | **38/40** | 66/66 |
| QV | 66 | 40 | **37/40** | 3 (UI_Radio, UI_NAVI_SECURE, LOC_DAT) | 34/34 matched files† | 66/66 |

† QV wrote only **37 distinct** `nor_bak_*.bin` names for its 40 keys (the old `bk_san` name-scrub collapsed
duplicates), so the file-level gate is only evaluable for 34 keys there — all 34 match; the crc-level
`37/40` is the authoritative number for QV. QV's stale set differs from QX/QW, which is itself evidence that
staleness is flush-timing, not layout.

Negative control: `--mutate-at 0x151400` (one bit inside `UI_HMI`'s extent) drops QX to 36/40 and reports
`STALE UI_HMI 1 byte(s) differ, first @0x400` — exactly the mutated byte. The gate is not vacuous.

---

## 14. Open questions

1. **Exact size of the 26 un-enumerated keys** — needs `GetKeySize` on-carrier (i.e. raising `BK_BLOB_MAX`
   / `BK_MAX_AREAS`), or a size field elsewhere in the SPA table that Track A's decode may reveal.
2. **Envelope `+0x10` semantics and the `0x34` vs `0x200` padding variants** (§7) — two store-path buffer
   sizes are suspected; the discriminator is not in the envelope.
3. **Block allocator policy** — nothing records which extents are free, how rewrites choose blocks, or what
   `BKUP03`-marked table pages add; only "contiguous extent + checksum" is proven.
4. **29 key-less areas** (1, 3, 6, 19, 36, 37, 38, 40…56, 60, 61, 62, 63, 65) have a valid descriptor and a
   valid `SPA+_BKUPTBL` page whose entry list is empty. Three of them are big (area 38 = 17 sectors,
   area 63 = 31, area 62 = 3), so they are not just unused slots: either they are reserved for future keys,
   or their content is addressed outside the key table. Untested.
5. **`blocklist` is u8** → block index wraps past 256. With `R = 0x400` a 22-sector area would already
   exceed it; either such areas cannot exist or the index has an extension that is unproven here.
6. **Stale-key recovery** — dumping `DRF1:` twice (before/after the key walk) is the proposed fix and needs
   one carrier session to confirm that the post-walk image closes the 2–3 key gap.
