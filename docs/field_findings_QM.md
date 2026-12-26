# Field findings — QM rev3, first QM outing (capture `sensusprobe-20261226-044744-QM`)

Unit as re-flashed with QM rev3 (`43368d87…`, sha verified). Stick cfg:
`reset=1` + `rd=DSK1_`. Run completed cleanly: `DONE.txt files=5 bytes=153905`,
device `utc=2026-12-26T04:47:44Z`, post-run ladder state `level=1 deaths=0`.

## Headline: the RAW-PASS primitive is CONFIRMED on 3.2

`rd=DSK1_` (the 7.5 GiB USB stick's own store — deliberately the safest
target) exercised `DeviceIoControl(hStore, IOCTL_DISK_READ, SG_REQ)` in
user mode end-to-end:

| Evidence | Result |
|---|---|
| `ce_mbr_sig_DSK1_` | `0xAA55` — head read via SG_REQ |
| `ce_gpt_lba1` | fail (no `EFI PART`) — plain MBR disk |
| MBR entry0 PC-decoded | `boot=0x80 type=0x0C start=2048 sectors=15726592` |
| Store-API `part0_sectors` | `15726592` — **identical** |
| `ce_mbr_holes` | 1: `[0, 2048)` — the standard 1 MiB alignment gap |
| `head16.bin` / `probe30.bin` CRCs | PC-computed == device-reported, both MATCH |
| `probe30` (LBA 11763712 × 8) | all `0xFF` — stick free space, mechanism OK |
| `free_sectors` | 2047 ≈ the alignment gap |

**Conclusions:** (1) user-mode raw sector access works on this platform —
no security gate, contradicting the retracted v1.1 theory; (2) SG_REQ
offsets are **disk-absolute LBAs** consistent with store-partition geometry
(this settles the addressing question for the M2 hand-off); (3) the capture
pipeline (read → crc → blob → manifest → stick) is trustworthy bit-for-bit.

## Ladder / cfg machinery — all verified live

Log audit trail complete: `autoladder: state reset` → `cfg: rd= implies
level 1 (RAW-PASS escalation)` → `store: census begin level=1`. The rev3
imply-clamp is what made `rd=` work on a freshly-reset L0 ladder. Autoguard
skipped the optical store (`skipped_auto_no_media`); no `rd_target_skipped_by`
line — the good negative; clean export advanced L0→L1.

## Bug found #1 (QN-fixed): every forensics file copy failed 0x57

The ring inventory worked perfectly (`\HDD6` ring enumerated, slots listed
e0…e73+), but **all six grab attempts failed with `0x00000057`
(ERROR_INVALID_PARAMETER)** — zero vendor files copied. Root cause:
`CreateFileW(..., FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, ...)`
— `FILE_ATTRIBUTE_NORMAL` is only valid *alone*; CE7 rejects the combo.
Directory APIs don't care, hence listing-works/copies-die. Fixed in QN
(drop the attribute). This path had never executed on-unit before QM, so no
earlier conclusion depended on it.

## Bug found #2 (QN-fixed): grab report key collision

Report keys used `gi = grabbed + blocked`, so open-failures (which bump
neither counter) all wrote `g0_*`, overwriting each other. QN uses a
dedicated per-attempt counter.

## Ring intelligence from the listing (content NOT yet harvested)

Slot naming matches aoihu's format (`<seq3>_<YYYYMMDDHHMMSS>_<trigger>`):

- Many `*_DTCEC2E00` slots (2026-12-14…25) — DTC-trigger event captures, frequent, benign-looking cadence.
- **Two `_R` (reset) slots: `104_20261225154217_R` and `108_20261225164920_R`.**
  Slot 108_R carries the crash-adjacent set: `Exception.log` (256 KiB),
  `HL.TXT` (8 KiB), `ERROR.LOG`, `QT.TXT`/`QT_EXPT.TXT`, `SER_MSG.LOG`,
  `SW.LOG` (5 MiB), plus `IHUInfo.txt`. Timestamps are candidates for the
  QK direct-run incident and/or the flash-cycle resets — content will say.
- `\Windows\DumpFiles` produced nothing; `DumpSettings` registry key **absent**.
- **QN's next capture should pull 108_R's set** — which means the VIN gate
  will finally be field-tested: vendor logs on this unit very likely contain
  the VIN and will fail closed unless cfg has `grab_ids=1`.

## DSK0_ (unchanged, and why the next outing matters)

Store-API view re-confirmed: 13,434,880 sectors, 4 partitions (Part00
1,800,192 → `\SD`; **Part01 1,310,720 — no fs/volume, unmounted**; Part02
→ `\SD2`; Part03 6,291,456 → `\SD3`), `free_sectors=0`. Partitioned sum
10,713,088 → **2,721,792-sector hole**. The 3.0 user-area probe LBA
11763712 sits inside that hole under the contiguity assumption. QN adds the
**tail8 blob export** so the disk-end (backup-GPT / HPA evidence) is
inspectable PC-side, not just CRC'd.

## PII status of this capture

Zero vendor file content was harvested (bug #1), so the UTF-16/ASCII VIN
gate has **not yet been exercised on real data**; `blocked_pii: 0` simply
reflects "nothing read". This capture contains only our own blobs (stick
MBR + 0xFF) and metadata.

## Next outing (QN)

1. Uninstall QM tile → flash `SensusProbe-QN.vbf` (`a8c7c0c2…`).
2. cfg: `rd=DSK0_` — and a decision: `grab_ids=1` if we want the crash logs
   in the same trip (they will otherwise be PII-blocked; stick never leaves
   your hands, and reports/docs stay sanitized by policy). No `reset=` needed.
3. Expected: DSK0 RAW-PASS (head16 MBR decode vs the 4 store parts, tail8
   blob, probe30 at 11763712 inside the hole) + first real forensics copies.
