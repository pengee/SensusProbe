# Field findings — QR (captures `sensusprobe-QR/20261226-184807` + `184913`)

> PII note as always: capture folders (gitignored) contain vendor log copies;
> sanitized findings only. The raw `DSK0__*.bin` blobs are disk sectors, no
> PII, but stay with the gitignored captures for one-capture-coherency.

## First: RAW-PASS on DSK0 succeeded (and the unit is healthy)

The IHU woke after a sleep cycle; the trip ran the staged stick exactly as
planned: `cfg_found: \UH10\SensusProbe-cfg.txt` (new field, working),
`rd=DSK0_` parsed, `raw_pass_done: ioctl_disk_read`, three blobs exported,
`DONE 14 of 14`, `deaths=0`. PII gate again blocked both `SER_MSG.LOG`
fail-closed.

**Primitive validation of the third-party's key claim, on our unit:** the
blockdev-path probe sent an 8-sector `SG_REQ` to `\\DSK0:` and got
**error 9 (ERROR_INVALID_BLOCK)** — while the identical request on DSK1 (the
USB stick) and DSK3 (RAM disk) returned data with valid MBRs. That is the
ihu-emmc-dump "eMMC accepts only 4 sectors per IOCTL_DISK_READ" ceiling,
independently reproduced. The QR-rev2 `sg_read_ladder` (whole-request fast
path → per-sector with retries → zero-fill+count) then delivered everything
through the store-handle path: `ce_head_bad_DSK0_ = 9`,
`ce_tail_bad = ce_probe30_bad = 0`.

**Integrity + determinism:** all three blob CRCs computed PC-side equal the
device-reported CRCs, and equal each other across the two runs (head
`0xb8b53e24`, tail `0xc71c0011`, probe30 `0x443bd935`) — raw reads are
reproducible sector-for-sector, including which 9 head sectors are unreadable.

## DSK0 layout (Appendix A constants)

- 13,434,880 × 512 B user area, **MBR only**: LBA 1 ≠ `EFI PART`, and the
  last four sectors (tail8) are **all zeros** — no GPT header anywhere, no
  backup GPT, no visible HPA fingerprint at the tail. (Closes the QN
  tail-as-HPA/backup-GPT question: negative.)
- MBR, decoded bit-exact from our head16 blob — 4 primaries, all type 0x0B
  (FAT32/CHS-LBA):

  | part | start | count | end |
  |---|---|---|---|
  | p1 | 34,816 | 1,800,192 | 1,835,008 |
  | p2 | 1,835,008 | 1,310,720 | 3,145,728 |
  | p3 | 3,145,728 | 1,310,720 | 4,456,448 |
  | p4 | 4,456,448 | 6,291,456 | **10,747,904** |

  p1 count == store-API `part0_sectors` (1,800,192): store Part00 == MBR p1.
- **Front gap** LBA 1..34,815 (17 MiB): 9 of the first 16 sectors are
  unreadable (zero-filled, identical set across runs) — corroborates the
  third-party "~16386 unreadable sectors near the start"; their observation
  that LBA 0 itself reads fine is confirmed too. Vendor protected gap;
  record as known zone.
- **OS tail gap** 10,747,904..13,434,879 (2,686,976 sectors). Its start
  equals the third-party `NAND_MAP` SWDL top sector **bit-exactly**, on a
  different car — their partition-end anchor is confirmed independent.
- **probe30 (LBA 11,763,712 = their RAMIMAGE2 + 52 slots): framehdr fail.**
  The bytes are low-entropy structured data (131 distinct values, 4 of 8
  sectors zero) — NOT an LZ4 frame header. Conclusion: their observed region
  offsets do not port 1:1 across units (their README admits the offsets are
  empirical from one dump; OTA bank population varies per car). The portable
  discovery method is their `--scan` frame-signature walk — for us: a cfg
  `probe=<lba list>` key (QS backlog) so the next trip can find OUR unit's
  frame starts (first candidate: LBA 10,747,904, stride 8192).

## Ladder behavior — the "did not advance" observation, explained

Two runs, 66 s apart, same stick:

1. Run 1: fresh stick ⇒ `autoladder: state volume new` ⇒ ladder L0; cfg
   `rd=` implies L1 ⇒ ran L1 + RAW-PASS ⇒ clean export ⇒ **advanced; state
   file now `level=2`**.
2. Run 2: `autoladder: state loaded` ⇒ ran **at L2** — it DID advance, but
   L2's only addition is per-partition `OpenPartition` enumeration, which the
   `rd=` escalation had already exercised in run 1. Report delta between runs:
   ~1 byte. Status line now correctly reads "at metadata cap (raw needs
   cfg rd=)" — by design, every further run with this cfg is identical.
3. Side benefit: run 2 became an unplanned determinism control (§above).

## Census notes

| store | device | sectors | sg read |
|---|---|---|---|
| DSK0_ | MMC1 ($device\DSK0) | 13,434,880 | capped (err 9 @8sec via blockdev path; per-sector works via store) |
| DSK1_ | USB stick | 15,728,640 | ok (positive control) |
| DSK2_ | ATA_HDD | 195,371,568 (93.2 GiB) | err 9 (cap or unsupported via this path) |
| DSK3_ | DMARamDisk | 2,097,152 (1 GiB) | ok, MBR valid |
| DSK4_ | DVDWrap | GETINFO err 22 (no media) | autoguard skipped |

## Next steps

1. M2 hand-off now has: verified primitive + per-store ceiling + protected
   zone map + confirmed OS-tail anchor + determinism proof. Add the
   4-sector-chunk, resumable-part design (third-party-proven at 6.4 GiB) to
   the M2 spec.
2. QS candidates: cfg `probe=<lba list>`; mmc CID/CSD query (0x24000) behind
   the `MMCDisk` profile gate; framehdr re-probe at 10,747,904 to pin OUR
   SWDL start.
3. Keep the stick cfg as-is for regression runs — identical output is now a
   testable invariant (compare the three blob CRCs).
