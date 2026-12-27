# Field findings - QX run (capture sensusprobe-20261227-003726-QX) - FINAL capture

Two-session trip, resolved clean. The delivered export (session 2, 63/63
files, 19,735,387 B) passes EVERY integrity gate; the trip also produced
three bonus pieces of platform intelligence.

## 1. What actually happened (log forensics)

- Session 1 (boot A, log banner tick 103393): everything nominal through
  raw-pass (7 prb reads done) and NOR keys 0-15; from ~tick 139.5k the
  key-walk CRAWLS (areas 16-26 take ~40 s vs ~10 s baseline); ends
  `[182105] Exiting` + `=== log close ===` mid-area-26 - orderly end
  (tile closed), NEVER exported. Correlates with the operator's "unit
  appeared to shut off" - consistent with an IHU sleep/resume episode;
  post-resume the backup subsystem was slow (resume-time housekeeping
  contending for NOR). It did not crash.
- Session 2 (boot B, banner tick 65597): full clean run; "sat on the nor
  section" = the same NOR-latency behavior, completed, exported 00:37:26.
- `state.txt: deaths=1` and **no strike/learned lines** - session 2 found
  session 1's `pending=NorStep` marker and applied the CONSENTED-DEATH
  EXEMPTION on its first field use: death counted, zero store blame,
  `rd=` path untouched. The QV-review High fix is field-proven.
- Session 2's own log lines were mostly overwritten (SensusProbe-run.txt
  is append-mode and the two sessions' tails interleave; fragments of
  session 2 survive at ticks 117-120k next to session 1's 141-182k
  stream). Cosmetic; the inventory.json (memory-built, exported once) is
  authoritative and intact. HARDENING CANDIDATE (backlog, not field-
  blocking): per-session log file names (run-<utc>.txt) or a session
  fence + flush discipline so concurrent/overlapping sessions cannot
  scribble on one file.

## 2. Integrity verdict on the delivered export (all gates pass)

- **Frame headers 7/7**: `ce_prb<i>_fsize/usize` reproduce the QW
  `ce_scan<i>` constants EXACTLY (0x3ff4f9/0x7912d2 ... 0xb14/0x31) -
  the built-in cross-check passed completely; blob file CRCs == recorded
  `ce_prb<i>_crc` 7/7. SWDL frame headers for our unit are now IN HAN
  (`DSK0_0_prb.bin` ... `DSK0_6_prb.bin`).
- **NOR keys**: 40/40 blob-file CRC == `ce_nor_k*_crc`; `dumped=40
  failed=0 over_budget=none`; vs QW 24 identical / 16 changed - the 5
  beyond the known 13-live set (UI_HMI_SECURE, UI_HMI_LOCAL_CONFIG,
  TEL_CALLLIST, PDM_DAT, AVP_ResumeInfo) are shutdown-state/user-touch
  class (AVP + PDM = power-down writers; envelope headers carry
  timestamps), i.e. normal live-car behavior, not contention damage.
- **nor_drf1.bin**: 12,582,912 B, crc 0xe4062b49; vs-QW delta 44 blocks
  (was 30) - same journal/envelope-page shape, slightly more churn from
  the power event. Three-session diff = refined region map for BKUPTBL
  decode.
- **flashlite4_arm.dll**: 3,989,504 B, MZ header, `g0_action =
  copied_forced@3665919` - the per-file consent mechanism worked exactly
  as designed (offset-only echo, magic redacted, blob stick-private).
- Baselines: head16 b8b53e24 / tail8 c71c0011 / probe30 443bd935 all
  MATCH (pass #8).

## 3. M2/M3 material inventory - COMPLETE

| Need | Source |
|---|---|
| Read primitive (IOCTL_DISK_READ SG_REQ ladder) | field-proven 8 sessions, raw_pass_done every run |
| Frame region starts (7) | ce_scan (QV+QW, deterministic) |
| Frame headers (7 x 4 KiB) | DSK0_*_prb.bin (QX) |
| SWDL tool binary | sys_cfg_flashlite4_arm.dll.bin (QX, 3.9 MB, stick-private) |
| Backup region map + envelopes | nor_drf1.bin x3 sessions + 40 key blobs x3 |
| Backup key schema | ce_nor_k* + envelope magics (UI_BACKUP_DATA/V1xx) |
| Card identity | ce_mmc_cid_hex (G80MES) |
| Crash-safe consent patterns | NorStep exemption field-proven |

**No further field trips are required for M2.** Offline work: BKUPTBL
table decode (drf1 3-session diff pinpoints table pages), envelope
dissection (stable keys = config, live keys = state), flashlite RE for
the SWDL frame/checksum protocol -> hand-off doc + design v1.3.
