# Field findings — QO, forensics breakthrough (capture `sensusprobe-20261226-053010-QO`)

> **PII NOTE:** this run's capture folder contains vendor log copies that
> include personal data originating from the owner's paired phone (contact
> names, message text). The folder is therefore **gitignored and never
> committed** (`capture/` in .gitignore, added 2026-12-26). This document
> contains sanitized technical findings only.

## Confirmed working (first time in the field)

1. **Vendor-log file opens.** The QO minimal open signature
   (`GENERIC_READ`, `READ|WRITE` share, `OPEN_EXISTING`,
   `FILE_ATTRIBUTE_NORMAL` alone) copied 10 of 10 candidates — zero `0x57`.
   The two dropped parameters (`FILE_FLAG_SEQUENTIAL_SCAN`,
   `FILE_SHARE_DELETE`) were the culprits (which of the two, or both, is
   unknowable without re-testing; irrelevant — the minimal shape works).
2. **`_R` slot prioritization.** Both reset-trigger slots were selected
   (`104_20261225154217_R`, `108_20261225164920_R`) even though newer
   DTC-event slots existed — exactly the intended QO behavior. From each:
   `Exception.log` (256 KiB), `HL.TXT` (8 KiB), `ERROR.LOG` (20 KiB),
   `SER_MSG.LOG` (1 MiB), `IHUInfo.txt` (1.5 KiB). Total 2,681,902 bytes,
   manifest CRC'd, `DONE files=13 of 13`.
3. **Ladder.** Clean census at L1 (state was L1 after QN), advanced to L2
   on export, `deaths=0`, autoguard skipped the empty optical store.

## The PII gate did NOT malfunction — and the evidence chain

The gate reported `blocked_pii: 0`, yet a PC rescan of the copied
`SER_MSG.LOG` files hits the sieve (case-insensitive `vin` from `RcvInfo`
at ~43 K; a literal `VIN` token from a diag function name later in the
file). Host repro (`tools/gate_repro.c`) runs the device's exact
`ls_id_hit` over the captured bytes and returns the hit — so on-unit the
gate could only have passed a file by **bypass**, i.e. `grab_ids` active.

It was: the operator's cfg line `grab_ids=1` did take effect (see next
section — the tokenizer swallowed it into the `rd=` value *and*
re-tokenized it as its own line). Vendor-log harvest thus ran under the
operator's explicit opt-in, as designed. Fail-closed default intact:
with no `grab_ids`, these same files are blocked (proven by the repro).

## Root cause of the (third) lost RAW-PASS — byte-proven

`rd_target` in both QN and QO reports is literally two lines:
`DSK0_` followed by `GRAB_IDS=1`. The bug: after splitting `key=`, the
value was consumed with `strlen(val)` — **to end of buffer, not end of
line**. So `rd=DSK0_` swallowed every following line (regardless of
CRLF/LF — the earlier bare-CR hypothesis was wrong and is retracted),
producing `g_rd_name = "DSK0_\r\nGRAB_IDS=1"`, which matches no store.
The swallowed remainder was *also* re-tokenized, which is why `grab_ids`
worked. Earlier cfg files never exposed this because nothing followed
`rd=`.

**QP fixes (all field-relevant):**
- values terminate at end of line; CR, LF and CRLF all supported;
- cfg keys case-insensitive (`GRAB_IDS=1` == `grab_ids=1`);
- `rep_s` and `log_msg` sanitize control chars — observed field effect was
  a value forging a second report line ("`GRAB_IDS=1`") and a bare line in
  the stick log; injection into report/log text is now impossible.

## Policy updates captured this run

- `capture/` is gitignored. Vendor logs on this platform are PII-dense
  (Bluetooth/phone context appears inside `Exception.log`/`ERROR.LOG`), so
  captures containing `sys_*.bin` content never enter the repo; sanitized
  analysis lives in `docs/`.
## Crash forensics from the harvested ring set (sanitized)

The two `_R` slots' contents reframe how this platform resets:

1. **Both `_R` windows are user-mode AV dumps** — `HL.TXT` is a kernel
   format crash dump: slot 104 captured `Messaging.exe`
   (`C0000005`, 15:41:35.641), slot 108 captured `ADB.exe`
   (`C0000005`, 16:48:41.91). The unit resets on app access violations,
   and the ring preserves the dump plus the exception-log tail.
2. **Storage-driver assertion storm**: dozens of `[ATAHDD] ASSERT(0) at
   L766` lines from the kernel storage driver within the same minute as
   the 108 window. (Any storage-stack abuse lights this driver up.)
3. **Our QK kill left NO app dump** — `SensusProbe` appears in the ring
   only as lifecycle noise (APM perf sampling ~2.7-4.8 % CPU, ~484 MB
   private-bytes rows; OTAMANAGER registration lines confirming
   `swName[SensusProbe] id[0x00000082]`). No `HL.TXT` entry for our exe
   in either slot, although the platform demonstrably writes one for
   every app AV. Consistent with the storemain.cpp post-mortem: the QK
   event was not a user-mode AV — the kernel went down while we held
   store handles. Corollary for future versions: a kernel-level death
   will never appear in vendor crash forensics; the per-line-flushed
   stick log remains our ONLY forensic channel, which vindicates the QK
   shadow-log design.
4. **PII density confirmed**: the `Exception.log`/`SER_MSG.LOG` windows
   include Bluetooth message records with live phone numbers and contact
   text (observed; never quoted). Reinforces: `sys_*` captures never get
   committed; `grab_ids` is only ever set deliberately.

## Next outing (unchanged from QP notes)

cfg `rd=DSK0_` only (gate back to fail-closed). Expected: DSK0 eMMC
head16 MBR decode vs the 4 store partitions, tail8 blob at the disk end,
probe30 at LBA 11763712 inside the 2,721,792-sector hole.
