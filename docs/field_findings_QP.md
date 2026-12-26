# Field findings — QP trip (capture `sensusprobe-20261226-175827-QP`)

> PII note applies as always: the capture folder (gitignored) contains vendor
> log copies; this document is sanitized.

## The headline: the cfg was never on the stick

RAW-PASS did not run — **again** — but for a completely different,
operationally decisive reason: `SensusProbe-cfg.txt` did not exist on any
mounted volume. Evidence chain:

1. The stick that produced this capture (drive `F:` of the analysis PC)
   contains at root: the capture dir, `SensusProbe-QP.vbf`, `SensusProbe-run.txt`,
   `SensusProbe-state.txt` — and a recursive search finds **no file with
   `cfg` in its name anywhere on the stick**.
2. The stick log has no `\UHn\SensusProbe-cfg.txt: found` line (QO's log has
   it at tick 89795). `load_cfg` scanned `\UH0`..`\UH15`, every open failed.
3. Report consequences match exactly: `rd_target=none`, `cfg_level=0`, all
   five stores `escalation=level0_metadata_only`, no `rd=RAW-PASS` log lines.
4. This was a *fresh* stick: `autoladder: state volume new` (no inherited
   ladder state; the QO stick's `level=1` did not carry over).

**Retracted as the cause of anything: nothing.** This is not a QP regression —
the QP cfg parser was never exercised. It IS an instrumentation failure:
a missing cfg failed 100% silently, violating the fail-visible rule. Fixed
in QR (loud absent log + near-miss filename listing + `cfg_found=` report
field). The trip was not wasted — see validations below.

## Run health: the cleanest execution yet

- Census at **L0 metadata-only**: zero store-handle escalation, `deaths=0`.
- Forensics fully succeeded: 8 copied / 2 blocked, export `DONE files=11 of
  11`, `probe: thread end` reached, app alive afterwards (DID lines continue).

## PII gate: field debut is a double proof

`g2_action: blocked_pii@43784` and `g7_action: blocked_pii@226763` — the two
`SER_MSG.LOG` files were **blocked fail-closed** on the unit, the first time
in the field. Offset `43784` is exactly the byte the host repro
(`tools/gate_repro.c`) predicts. Combined with QO (copied, under the
operator's explicit `grab_ids=1`), the gate is now proven in **both**
directions with field data: consent bypasses, default blocks. This also
re-confirms the exoneration: same file, same code, different cfg state.

## The IHU-not-waking observation

After this run the unit did not power back on (operator left the car to
sleep-cycle it). Assessment from the capture:

- The run opened **zero** risky store handles (no escalation at all — cfg
  absent), so none of the QI/QK-class kernel mechanisms were touched;
- the app completed cleanly and was alive at the last logged tick;
- therefore no plausible mechanism connects this run to a power-state death.
  If the unit remains unresponsive after a genuine ignition cycle, treat it
  as an independent problem.

Forensic handle for next time: the ring keeps crash-adjacent slots (`_R`)
with `HL.TXT` kernel dumps naming the faulting process. If the IHU died
after our `probe: thread end`, the **next capture** will show a new `_R`
slot dated 2026-12-26 evening — `ls_slot_pick` will prioritize it and
`HL.TXT` will name the culprit. (The stick log itself ends healthy.)

## Next outing (QR)

1. Uninstall QP, flash `SensusProbe-QR.vbf`.
2. Create **at stick root**, exact name `SensusProbe-cfg.txt` (ANSI/UTF-8),
   content exactly: `rd=DSK0_`
3. Run. The stick log MUST now contain
   `\UHn\SensusProbe-cfg.txt: found` and `cfg: rd=RAW-PASS DSK0`; if the cfg
   is missing or misnamed, the log says so loudly and lists near-miss names
   (`cfg: near-miss '\UH…'`), and the report shows `cfg_found=ABSENT`.
