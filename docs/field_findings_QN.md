# Field findings — QN, second Q-series outing (capture `sensusprobe-20261226-050906-QN`)

cfg `rd=DSK0_` + `grab_ids=1`. Outcome: **no data gained, two root causes
localized, zero risk taken** — which is exactly what a red-y trip should
look like. The unit is unharmed (`deaths=0`), the ladder advanced cleanly
(L1→L2), and both bugs were caught by fail-visible instrumentation rather
than by guesswork.

## 1. RAW-PASS never fired — and said so

`rd_target: DSK0_` + `rd_target_skipped_by: target_not_in_enum`.
The cfg value survived normalization with one underscore. `sp_norm_name`
strips exactly one trailing `_` (QM run proved: `DSK1` clean match), so the
stick line must read `rd=DSK0__` — a leftover underscore from editing the
DSK1 line. No store's normalized name ever equals `DSK0_`, so every store
passed by and RAW-PASS stayed armed-but-unfired. QO strips trailing
whitespace and then **all** trailing underscores — `DSK0`, `DSK0_`, `DSK0__`
all hit. No cfg edit needed next trip.

Everything else in the census was normal: 5 stores, autoguard skipped the
empty optical, all `open_store: ok`, clean export, state `level=2`.

## 2. The `0x57` grab failures persisted → suspects now exhausted

QN's attribute theory was wrong in detail: `FILE_FLAG_SEQUENTIAL_SCAN`
alone still failed every file open on `\HDD6` with `ERROR_INVALID_PARAMETER`
— while *listing* the same paths works. Across both failed attempts (QM:
`NORMAL|SEQ`, QN: `SEQ` alone) exactly **two parameters were common**:
`FILE_FLAG_SEQUENTIAL_SCAN` and `FILE_SHARE_DELETE`. Old CE FSDs (and the
vendor's logging volume stack here) answer parameters they do not implement
with exactly `0x57`.

QO removes **both**: grab opens use the app's field-proven signature
(`GENERIC_READ`, `READ|WRITE` share, `OPEN_EXISTING`, `FILE_ATTRIBUTE_NORMAL`
alone — byte-for-byte the shape used by the exporter and cfg reads, which
have never failed). On any open failure QO also `GetFileAttributesW`s the
path (`gN_stat` + `fg_stat_lasterr`), so if anything still fails, ONE
capture distinguishes path-layer rejection from open-layer rejection.
There is no third unknown parameter left in the call.

## 3. Ring rotation was eating the crash slot

QN attempted only slots `110_`/`111_` (new DTC-event captures). The
`108_..._R` reset slot — the one holding `Exception.log`/`HL.TXT` — had
already rotated out of the newest-N selection window. QO's `ls_slot_pick`
now ranks `_R` (reset-trigger) slots **first**, newest-first within class,
so the crash-adjacent set is grabbed whenever it still exists on the ring.

## Status of the interesting questions

| Question | Answered? |
|---|---|
| RAW-PASS on 3.2 at all | YES (QM: stick control, bit-perfect) |
| SG_REQ offsets disk-absolute | YES (QM) |
| DSK0 eMMC MBR / hole / HPA mystery | PENDING — QO next |
| Vendor-log file opens | PENDING — QO's zero-suspect open |
| VIN gate on real vendor logs | PENDING — first real test on QO run |
