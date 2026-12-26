# Field findings — QK level-3 direct run (reboot incident, 2026-12-26)

> **RETRACTION BANNER (2026-12-26, QM):** the read-path conclusions of this file were
> superseded. `ReadFile` on store-manager handles dispatches to `STG_DismountStore`
> (verified in local WEC7 source), so the 0x57 / empty-read results below probed nothing,
> and both reboots were our own dismount bug - not platform lockdown. See
> `docs/analysis_store_dispatch_20261226.md` for the corrected picture. Other sections
> (geometry, store map, level mechanics) remain valid.


User decision: skip the ladder, run **level=3 straight away**. Unit hard-rebooted
mid-census again — but this time the crash lost almost nothing: the shadow mirror
kept every completed result, so this incident is, data-wise, the most productive
run since QD. Evidence: `capture/QK-level3-incident-run.txt` (verbatim stick log).

## The prize: complete DSK0 (eMMC) partition map

| Part | Sectors | Size | FS | Volume | Attrs | Notes |
|---|---|---|---|---|---|---|
| Part00 | 1,800,192 | 879 MiB | exfat.dll | `\SD` | 0x10 (mounted) | |
| **Part01** | **1,310,720** | **640 MiB** | *(none)* | *(none)* | **0x00** | **THE HIDDEN PARTITION. FAT32 type (0x0b) but never mounted — by policy.** |
| Part02 | 1,310,720 | 640 MiB | exfat.dll | `\SD2` | 0x10 | `\SD2\APL` = DiPO/AA apps |
| Part03 | 6,291,456 | 3.0 GiB | exfat.dll | `\SD3` | 0x10 | |

- Mount bookkeeping cross-checks perfectly: `partition_count 4`, `mount_count 3`,
  exactly the three parts with attr 0x10/volume names. Our L0 `szVolumeName`
  empty ⇒ unmounted heuristic is field-validated.
- **Geometry hole**: enumerated parts sum to 10,713,088 sectors; DSK0 total is
  13,434,880 — **2,721,792 sectors (1.30 GiB) live outside every partition**.
  If parts are laid out contiguously in enum order, the hole is the tail from
  sector 10,713,088 on — and the 3.0 user-area LBA **11,763,712** falls inside
  it (offset 1,050,624 sectors in). *Unproven either way: PARTINFO carries no
  partition offsets, and reading the MBR would need a disk handle — neutralized.
  So two candidate homes for 3.2 "user area" data: hidden Part01, or
  unpartitioned tail space.*

## What executed successfully before the death (each a first)

1. autoguard fired on schedule: DSK4 → `escalation: skipped_auto_no_media` ✓
2. `OpenStore(DSK0)` **ok** — the live eMMC store opens (kills the theory that
   merely opening the twcache-backed store is fatal).
3. `FindFirstPartition/Next` ok; `OpenPartition` ×4 ok; `GetPartitionInfo(Part01)` ok.
4. `ReadFile(Part01 handle, 512)` → **empty read, error 0** — the driver
   neutralizes here too. That is now **three independent raw paths to the eMMC,
   all walled**: DSK0: blockdev handle (QD/QF/QI incl. write-capable),
   `$device\DSK0`, and the store-manager partition handle. The hidden partition
   *exists, opens, infos — and refuses to yield bytes.*
5. Census ran ~2 s and visibly lived on after the last partition op (shadow
   lines kept flowing through the DSK3 record) — the death was **not** synchronous.

## Where it died — and why the suspect list changed

Last flushed line: `DSK3_.total_bytes` (t+86525). The next code path is pure
user-mode (7 more metadata lines + checks) before the `OpenStore DSK3_`
breadcrumb. Those lines are missing ⇒ kernel was already dead *during
zero-risk user-mode work* ⇒ **asynchronous death** (or stick FAT tearing ate
the tail — a garbage fragment mid-log proves the stick took damage at crash
time). Corroborating distress signal: a **922 ms stall** (85509→86431) at DSK0
partition teardown (CloseHandle/FindNext/ClosePartition — ops that normally take µs).

Revised suspect ranking:

1. **Delayed corruption from `OpenPartition(DSK0/Part01)`** — both incidents
   (QI, QK) occurred after partition-handle activity on the eMMC; the 922 ms
   teardown stall sits exactly on that path; death ~1–2 s later fits async
   pool/lock corruption inside twcache/the partition driver.
2. `OpenStore(DSK3)` (1 GiB BLOCK store, the assumed DMA ramdisk) — synchronous
   killer, breadcrumbs lost to tearing. Possible, but doesn't explain the stall.
3. **DSK4 (DVD) is now largely rehabilitated**: it was auto-guarded this run —
   and note this *reopens* the QI question, since pre-guard QI's first store in
   enum order was DSK4 (QI may well have died opening a no-media optical store,
   which autoguard would have prevented).

## What this means for M2 (stands regardless of attribution)

On 3.2, **no user-mode path yields eMMC bytes**: every open succeeds, every
read returns nothing, and pushing partition handles too hard destabilizes the
kernel (two independent reboots). The security posture is consistent with the
failed SF gate (`GetUserKData(12) = 0x17ed01fa ≠ 0x400002`) — the platform that
blocks the 3.0 gate check also walls raw access. The M2 hand-off should state:
capture on 3.2 needs *something above user mode* (signed kernel helper) or the
3.0-era trust context; 3.2 constants to carry forward: partition map above,
geometry hole, and the fact that Part01/tail are the only places hidden data
can physically be.

## Next steps — no reflash needed, cfg-file ladder

Unit is healthy (booted back, log recovered). Practical note first: two hard
reboots with a stick in can tear FAT — run `chkdsk` on the stick PC-side before
the next run; keep a fresh copy of the cfg naming convention handy.

- **R1 — `level=1` (recommended first)**: full census incl. `OpenStore` +
  partition metadata for *every* store, **no partition handles ever**.
  - Passes → OpenStore/enumeration fully exonerated ⇒ OpenPartition(DSK0)
    confirmed as the async grenade ⇒ M2 conclusion above is locked.
  - Dies again, zone after DSK0 → OpenStore-path killer confirmed; proceed R2.
- **R2 — `level=1` + `skip=DSK3`**: isolates the DSK3 OpenStore suspect.
  Chain grows (`skip=DSK3,DSK2`, …) until the census completes; the skip set
  that completes = the killer set.
- **R3 — `skip=DSK0` + `level=3`**: everything the census can still offer
  without eMMC partition handles (DSK1/DSK2/DRF partition tables, any unmounted
  parts elsewhere). Pure upside once DSK0 is the confirmed grenade.
- **QL (optional, only if we keep poking)**: post-call breadcrumbs (log AFTER
  each external call returns) so the next crash localizes synchronously instead
  of by window-logic. One uninstall-first flash.

## Housekeeping

- Incident log: `capture/QK-level3-incident-run.txt` (this doc's evidence).
- QK remains installed; uninstall-first applies if/when flashing QL.
- Stick: verify with chkdsk; the garbage fragment is crash-time FAT tearing,
  not a bug in log.c (writes are line-atomic + flushed).
