# Field findings — SensusProbe QJ level-0 (run 20261226-001154)

> **RETRACTION BANNER (2026-12-26, QM):** the read-path conclusions of this file were
> superseded. `ReadFile` on store-manager handles dispatches to `STG_DismountStore`
> (verified in local WEC7 source), so the 0x57 / empty-read results below probed nothing,
> and both reboots were our own dismount bug - not platform lockdown. See
> `docs/analysis_store_dispatch_20261226.md` for the corrected picture. Other sections
> (geometry, store map, level mechanics) remain valid.


Capture: `capture/sensusprobe-20261226-001154-QJ/` — clean (10/10 steps, 3/3 verified,
JSON valid, no crash sections). Store census at **default level 0** (metadata walk only,
no cfg file) — the full walk took **133 ms** and is proven safe. This closes out the
blockdev QI trial data lost to the QI reboot and delivers the storage map M2 needs.

## The store map (store manager, level 0 — first complete geometry ever seen)

| Store | Geometry | Parts | Mounted | Identity |
|---|---|---|---|---|
| **DSK0** | **6,878,658,560 B (6.88 GB), 512 B/sec** | **4** | **3** | eMMC (twcache→mmc.dll). **ONE PARTITION EXISTS BUT IS NOT MOUNTED — the hidden area.** |
| DSK1 | 8,053,063,680 B (7.5 GiB) | 1 | 1 | USB stick (flags: removable drive+media, USB type) |
| **DSK2** | **100,030,242,816 B (100 GB)** | 9 | 9 | ATA HDD — hosts HDD2–HDD9; `free_sectors 4096` (2 MB slack only, nothing hidden here) |
| DSK3 | 1,073,741,824 B (1 GiB) | 1 | 1 | DMA RAM disk |
| DSK4 | **0 sectors, READONLY|MEDIASENSE, type ATAPI|DVD** | 1 | 1 | **internal optical drive, no media** — new hardware discovery; explains DSK4's `0x32`s |

- `storeapi.dll` **absent** — every storemgr function resolves from **coredll** on this build.
- 3.0 user-area constant `6 928 990 208` vs DSK0 total `6 878 658 560`: same ballpark, not
  equal — 3.2 eMMC layout differs; exact comparison is an M2 task once the hidden partition
  is readable (3.0 special LBA `11763712`×512 = 6.02 GB falls inside DSK0, plausibly in/near
  that unmounted partition).
- Earlier assumption corrected: HDD2–9 live on the **100 GB HDD (DSK2), fully mounted**.
  eMMC (DSK0) mounts 3 of 4 parts — likely incl. `\SD2` (`\SD2\APL` = DiPO/AA apps) and `\SD3`.

## blockdev QI trials — final verdicts (the data the reboot cost us)

| Trial | DSK0 (eMMC) | DSK1 (stick) | DSK2 (HDD) | DSK3 (RAM) | DSK4 (DVD) |
|---|---|---|---|---|---|
| CHECK_VERIFY / IS_WRITABLE | 0x57 | 0x32 | 0x32 | 0x57 | 0x32 |
| NO_BUFFERING 4096 read | **err 0 (empty read)** | 0x32 | err 0 | err 0 | 0x32 |
| `$device\` open | **ok** | ok | ok | ok | ok |
| write-capable open (consented) | **ok** | ok | ok | ok | ok |
| write-capable read | **err 0 (empty read)** | 0x32 | err 0 | err 0 | 0x32 |
| vendor 0x226404 ×8 / ×128 | 0x57 | 0x32 | 0x32 | 0x57 | 0x32 |

Reading: the DSK-prefix interface is **completely closed to raw reads** at every angle —
including write-capable opens, which *succeed* but return zero-length reads (driver
neutralizes rather than rejects). Even the benign DVD store is safer than it looks:
no media. **The only remaining door is `OpenPartition` via the store manager** — which is
exactly what levels 2-3 gate. Also useful negative result: consented trials did NOT reboot
the unit (reboot suspect is narrowed to OpenStore→OpenPartition territory in the census).

## Level ladder status

- L0 ✅ field-proven safe (this run)
- L1 (OpenStore + FindFirstPartition metadata): next; DSK4/DVD was the most suspect
  OpenStore target - on QK the auto-guard refuses it automatically (skipped_auto_no_media)
- L2 (OpenPartition+GetPartitionInfo, no reads)
- L3 (reads, UNMOUNTED only — the hidden DSK0 partition is the prize)
- L4 (reads incl. mounted = QI behavior; no need to visit — known reboot, and the goal,
  hidden data, is served by L3)

## QK: crash-safe ladder (built before climbing, 2026-12-26)

Weakness found while planning L1: the census writes the inventory in memory and a hard
reboot loses the WHOLE run — a crash on any store takes every other store's completed
data down with it (QI proved exactly this). QK fixes the mechanism, not one suspect:

1. **Live shadow**: during the census every report line is also written through the
   reboot-surviving stick log (`shadow: DSK0_.sectors: 13434880`). A crash now loses only
   the in-flight call; the breadcrumb names it, the shadow lines keep everything before it.
   Host-harness-locked (all 5 value types + off-switch).
2. **cfg `skip=NAME[,NAME]`**: targeted bypass of level>=1 escalation for named stores;
   level-0 metadata always runs; per-store report gets `escalation: skipped_by_cfg`.
3. **Auto-guard by drive identity (pre-flash revision 2 - user suggestion)**: rather than
   waiting for a breadcrumb to indict the DVD drive manually, the escalation gate reads the
   level-0 metadata it already has and refuses level>=1 for stores with zero geometry
   (no media) or optical type bits (DVD/CDROM/ATAPI) - DSK4 hits both (`type 0x80000210`,
   `flags 0x0000000a READONLY|MEDIASENSE`, `sectors 0`). Default on; `autoguard=0` = manual;
   `skip=` remains for overrides no type can name (a hypothetical OpenStore(DSK0) killer).
4. Verified: QK rev2 = `b31f91b1b7542825b6c99dfffe77c023ce304e0ef9d0760f5aa05bb2d6a6f3ba`
   (replaces unflashed rev1 `59138d3151...` - version letters are burned by INSTALL, not
   builds), 5 imports / 2528 gone / storeapi runtime-only; independent VBF validation VALID.
