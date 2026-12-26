# Analysis — the generic-file-API dispatch bug: full incident post-mortem and retractions

**Date:** 2026-12-26 · **Status:** root-caused, primary-source verified, corrected in QM
**Trigger for this doc:** expert review session (`ses_d50260afbffejg72CrFdMUwXMc`) + community
log-export research ([aoihu `research-ihu-log-export.md`, type-225 unit]) — every load-bearing
claim below was **re-verified verbatim in the local WEC7 tree** by us before acting.

---

## 1. The bug — proven, not theorized

`private\winceos\COREOS\storage\fsdmgr\storemain.cpp` dispatches **generic file
APIs** called on store-manager handles into store-manager *verbs*
(`apfnSTGExternalAPIs[]`, verified 2026-12-26):

| generic call on a store/partition handle | actually executes |
|---|---|
| `ReadFile` | **`STG_DismountStore`** (line 86) |
| `WriteFile` | `STG_FormatStore` (line 87) |
| `FlushFileBuffers` | `STG_MountPartition` |
| `GetFileInformationByHandle` | `STG_CreatePartition` |
| `SetFilePointer` | `FindFirstPartition` |

and `aamSTGAccessRequired[]` (lines 122-139): **`SYNCHRONIZE`** is all
`DismountStore` requires — every handle we opened had that. `DeviceIoControl`
requires `0` at kernel level "access enforced in API implementation", and
`stgapi.cpp:669-688` **explicitly marshals `SG_REQ` for untrusted callers** —
the SG path is user-mode *by design*.

Our "READ-ONLY CONTRACT" ("never call Mount/Dismount/Format/...") was stated at
*function-name* level and was defeated through this side door: we never typed
the word "Dismount"; `ReadFile` typed it for us.

## 2. Both incidents, corrected narrative

**QI (reboot at first census):** census did `OpenStore` + `OpenPartition` +
`ReadFile` starting at the first enumerated store. The first `ReadFile` issued
was a **live dismount request against a real store** → teardown of mounted
volumes under running apps → kernel/watchdog cascade. Log ended at
"store: census begin" — consistent.

**QK (level-3 direct, 2026-12-26):** log shows `READ DSK0_/Part01` →
`raw_open_Part01: ok`, `raw_getinfo_Part01: ok`,
`raw_read512_Part01_error: 0x00000000` — that "error 0 empty read" was **the
dismount request's status**, not a sector read. `STG_DismountStore` takes
`pStoreHandle->pStore` — a *partition* handle reaches its *parent store*, so
our "unmounted partitions only" gating was irrelevant: dismounting DSK0 meant
`\SD`, `\SD2`, `\SD3` under nav/DiPO/system services. The **922 ms stall** =
the next census call queueing behind `pStore->Lock()` while FSDMGR ground
through teardown; death ~1 s later = dependent-process/watchdog cascade
(a `WatchDog` process with a `[WDT]` priority table is confirmed on these
units by the aoihu export, and `QtArbiter_WatchdogTimer.txt` is in our own
package inventory). The async-looking death with pending blame on DSK3 is
exactly what a store-lock teardown cascade predicts.

**The platform is exonerated for both reboots. We did this to ourselves.**

## 3. Retractions (the record demands these)

- `field_findings_QJ.md`: "DSK-interface raw reads dead at EVERY angle" —
  **RETRACTED.** The desktop-era IOCTL codes used there (`IOCTL_STORAGE_CHECK_VERIFY`
  0x2D0200, `IOCTL_DISK_IS_WRITABLE` 0x070024, vendor shapes) were never codes
  these CE-native objects speak; **0x57 = ERROR_INVALID_FUNCTION ("never heard
  of that code") ≠ lockdown.** The `NO_BUFFERING`/write-capable "empty reads,
  err 0" on volume-stream handles were also the wrong probe for CE block
  devices.
- `field_findings_QK.md`: "no user-mode path yields eMMC bytes / 3.2 lockdown /
  async kernel-corruption grenade" — **RETRACTED.** The only primitive that
  was ever the *right* one, `DeviceIoControl(hStore, IOCTL_DISK_READ, SG_REQ)`,
  **has never been called** until QM. "Security gate" theories (including
  reading `GetUserKData(12) != 0x400002` as evidence of hardening) were our own
  handle-typing bug wearing a disguise.
- Bonus mechanism confirmed in our own SDK (`kfuncs.h:370-378`):
  `GetCurrentProcessId` is an **inline** → `__GetUserKData(SYSHANDLE_OFFSET +
  SH_CURPROC*sizeof(HANDLE))` = `__GetUserKData(12)`; `0x00400002` is the NK
  process syshandle (PID 2) — the 3.0 gate compares "am I running as kernel/NK?",
  i.e. a *privilege* check, not a 3.2 hardening change.

## 4. The corrected primitive (QM implements it)

```c
SG_REQ rq = { .sr_start = sector, .sr_num_sec = n, .sr_num_sg = 1,
              .sr_sglist[0] = { buf, n * 512 } };
DeviceIoControl(hStoreOrPartition, IOCTL_DISK_READ /*0x00075C08*/,
                &rq, sizeof(rq), buf, n * 512, &got, NULL);
```
Structures re-verified in `public\COMMON\oak\inc\diskio.h` (SG_REQ lines
200-207: `sr_start` is a **DWORD sector count** — sidesteps the 32-bit
`SetFilePointer` truncation problem that invalidated deep-LBA testing through
stream APIs; DISK_INFO lines 166-173 for `IOCTL_DISK_GETINFO` 0x00071C00).

**New contract (stated at handle-type level, in store.c header):** on ANY
handle from `OpenStore`/`OpenPartition`, these are BANNED BY CONSTRUCTION:
`ReadFile, WriteFile, SetFilePointer(Ex), FlushFileBuffers,
GetFileInformationByHandle` — regardless of level or mount state. The only
permitted raw call is `DeviceIoControl` with `IOCTL_DISK_READ`.

## 5. What QM changes

- store.c: `part_raw_trial` deleted; RAW-PASS added — **cfg `rd=<STORENAME>`
  only** (e.g. `rd=DSK1_`), never part of the auto ladder (auto cap lowered
  to L2; levels 3/4 retired as their semantics *were* the bug). RAW-PASS on a
  store handle: head 16 sectors + MBR/GPT decode + hole map (`ls_map`), tail
  8, and the 3.0 user-area probe LBA 11763712; blobs exported for PC-side
  cross-check.
- blockdev.c: CE-native retries `ce_getinfo` (IOCTL_DISK_GETINFO), `ce_sgread`
  (IOCTL_DISK_READ, 8 sectors at 0) on the DSK volume handles.
- forensics.c (new step, runs BEFORE census): bounded listing of never-walked
  log locations (`\HDD6` deep, `\Windows\DumpFiles`, roots, every
  `\ScreenShots_log` ring with `ls_slot_pick` for newest slots) + whitelist
  auto-grab (HL.TXT / Exception.log / ERROR.LOG / SER_MSG.LOG / IHUInfo.txt) +
  `HKLM\System\ErrorReporting\DumpSettings` + cfg `grab=PATH[,...]`. PII
  fail-closed: any "VIN" match blocks the copy unless `grab_ids=1`; metadata
  always reported. Budget 12 files / 6 MiB.
- Verified: host harness ALL PASS (new: 16 sieve/MBR assertions incl. QK-style
  slot ring and hole-map fixture), 5 imports / ordinal 2528 gone / storeapi
  runtime-only, `vbf_validate` VALID.

## 6. Standing corrections for the M2 hand-off

1. **Primitive of record on 3.2: `IOCTL_DISK_READ` on store handles** (plus
   `IOCTL_DISK_GETINFO`). The "no user-mode raw path" claim is dead; whether
   *data* comes back is now an empirical question pending the first RAW-PASS.
2. `GetUserKData(12)` in SensusCapture = syshandle privilege check
   (`== 0x400002` means "I am NK"); it fails for ordinary apps on 3.2 **and
   3.0 alike** — it was never the platform gate; do not treat 3.2's
   `0x17ed01fa` as a security delta.
3. Geometry facts stand: DSK0 6,878,658,560 B, 4 parts / 3 mounted, hidden
   Part01 640 MiB (unmounted, FAT32-type), enumerated parts leave
   2,721,792 sectors unclaimed **but `free_sectors = 0`** — so the gap is not
   visible as unallocated space; HPA-style or OEM partition-config protection,
   to be probed via RAW-PASS MBR decode (`ce_mbr_holes` vs store total).
4. The 3.0 user-area **size** constant (6,928,990,208 B) exceeds the entire
   3.2 disk — it is a disk-sized artifact; only the **location** hypothesis
   (LBA 11763712) survives, and only under the contiguity assumption — the
   RAW-PASS MBR decode settles it with actual partition offsets for the first
   time.
5. Open, to be answered empirically by the stick control: whether `sr_start`
   on a STORE handle is disk-absolute (expected) and what a partition handle
   does (not used by QM; only store handles get RAW-PASS).

## 7. Field order (risk-ranked, cfg-driven)

1. flash QM (uninstall QK first) → plain open: auto L0 + forensics harvest
   (QI/QK crash artifacts may already be on the stick).
2. `rd=DSK1_` (stick control): MBR/FAT blobs come back → verify PC-side against
   the stick image → primitive confirmed + absolute-vs-relative settled free.
3. `rd=DSK2_` (100 GB HDD, the safe real target).
4. `rd=DSK0_` (eMMC — now expected SAFE with the correct primitive: read-only
   marshaled path; the scary results were always the dismount bug).
   Only if *this* comes back empty does a "read is walled" conclusion return —
   with real evidence.

## 8. Sources / evidence ledger

- `storemain.cpp` lines 83-139 (dispatch table + access table) — read locally.
- `diskio.h` lines 57-64 (IOCTL_DISK_GETINFO/READ codes), 166-173 (DISK_INFO),
  195-207 (SG_BUF/SG_REQ, `sr_start` DWORD) — read locally.
- `stgapi.cpp` lines 669-688 (`CeOpenSGRequest` marshaling "for untrusted
  callers") — read locally.
- `kfuncs.h` lines 370-378 (syshandle inlining) — read locally.
- aoihu `research-ihu-log-export.md` @ d47e576 (event ring, HL.TXT/Exception.log
  crash-report semantics, WatchDog + [WDT], HDD6 logging volume, `HDD2\MAP_DATA`
  confirming M1.5 skip-list).
- Expert session `ses_d50260afbffejg72CrFdMUwXMc` (first to assert the mapping;
  we verified rather than adopted).
- QK incident log: `capture/QK-level3-incident-run.txt` (the `error 0` "read"
  = dismount status; 922 ms stall; shadow lines).
