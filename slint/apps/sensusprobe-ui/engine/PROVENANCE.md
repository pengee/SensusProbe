# Vendored capture engine — provenance

Source: **pengee/SensusProbe** production tree (`D:\DEV\VS Projects\sensus\SensusProbe`),
branch `master`, commit **`c68e8003af4cf6c9cf4bee4b2c2afc5a9f60ca53`** — the QA→RH
lineage; the QZ field run captured the full eMMC/NOR session with this exact code and
PC verification passed (`tools/m3_parity_check.py --profile sls13n`).

License: production SensusProbe is GPL-3.0-only; this app is GPL-3.0-only. No flip.

## Vendored files (byte-identical — `sha256sum` on `src/<file>` must match)

| file         | sha256                                                           |
|--------------|------------------------------------------------------------------|
| `cap32.c`    | `7f390ebc448c2867aab789c0d4675a48c35fab1df9b2742f3f7b2fde209d42bb` |
| `cap32.h`    | `b0c72363ba1586784bd7b8436991e03d8f9059ea6116523a6e625282de433260` |
| `sp.h`       | `248699667e945bb1d2086aaae320cf1207dc8937fd6636164c2452f6899a28c5` |
| `buf.c`      | `9e69ce8453bf8a5358493938733f4d65d07fedc3005831d31ed6dd9a8c44a5b6` |
| `spstate.c`  | `f23042e5b77dfc2fb50398fa590fc298b586fb43028f60ce00592d4468491157` |
| `spstate.h`  | `22b2b6d3682b7d59a438925419783e46e1608a74db51087570bbe722475506b8` |

**Allowed diffs: NONE yet.** Any future delta against production goes in a table
below (file, production sha, our change, why) — the drift guard is `tools/host_test.c`
upstream plus this app's startup canary (`port/canary.c`).

`sp.h` and `cap32.h` `#include <windows.h>`; the app compiles this directory with
`-Iengine/port` in front, where a port `windows.h` shim wraps the IHU kit's
`ihu/ce.h` + `ihu/ihu.h` (no Microsoft SDK headers enter the repo). Engine TUs get
`-D_WIN32_WCE=700` so the CE branches (CeGetVolumeInfoW etc.) compile; desktop
branches (`GetVolumeInformationW`, host-test stubs) stay dead code.

## Port layer (app-written, not vendored)

| file                          | role |
|-------------------------------|------|
| `port/windows.h`              | shim: kit ce.h/ihu.h + missing types/consts (SYSTEMTIME, ULARGE_INTEGER, CRITICAL_SECTION opaque, HMODULE/TCHAR/LPCTSTR + the `GetProcAddress→GetProcAddressW` winbase alias, CP_*, ERROR_*), then includes the generated `imports_coredll_ext.h` from `build/ext` |
| `port/string.h`               | kit mem*/strlen decls (via `ihu/ihu.h` - spstate.c trusts `<string.h>` the MSVC way) + strcmp/strncmp/strchr/strstr/strncpy/wcslen |
| `port/stdlib.h`               | decls for malloc/calloc/realloc/free/atoi |
| `port/engine_libc.c`          | implements the above; heap over LocalAlloc/LocalSize/LocalFree |
| `port/engine_log.c`           | `log_msg` onto the prototype's truth lane: host_log → tile log → stick view.log (production's log.c - \Temp + SensusProbe-run.txt - deliberately NOT vendored, so the prototype never impersonates production's files) |
| `port/canary.c`               | `spui_engine_selftest(&n)` — startup goldens of the pure core (grammar/session/planning/catalog); Rust panics on any failure |
| `port/storemgr.h`             | hand-mirror (SDK-verified): STOREINFO/PARTINFO/STORE/SECTORNUM + sizes — types only, store.c binds everything dynamically via storeapi.dll |
| `port/tlhelp32.h`             | hand-mirror: PROCESSENTRY32/MODULEENTRY32/THREADENTRY32 + TH32CS_* (incl. WinCE's th32MemoryBase/th32AccessKey tail) — types only, procs/modules bind via api() |
| `port/devmgmt.h`              | hand-mirror: DEVMGR_DEVICE_INFORMATION (blockdev.c reaches the getter via api()) |
| `spec/coredll_ext.spec`       | app-local coredll extension fed to the kit's own `ihu-genimports.py` (submodule untouched): MoveFileW, GetDiskFreeSpaceExW, WideCharToMultiByte, CeGetVolumeInfoW, FileTimeToLocalFileTime, FileTimeToSystemTime, LocalSize, GetLocalTime — same `ihu_x_` thunk lane as the SDK base imports |

## E2 lane (staged by `engine/tools/stage_lane.py` — rerun to resync; anchor
## asserts make any upstream drift a hard stop)

Allowed diffs (the script's whole repertoire — everything else byte-faithful):
1. **EOL**: production src mixes CRLF/LF; staged files are normalized to LF.
2. **SEH neutralized** (clang thumbv7-windows has no `__try`): every
   `__try { X } __except (E) { Y }` becomes `{ X }` — normal path identical;
   a fault now lands on the kit crash filter + Rust `host_fail` (visible),
   never a silent handler. Sites: capture.c ×2 (export, cap32), probe.c ×6.
3. **psxgate step retired** (probe.c): its `gate_call` SEH *is* the probe,
   and the JIT-coherence question went GREEN on the RG field run
   (2026-12-30). A capture session carries no JIT crash risk. `psxgate.c`
   is simply not staged; inventory keeps all other sections (the m3 parity
   tool checks inventory keys, not section identity).
4. **De-static** of `g_picker_mask`, `g_start_req`, `g_avail_mask` (probe.c)
   for `engine_bridge.c`'s snapshot door - and one counter in forensics.c
   (rule 6). Nothing else's linkage changed.
5. **FILETIME member names**: the kit's ce.h spells it `{lo, hi}`; the lane's
   single pack-to-64 expression (identical in forensics.c and store.c) is
   renamed `hi/lo`. Same two DWORDs, same order - value-identical by layout.
6. **UI byte cursor + telemetry globals** (write-only observability; no C
   path reads them, `engine_bridge.c` copies them into the `SpuiSnap`):
   capture.c gains `g_probe_sess_done/_sess_total` (set from the exact
   `sd/sstot` pair `cap_file_progress` already receives, zeroed at both
   session starts) and `g_probe_nor_bytes` (the DRF1 oracle value, stored
   right where `job.nor_bytes` is decided); forensics.c's `g_fg_bytes`
   harvest counter is de-statted. The captured coredll exports NO 64-bit
   `Interlocked*` (verified against the QZ RAMIMAGE coredll.dll: only the
   32-bit five + TestExchange), so the LONGLONG trio is guarded by
   `g_ui_lock` - the same spinlock probe.c's `ui_*` use, initialized by
   the bridge before CreateThread; every writer takes it, `poll()` reads
   under it. Deadlock-free by shape: the guarded regions hold nothing else
   and call nothing.

| file          | sha256 (staged)  | transforms |
|---------------|------------------|------------|
| apisurface.c  | `125abcb1ab8aac0c` | EOL |
| osinfo.c      | `845a7b766a111362` | — |
| volumes.c     | `de2382ab2bddbe50` | EOL |
| forensics.c   | `48f0b34ab13a6b57` | EOL, FT-name, de-static (rule 6) |
| blockdev.c    | `3667c608aa1d4e85` | EOL |
| flash.c       | `baca8ecf7b20857f` | EOL |
| registry.c    | `db7f8923ea3930b7` | EOL |
| procs.c       | `892639c65433f898` | EOL |
| modules.c     | `5c1cfde7287f824f` | EOL |
| packages.c    | `b777c383f01f933f` | EOL |
| graphics.c    | `d700d6e6a200594b` | EOL |
| nor.c         | `a9522720aea322eb` | — |
| report.c      | `cdf94420d68f4c7d` | EOL |
| logsieve.c    | `7d39f23cdf80d817` | EOL |
| store.c       | `2dedbbf2d60f70ef` | EOL, FT-name |
| exporter.c    | `a70ef59fd9562ecb` | EOL |
| logsieve.h    | `1f35d2cb36ce4eca` | — |
| capture.c     | `70b549f03c73fe02` | SEH ×2, byte cursor (rule 6) |
| probe.c       | `c7a5d226428bd161` | SEH ×6, psxgate, de-static ×3 |

(The EOL column reflects which production files happened to be CRLF; hashes
above are the staged, LF-normalized bytes.)

## Not vendored (deliberately)

- `main.cpp` — replaced by `engine_bridge.c` (worker kick, data-dir policy —
  the prototype's OWN `<exedir>\data\`, never production's sibling-`data`
  or `\Temp\SensusProbe` — plus the `SpuiSnap` door, `spui_snap.h`).
- `log.c` — replaced by `port/engine_log.c` (`log_msg` → `host_log` → the
  prototype's own stick view.log; never impersonates SensusProbe-run.txt).
- `psxgate.c` — see allowed-diff 3.

## Bridge and safety notes

`store.c` keeps the QZ doctrine verbatim: the SG pump (`sp_sg_read_range`,
tiers + zero-fill-count, all-bad liveness probe, >1 GiB abort) is the ONE
sanctioned raw read on store handles — no ReadFile/SetFilePointer on a
`StoreHandle` (QI/QK DISMOUNT-reboot bug). `nor.c` keeps the 12-name
read-only mangled allowlist; `DRF_Write`/FMD locks/ATA SECURITY/CMD6 SWITCH
remain absent from all code (comments in nor.c enumerate the bans verbatim).
`volumes.c` keeps the exactly-one-stick selftest gate that `capture.c`
enforces at START.
