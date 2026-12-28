/* probe.c - worker orchestration, shared UI state, crash filter, report dir policy. */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

volatile LONG g_probe_state = 0;
volatile LONG g_probe_step = 0;
volatile LONG g_probe_total = 11;
volatile LONG g_cancel = 0;
volatile LONG g_cap_abort = 0;
volatile LONG g_probe_sperm = 0;             /* RA: capture session permille   */
volatile LONG g_probe_fperm = 0;             /* RA: capture current-file permille */
volatile DWORD g_cap_start_tick = 0;         /* RA: capture-lane entry (ETA)   */
CRITICAL_SECTION g_ui_lock;

static char g_status[768] = "starting...";
static char g_result[512] = "";
static char g_current_step[64] = "boot";

/* ---------------- M3 picker model (hit math itself is pure, in sp.h) --------
 * Row text is built once when the scan lands (worker thread); checked bits
 * toggle on the GUI thread via ui_on_tap; START is consumed by the worker's
 * wait loop. All sharing is through Interlocked* or g_ui_lock. */
static char g_row_text[SPUI_ROWS][SPUI_TEXTW];
static volatile LONG g_picker_mask;         /* SP_ROW_B(*) bits            */
static volatile LONG g_picker_scroll;
static volatile LONG g_view_top;            /* tile.top() from Paint()     */
static volatile LONG g_view_h;
static volatile LONG g_start_req;           /* START button latch          */
                                            /* RC: picker CANCEL retired */
static int g_avail_mask;                    /* rows the scan can actually serve */
static unsigned long long g_row_bytes[SPUI_ROWS]; /* actual capture footprint */

WCHAR g_app_dir[MAX_PATH] = L"";
WCHAR g_data_dir[MAX_PATH] = L"";
char  g_report_dir[MAX_PATH] = "";

void ui_status(const char *s)
{
    EnterCriticalSection(&g_ui_lock);
    lstrcpynA(g_status, s, (int)sizeof(g_status));
    LeaveCriticalSection(&g_ui_lock);
}

void ui_result(const char *s)
{
    EnterCriticalSection(&g_ui_lock);
    lstrcpynA(g_result, s, (int)sizeof(g_result));
    LeaveCriticalSection(&g_ui_lock);
}

void ui_snapshot(char *status, int cstat, char *result, int cres,
                 int *state, int *step, int *total)
{
    EnterCriticalSection(&g_ui_lock);
    lstrcpynA(status, g_status, cstat);
    lstrcpynA(result, g_result, cres);
    *state = (int)g_probe_state;
    *step = (int)g_probe_step;
    *total = (int)g_probe_total;
    LeaveCriticalSection(&g_ui_lock);
}

/* ---------------- M3 picker: viewport, snapshot, taps ----------------------- */

void probe_set_viewport(int tile_top, int tile_h)
{
    InterlockedExchange(&g_view_top, tile_top);
    InterlockedExchange(&g_view_h, tile_h);
}

int probe_picker_snapshot(char rows[SPUI_ROWS][SPUI_TEXTW], int *mask, int *scroll)
{
    int i, st;
    EnterCriticalSection(&g_ui_lock);
    for (i = 0; i < SPUI_ROWS; i++)
        lstrcpynA(rows[i], g_row_text[i], SPUI_TEXTW);
    *mask = (int)g_picker_mask;
    *scroll = spui_scroll_clamp((int)g_picker_scroll, SPUI_ROWS);
    st = (int)g_probe_state;
    LeaveCriticalSection(&g_ui_lock);
    return st;
}

/* GUI-thread tap entry (main.cpp applied the bottom-align remap already). */
void ui_on_tap(int x, int y)
{
    int st = (int)g_probe_state, row = -1, hit;

    /* RC: same band, two meanings - START on the picker, wide CANCEL once the
     * run view is up (the running branch below reads SPUI_H_CANCEL). */
    hit = spui_hit(x, y, spui_scroll_clamp((int)g_picker_scroll, SPUI_ROWS),
                   (int)g_view_top, st == SP_ST_CAPTURE, &row);
    if (st == SP_ST_TARGETS) {
        switch (hit) {
        case SPUI_H_ROW: {
            int m, nm;
            char msg[64], nb[12];
            /* QZ: rows the scan cannot serve stay UNCHECKED and untappable
             * (fail-visible doctrine; the QY run proved a bare tap could
             * check the 'Backup keys none (cfg nor=1)' row). */
            if (!(g_avail_mask & SP_ROW_B(row))) {
                lstrcpynA(msg, "picker: row ", (int)sizeof(msg));
                u32s((unsigned)(row + 1), nb); catA(msg, (int)sizeof(msg), nb);
                catA(msg, (int)sizeof(msg), " unavailable - ignored");
                log_msg(msg);
                break;
            }
            m = (int)g_picker_mask; nm = spui_toggle(m, row);
            InterlockedExchange(&g_picker_mask, nm);
            lstrcpynA(msg, "picker: row ", (int)sizeof(msg));
            u32s((unsigned)(row + 1), nb); catA(msg, (int)sizeof(msg), nb);
            catA(msg, (int)sizeof(msg), (nm & (1 << row)) ? " checked" : " unchecked");
            log_msg(msg);
            break;
        }
        case SPUI_H_START:
            InterlockedExchange(&g_start_req, 1);
            log_msg("picker: START requested");
            break;
        default:
            /* RC: the picker CANCEL button is GONE (its only observed effect
             * in the field was aborting a pending capture). Band taps land on
             * START; anything else logs (QZ fail-visible doctrine). */
            /* QZ: silent dead-zone taps looked like selections in the field;
             * every ignored tap now leaves evidence next to its INPUT line. */
            log_msg("picker: tap ignored (no control)");
            break;
        }
    } else if (st == SP_ST_CAPTURE && hit == SPUI_H_CANCEL) {
        InterlockedExchange(&g_cap_abort, 1);
        ui_status("capture: cancelling at next file boundary...");
        log_msg("picker: capture ABORT requested (file boundary)");
    }
}

/* "<v> MiB" / "<v> KiB" / "<v> B" without CRT printf */
static void fmt_hsize(LONGLONG b, char *out, int n)
{
    Buf t;
    buf_init(&t);
    if (b >= 0x100000ll)      { buf_ll(&t, b / 0x100000ll); buf_s(&t, "MiB"); }
    else if (b >= 0x400ll)    { buf_ll(&t, b / 0x400ll);    buf_s(&t, "KiB"); }
    else                      { buf_ll(&t, b);              buf_s(&t, "B"); }
    lstrcpynA(out, t.p ? t.p : "?", n);
    buf_free(&t);
}

/* harvested backup-key blob bytes (nor.c lane B) - the KEYS row's state */
static LONGLONG picker_keys_bytes(void)
{
    int i;
    LONGLONG kb = 0;
    for (i = 0; i < g_file_count; i++)
        if (strncmp(g_files[i].name, "nor_bak", 7) == 0) kb += (LONGLONG)g_files[i].bytes;
    return kb;
}

/* Build the 5-row list from LIVE scan results (m3 amendment v1) and set the
 * default mask. Rows that cannot be served are visibly UNCHECKED with the
 * reason in-line (fail-visible; never silently deliverable).
 * QZ: cfg nor=1 is NO LONGER the keys gate - a checked KEYS row at START IS
 * the consent (the walk runs on demand then, see the START handler); the row
 * is always available. cfg nor=1 still harvests earlier, inside the census,
 * so the inventory itself carries the nor.* section. */
static void build_picker_rows(void)
{
    unsigned long secs = 0, bps = 0;
    int have = sp_dsk0_geometry(&secs, &bps);
    unsigned long long emmc_bytes = (have && bps) ? (unsigned long long)secs * (unsigned long long)bps : 0;
    unsigned long long tail_bytes = 0;
    LONGLONG keys = picker_keys_bytes(), fore = 0;
    int i, mask;
    char sz[24];

    if (have) (void)spui_tail_range(secs, bps ? bps : 512, NULL, &tail_bytes);
    for (i = 0; i < g_file_count; i++)
        if (strncmp(g_files[i].name, "sys_", 4) == 0) fore += (LONGLONG)g_files[i].bytes;

    mask = SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_TAIL)
         | SP_ROW_B(SP_ROW_KEYS) | SP_ROW_B(SP_ROW_FORE);
    if (!have || bps != 512) mask &= ~(SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_TAIL));
    if (fore == 0) mask &= ~SP_ROW_B(SP_ROW_FORE);
    g_avail_mask = mask;
    memset(g_row_bytes, 0, sizeof(g_row_bytes));
    g_row_bytes[SP_ROW_NOR] = 12582912ull;        /* DRF1 FILE_END oracle (field x3); nor-full.bin is DEVICE-sized */
    g_row_bytes[SP_ROW_EMMC] = emmc_bytes;
    g_row_bytes[SP_ROW_TAIL] = tail_bytes;         /* only counted when standalone */

    /* row 0: DRF1 region is 12 MiB on 3.2, but the CLOSED-SET nor-full.bin is
     * exactly 8 MiB (cap32/Ihu30Format) - show what actually lands. */
    lstrcpynA(g_row_text[SP_ROW_NOR], "NOR DRF1 full device 12MiB", SPUI_TEXTW);

    if (have && bps == 512) {
        /* part count for the label: cap32 default part_mib = 256 (cap32.h
         * CAP32_PART_MIB_DEF); byte-ceil coverage, same math as the planner */
        unsigned long long part_bytes = 256ull * 0x100000ull;
        unsigned long long parts = (emmc_bytes + part_bytes - 1) / part_bytes;
        fmt_hsize((LONGLONG)emmc_bytes, sz, (int)sizeof(sz));
        lstrcpynA(g_row_text[SP_ROW_EMMC], "eMMC DSK0 ", SPUI_TEXTW);
        catA(g_row_text[SP_ROW_EMMC], SPUI_TEXTW, sz);
        catA(g_row_text[SP_ROW_EMMC], SPUI_TEXTW, "->emmc-000..");
        { char nb[12]; u32s((unsigned)(parts - 1), nb); catA(g_row_text[SP_ROW_EMMC], SPUI_TEXTW, nb); }
        fmt_hsize(tail_bytes, sz, (int)sizeof(sz));
        lstrcpynA(g_row_text[SP_ROW_TAIL], "SWDL tail ", SPUI_TEXTW);
        catA(g_row_text[SP_ROW_TAIL], SPUI_TEXTW, sz);
        catA(g_row_text[SP_ROW_TAIL], SPUI_TEXTW, " (subset eMMC)");
    } else {
        lstrcpynA(g_row_text[SP_ROW_EMMC], "eMMC DSK0 ? (no scan geometry)", SPUI_TEXTW);
        lstrcpynA(g_row_text[SP_ROW_TAIL], "SWDL tail ? (no scan geometry)", SPUI_TEXTW);
    }

    if (keys) {
        fmt_hsize(keys, sz, (int)sizeof(sz));
        lstrcpynA(g_row_text[SP_ROW_KEYS], "Backup keys ", SPUI_TEXTW);
        catA(g_row_text[SP_ROW_KEYS], SPUI_TEXTW, sz);
        catA(g_row_text[SP_ROW_KEYS], SPUI_TEXTW, "->sensusprobe dir");
    } else {
        lstrcpynA(g_row_text[SP_ROW_KEYS], "Backup keys (walks @START)", SPUI_TEXTW);
    }
    if (fore) {
        fmt_hsize(fore, sz, (int)sizeof(sz));
        lstrcpynA(g_row_text[SP_ROW_FORE], "Forensics ", SPUI_TEXTW);
        catA(g_row_text[SP_ROW_FORE], SPUI_TEXTW, sz);
        catA(g_row_text[SP_ROW_FORE], SPUI_TEXTW, "->sensusprobe dir");
    } else {
        lstrcpynA(g_row_text[SP_ROW_FORE], "Forensics nothing harvested", SPUI_TEXTW);
    }

    InterlockedExchange(&g_picker_mask, mask);
    InterlockedExchange(&g_picker_scroll, 0);
}

/* fail-closed: crash -> log the step, no dangling DID owed (UI timer keeps
 * answering until process exit, which the OS will do here) */
typedef LONG (WINAPI *PFN_SUEF)(LPTOP_LEVEL_EXCEPTION_FILTER);

static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep)
{
    char msg[128];
    (void)ep;
    lstrcpynA(msg, "CRASH during step: ", (int)sizeof(msg));
    lstrcpynA(msg + strlen(msg), g_current_step, (int)(sizeof(msg) - strlen(msg)));
    log_msg(msg);
    return EXCEPTION_EXECUTE_HANDLER;
}

int ensure_dirw(const WCHAR *path)
{
    WCHAR t[2 * MAX_PATH];
    int i;
    lstrcpynW(t, path, 2 * MAX_PATH);
    for (i = 1; t[i]; i++) {
        if (t[i] == L'\\') {
            t[i] = 0;
            if (t[0]) CreateDirectoryW(t, NULL);
            t[i] = L'\\';
        }
    }
    CreateDirectoryW(t, NULL);
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static void make_run_id(char *out)
{
    static const char hx[] = "0123456789abcdef";
    SYSTEMTIME st;
    unsigned a, b;
    int i;
    /* entropy ONLY from tick + RTC + stack ASLR - deliberately NOT GetCurrentProcessId:
     * kfuncs.h inlines it to __GetUserKData, which would re-add a niche static import
     * (review follow-up: design rule #1) */
    GetSystemTime(&st);
    a = GetTickCount() ^ ((unsigned)(DWORD_PTR)out * 2654435761u);
    b = (unsigned)st.wSecond ^ ((unsigned)st.wMinute << 8) ^ 0x9E3779B9u
        ^ (unsigned)((DWORD_PTR)&st >> 4);
    for (i = 0; i < 8; i++) {
        a ^= a << 13; a ^= a >> 17; a ^= a << 5;
        out[i * 2] = hx[(a >> (i % 8 * 4)) & 0xF];
        out[i * 2 + 1] = hx[(b >> (i % 8 * 4) ^ (a >> 3)) & 0xF];
    }
    out[16] = 0;
}

DWORD WINAPI probe_thread(LPVOID arg)
{
    typedef void (*StepFn)(void);
    struct { const char *name; StepFn fn; } steps[] = {
        { "apisurface", 0 },
        { "osinfo",     0 },
        { "volumes",    0 },
        { "forensics",  0 },
        { "blockdev",   0 },
        { "flash",      0 },
        { "registry",   0 },
        { "procs",      0 },
        { "modules",    0 },
        { "packages",   0 },
        { "graphics",   0 },
        { "nor",        0 },
    };
    StepFn fns[12];
    SYSTEMTIME st;
    char run_id[24];
    int i;
    WCHAR wdir[2 * MAX_PATH];
    char tsa[24];

    (void)arg;
    api_init();
    {
        PFN_SUEF suef = (PFN_SUEF)api("SetUnhandledExceptionFilter");
        if (suef) suef(crash_filter);
    }
    InterlockedExchange(&g_probe_state, 1);

    fns[0] = step_apisurface; fns[1] = step_osinfo;   fns[2] = step_volumes;
    fns[3] = step_forensics;  fns[4] = step_blockdev; fns[5] = step_flash;
    fns[6] = step_registry;   fns[7] = step_procs;    fns[8] = step_modules;
    fns[9] = step_packages;   fns[10] = step_graphics;
    fns[11] = step_nor;

    log_msg("probe: start");

    GetSystemTime(&st);
    fmt_utc_w(&st, tsa, (int)sizeof(tsa));
    make_run_id(run_id);
    rep_begin_run(
#ifdef SPROBE_SW_VERSION
        SPROBE_SW_VERSION,
#else
        "dev",
#endif
        run_id);

    /* reports dir: <data>\reports\probe-YYYYMMDD-hhmmss\ */
    lstrcpynW(wdir, g_data_dir, 2 * MAX_PATH);
    wcatW(wdir, 2 * MAX_PATH, L"reports\\");
    {
        WCHAR wts[20];
        int k;
        for (k = 0; k < 4; k++) wts[k] = (WCHAR)tsa[k];
        wts[4] = (WCHAR)tsa[5]; wts[5] = (WCHAR)tsa[6];
        wts[6] = (WCHAR)tsa[8]; wts[7] = (WCHAR)tsa[9];
        wts[8] = L'-';
        wts[9] = (WCHAR)tsa[11]; wts[10] = (WCHAR)tsa[12];
        wts[11] = (WCHAR)tsa[14]; wts[12] = (WCHAR)tsa[15];
        wts[13] = (WCHAR)tsa[17]; wts[14] = (WCHAR)tsa[18];
        wts[15] = 0;
        wcatW(wdir, 2 * MAX_PATH, wts);
    }
    wcatW(wdir, 2 * MAX_PATH, L"\\");
    if (!ensure_dirw(wdir))
        log_msg("probe: WARNING report dir not creatable");
    {
        int cch = WideCharToMultiByte(CP_UTF8, 0, wdir, -1, NULL, 0, NULL, NULL);
        if (cch > 0 && cch < MAX_PATH)
            WideCharToMultiByte(CP_UTF8, 0, wdir, -1, g_report_dir, cch, NULL, NULL);
    }

    {
        int exception_steps = 0;
        for (i = 0; i < (int)(sizeof(steps) / sizeof(steps[0])); i++) {
            char msg[140];
            int ok;
            DWORD code = 0;
            if (InterlockedCompareExchange(&g_cancel, 0, 0)) break;
            lstrcpynA(g_current_step, steps[i].name, (int)sizeof(g_current_step));
            lstrcpynA(msg, "running: ", (int)sizeof(msg));
            lstrcpynA(msg + strlen(msg), steps[i].name, (int)(sizeof(msg) - strlen(msg)));
            ui_status(msg);
            log_msg(msg);
            /* spec 1.3 fail-closed: one step must never take the run down */
            __try {
                fns[i]();
                ok = 1;
            }
            __except (code = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {
                ok = 0;
            }
            if (!ok) {
                Buf b;
                char key[48];
                exception_steps++;
                buf_init(&b);
                buf_s(&b, "step ");
                buf_s(&b, steps[i].name);
                buf_s(&b, " EXCEPTION");
                log_msg(b.p ? b.p : "step exception");
                buf_free(&b);
                lstrcpynA(key, "crash_", (int)sizeof(key));
                lstrcpynA(key + strlen(key), steps[i].name, (int)(sizeof(key) - strlen(key)));
                rep_section(key);              /* unique: step may have left its own open */
                rep_s("status", "exception");
                rep_hex("exception_code", code);
            }
            InterlockedIncrement(&g_probe_step);
        }
        if (exception_steps) {
            rep_section("step_status");
            rep_i("exception_steps", exception_steps);
        }
        /* always-on tail (QD review: absence of step_status was silence, not
         * evidence - Appendix A wants an explicit clean/unclean marker) */
        rep_section("run_summary");
        rep_i("steps_total", (int)(sizeof(steps) / sizeof(steps[0])));
        rep_i("exception_steps", exception_steps);
    }

    {
        int fin_ok = 0, exp_done = 0, exp_ret = 0;
        int cap_mode = sp_cfg_cap();
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) {
            /* trailing store_state_finish(0) covers the marker; no double-call */
            log_msg("probe: cancelled");
            ui_result("Cancelled (tile closed early) - partial data only in \\Temp log");
        } else if (cap_mode == SPUI_CAP_OFF) {
            /* cfg cap=off: today's flow verbatim - report + export, no picker */
            ui_status("writing report...");
            log_msg("probe: report write");
            __try {
                fin_ok = rep_finish_files(g_report_dir);
            }
            __except (log_msg("FINALIZE EXCEPTION"), EXCEPTION_EXECUTE_HANDLER) {}
            if (!fin_ok)
                log_msg("probe: WARNING report write failed");
            ui_status("exporting to USB...");
            log_msg("probe: export");
            __try {
                exp_ret = export_to_usb();
                exp_done = 1;
            }
            __except (log_msg("EXPORT EXCEPTION"), EXCEPTION_EXECUTE_HANDLER) {}
            if (!exp_done)
                ui_result("Export crashed - see \\Temp\\SensusProbe.log");
        } else {
            int mask = 0;
            build_picker_rows();
            if (cap_mode == SPUI_CAP_PICK) {
                /* M3 picker: capture NEVER auto-starts (design rule). Worker
                 * parks here; main.cpp autorefreshes while this thread lives,
                 * taps land via ui_on_tap, START/CANCEL latch for us. */
                ui_status("picker: tap rows to toggle,\nthen START");
                log_msg("probe: targets picker shown");
                InterlockedExchange(&g_probe_state, SP_ST_TARGETS);
                while (!InterlockedCompareExchange(&g_start_req, 0, 0)
                       && !InterlockedCompareExchange(&g_cancel, 0, 0))
                    Sleep(100);
            }
            if (InterlockedCompareExchange(&g_cancel, 0, 0)) {
                log_msg("probe: cancelled at picker");
                store_state_finish(0);
                ui_result("Cancelled (tile closed early) - partial data only in \\Temp log");
                log_msg("probe: thread end");
                InterlockedExchange(&g_probe_state, 3);
                return 0;
            }
            mask = (cap_mode == SPUI_CAP_AUTO) ? g_avail_mask : (int)g_picker_mask;
            /* Amendment: at START the eMMC-subsumed tail row unchecks VISIBLY
             * (write the corrected mask back before any IO happens). */
            InterlockedExchange(&g_picker_mask, spui_subsume(mask));
            mask = (int)g_picker_mask;
            /* Free-space gate (spec D: total + 2 MiB) runs on START: raw rows
             * that cannot fit are auto-UNCHECKED visibly ('!space' tag + log)
             * - never silently truncated. cap32_run re-checks before it
             * creates the session (belt AND braces). */
            if (mask & SP_ROW_RAWMASK) {
                ULARGE_INTEGER freeb;
                freeb.QuadPart = 0;
                if (g_usb_root[0][0] && GetDiskFreeSpaceExW(g_usb_root[0], &freeb, NULL, NULL)) {
                    int dropped = 0, r;
                    int kept = spui_space_trim(g_row_bytes, mask, freeb.QuadPart, &dropped);
                    if (dropped) {
                        char msg[96], nb[12];
                        EnterCriticalSection(&g_ui_lock);
                        for (r = 0; r < SPUI_ROWS; r++)
                            if (dropped & SP_ROW_B(r))
                                catA(g_row_text[r], SPUI_TEXTW, " !space");
                        LeaveCriticalSection(&g_ui_lock);
                        lstrcpynA(msg, "START: !space - rows 0x", (int)sizeof(msg));
                        { static const char hx[] = "0123456789abcdef"; int i;
                          for (i = 3; i >= 0; i--) { char d[2];
                              d[0] = hx[(dropped >> (i * 4)) & 0xF]; d[1] = 0;
                              catA(msg, (int)sizeof(msg), d); } }
                        catA(msg, (int)sizeof(msg), " unchecked, free=");
                        u32s((unsigned)(freeb.QuadPart / 0x100000ull), nb);
                        catA(msg, (int)sizeof(msg), nb);
                        catA(msg, (int)sizeof(msg), "MiB");
                        log_msg(msg);
                        InterlockedExchange(&g_picker_mask, kept);
                        mask = kept;
                    }
                }
            }
            if (mask) {
                /* RC (RB field): the run view flips at the MOMENT START is
                 * accepted - picker CANCEL is gone, the running view's wide
                 * CANCEL (g_cap_abort) is the single way out of everything
                 * behind this line: harvest, report, capture, tail. */
                InterlockedExchange(&g_cap_abort, 0);
                InterlockedExchange(&g_probe_state, SP_ST_CAPTURE);
                /* QZ: the KEYS row + START tap IS the consent (bare-stick
                 * flow, no cfg): if the census walk never ran (cfg nor
                 * absent), harvest now - same lanes, same store-less
                 * NorStep pending marker, same budget - BEFORE the report
                 * finalizes, so the nor.* inventory section and the blobs
                 * ride this export exactly like a cfg nor=1 census walk. */
                if ((mask & SP_ROW_B(SP_ROW_KEYS)) && picker_keys_bytes() == 0) {
                    ui_status("harvesting backup keys (picker consent)...");
                    log_msg("nor: on-demand walk (picker KEYS consent)");
                    __try {
                        step_nor_run();
                    }
                    __except (log_msg("NOR WALK EXCEPTION"), EXCEPTION_EXECUTE_HANDLER) {}
                }
                if (InterlockedCompareExchange(&g_cap_abort, 0, 0)) {
                    log_msg("probe: CANCEL honoured - capture not started");
                    ui_result("Cancelled before capture - harvested data stays in the data dir");
                } else {
                /* CANCEL-guarded (RC): report + capture below run ONLY when
                 * no wide-CANCEL landed during the harvest leg. */
                ui_status("writing report...");
                log_msg("probe: report write (START)");
                __try {
                    fin_ok = rep_finish_files(g_report_dir);
                }
                __except (log_msg("FINALIZE EXCEPTION"), EXCEPTION_EXECUTE_HANDLER) {}
                if (!fin_ok)
                    log_msg("probe: WARNING report write failed");
                /* RC: state already SP_ST_CAPTURE from the START flip above */
                log_msg("probe: capture lane start");
                __try {
                    exp_ret = sp_capture_run(mask);
                    exp_done = 1;
                }
                __except (log_msg("CAPTURE LANE EXCEPTION"), EXCEPTION_EXECUTE_HANDLER) {}
                if (!exp_done)
                    ui_result("Capture crashed - see \\Temp\\SensusProbe.log");
                }
            } else {
                log_msg("probe: nothing selected at picker");
                ui_result("Nothing selected - inventory stays in the data dir");
            }
        }
        store_state_finish(exp_ret);   /* QL auto-ladder: advance only on a
                                        * real DONE export */
        if (exp_ret) {
            /* append the ladder digest so "done" also says where the ladder
             * stands and what the NEXT opening will do */
            char lad[160], us[8], ur[560];
            int a, b, c;
            store_ladder_summary(lad, (int)sizeof(lad));
            if (lad[0]) {
                ui_snapshot(us, (int)sizeof(us), ur, (int)sizeof(ur), &a, &b, &c);
                lstrcpynA(ur + strlen(ur), "\n", 640 - (int)strlen(ur));
                lstrcpynA(ur + strlen(ur), lad, 640 - (int)strlen(ur));
                ui_result(ur);
            }
        }
    }

    log_msg("probe: thread end");
    InterlockedExchange(&g_probe_state,
                        (InterlockedCompareExchange(&g_cancel, 0, 0)
                         || InterlockedCompareExchange(&g_cap_abort, 0, 0)) ? 3 : 2);
    return 0;
}
