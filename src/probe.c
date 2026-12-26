/* probe.c - worker orchestration, shared UI state, crash filter, report dir policy. */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

volatile LONG g_probe_state = 0;
volatile LONG g_probe_step = 0;
volatile LONG g_probe_total = 11;
volatile LONG g_cancel = 0;
CRITICAL_SECTION g_ui_lock;

static char g_status[768] = "starting...";
static char g_result[512] = "";
static char g_current_step[64] = "boot";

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

    if (!InterlockedCompareExchange(&g_cancel, 0, 0)) {
        int fin_ok = 0, exp_done = 0, exp_ret = 0;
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
    } else {
        log_msg("probe: cancelled");
        store_state_finish(0);         /* hand-closed tile: no blame next boot */
        ui_result("Cancelled (tile closed early) - partial data only in \\Temp log");
    }

    log_msg("probe: thread end");
    InterlockedExchange(&g_probe_state,
                        InterlockedCompareExchange(&g_cancel, 0, 0) ? 3 : 2);
    return 0;
}
