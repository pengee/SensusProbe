/* SPDX-License-Identifier: GPL-3.0-only
 * engine_bridge.c - the ONLY new C logic of the engine port (plan E2).
 *
 * The vendored production engine (probe.c worker + census + store lanes +
 * cap32 + export) was byte-staged from the QZ-proven master; this file is
 * what main.cpp used to be for it, plus the snapshot door the Slint UI
 * polls. Nothing here owns policy: the picker model, the free-space trim,
 * the subsume rule and every narration string stay inside the vendored
 * production code paths, exactly as the field ran them.
 *
 * Threading: one worker (production probe_thread), everything here runs on
 * the GUI thread. Cross-thread scalars are the production volatile LONGs
 * (Interlocked doctrine); strings cross through probe.c's own ui_* fns,
 * which serialize on g_ui_lock - the lock itself is this file's spinlock
 * (clang CE target has no CRITICAL_SECTION import; a two-instruction
 * test-and-set is all the tiny ui_ critical regions need, and it is correct
 * on preemptive CE7 too: the region never sleeps and never re-enters). */
#include <windows.h>
#include <string.h>
#include "sp.h"
#include "spui_snap.h"

/* ---- probe.c globals (stage_lane.py de-statics these three) -------------- */
extern volatile LONG g_picker_mask;
extern volatile LONG g_start_req;
extern int           g_avail_mask;
/* capture.c byte-cursor trio (E2 allowed-diff; written under g_ui_lock,
 * read here under the same lock - no 64-bit Interlocked on this coredll) */
extern volatile LONGLONG g_probe_sess_done;
extern volatile LONGLONG g_probe_sess_total;
extern volatile LONGLONG g_probe_nor_bytes;   /* DRF1 oracle, stored pre-leg */
/* forensics.c harvest counter (E2 de-static) - the forensics task's real
 * size; the roster is latched at capture start, i.e. after harvest ended */
extern unsigned g_fg_bytes;
/* already global in probe.c, re-declared for clarity */
extern volatile LONG g_probe_state;
extern volatile LONG g_probe_step;
extern volatile LONG g_probe_total;
extern volatile LONG g_probe_sperm;
extern volatile LONG g_probe_fperm;
extern volatile LONG g_cancel;
extern volatile LONG g_cap_abort;
extern CRITICAL_SECTION g_ui_lock;
extern WCHAR g_app_dir[MAX_PATH];
extern WCHAR g_data_dir[MAX_PATH];

DWORD WINAPI probe_thread(LPVOID arg);
int  probe_picker_snapshot(char rows[SPUI_ROWS][SPUI_TEXTW], int *mask, int *scroll);

/* ---- the lock (port/windows.h decls) -------------------------------------- */
void InitializeCriticalSection(CRITICAL_SECTION *cs) { cs->h = 0; }
void EnterCriticalSection(CRITICAL_SECTION *cs)
{
    while (InterlockedCompareExchange((volatile LONG *)&cs->h, 1, 0))
        Sleep(0);                       /* cooperative sim: yields; real CE: fine */
}
void LeaveCriticalSection(CRITICAL_SECTION *cs)
{
    InterlockedExchange((volatile LONG *)&cs->h, 0);
}

/* ---- engine selection (Moon Probe house doctrine) -------------------------
 * The stick file names the engine, never the VBF: 'mock' (leading token,
 * ASCII) in SensusprobeUi-engine.txt at a USB stick root forces the fixture
 * backend; absent or anything else = the real vendored engine. Scanned with
 * the same volumes.c walk (UH* dirs off the root). Logged loudly through
 * log_msg so the stick view.log records WHICH engine ran. */
int spui_eng_select(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        WCHAR p[3 * MAX_PATH];
        char  buf[16];
        DWORD got = 0;
        HANDLE f;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!(fd.cFileName[0] == L'U' && fd.cFileName[1] == L'H')) continue;
        lstrcpynW(p, L"\\", 4);
        wcatW(p, 3 * MAX_PATH, fd.cFileName);
        wcatW(p, 3 * MAX_PATH, L"\\SensusprobeUi-engine.txt");
        f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        if (ReadFile(f, buf, 8, &got, NULL) && got > 0) {
            int i = 0;
            while (i < (int)got && (buf[i] == ' ' || buf[i] == '\t'
                                 || buf[i] == '\r' || buf[i] == '\n')) i++;
            if (got >= (DWORD)(i + 4) && buf[i] == 'm' && buf[i + 1] == 'o'
                && buf[i + 2] == 'c' && buf[i + 3] == 'k') {
                CloseHandle(f); FindClose(h);
                log_msg("engine: MOCK FORCED by SensusprobeUi-engine.txt");
                return 1;
            }
        }
        CloseHandle(f);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 0;
}

/* ---- lifecycle ------------------------------------------------------------ */
static HANDLE worker;

void spui_eng_start_thread(void)
{
    static int kicked;
    if (kicked) return;
    kicked = 1;

    InitializeCriticalSection(&g_ui_lock);

    /* The prototype's data lane: its OWN sibling dir under the exe folder,
     * falling back to \Temp\SensusProbeUI\. Deliberately NOT production's
     * "<app-dir>/../data" or \Temp\SensusProbe - the 0x82 tile and this
     * prototype may share a unit, and state/export files must never cross. */
    {
        WCHAR mod[MAX_PATH];
        int i;
        if (GetModuleFileNameW(NULL, mod, MAX_PATH)) {
            for (i = (int)wcslen(mod) - 1; i > 0 && mod[i] != L'\\'; i--) ;
            if (i > 0) {
                mod[i + 1] = 0;
                lstrcpynW(g_app_dir, mod, MAX_PATH);
                lstrcpynW(g_data_dir, mod, MAX_PATH);
                wcatW(g_data_dir, MAX_PATH, L"data\\");
                if (ensure_dirw(g_data_dir)) goto dirs_ready;
            }
        }
        lstrcpynW(g_data_dir, L"\\Temp\\SensusProbeUI\\", MAX_PATH);
        ensure_dirw(g_data_dir);
    dirs_ready:;
    }

    worker = CreateThread(NULL, 0, probe_thread, NULL, 0, NULL);
}

void spui_eng_join(int ms)
{
    if (worker) WaitForSingleObject(worker, (DWORD)ms);
}

/* probe_thread is ONE session (production: census -> picker -> capture ->
 * return). "New run" on the real backend runs the same one-shot again: the
 * corrected (subsumed/trimmed) picker mask stands, the latches start clean,
 * and the census re-runs - state goes back to 1 by itself (probe.c). */
void spui_eng_relaunch(void)
{
    if (worker) {
        WaitForSingleObject(worker, 30000);
        CloseHandle(worker);
        worker = NULL;
    }
    InterlockedExchange(&g_start_req, 0);
    InterlockedExchange(&g_cap_abort, 0);
    worker = CreateThread(NULL, 0, probe_thread, NULL, 0, NULL);
}

/* ---- picker truth (production semantics, mirrored from ui_on_tap) --------- */
void spui_eng_toggle(int row)
{
    char m[64], nb[12];
    if (row < 0 || row >= SPUI_ROWS_N) return;
    if ((int)g_probe_state != SP_ST_TARGETS) return;
    if (!(g_avail_mask & SP_ROW_B(row))) {
        lstrcpynA(m, "picker: row ", (int)sizeof(m));
        u32s((unsigned)(row + 1), nb);        catA(m, (int)sizeof(m), nb);
        catA(m, (int)sizeof(m), " unavailable - ignored");
        log_msg(m);
        return;
    }
    {
        int old = (int)g_picker_mask, nm = spui_toggle(old, row);
        InterlockedExchange(&g_picker_mask, nm);
        lstrcpynA(m, "picker: row ", (int)sizeof(m));
        u32s((unsigned)(row + 1), nb);        catA(m, (int)sizeof(m), nb);
        catA(m, (int)sizeof(m), (nm & (1 << row)) ? " checked" : " unchecked");
        log_msg(m);
    }
}

void spui_eng_request_start(void)
{
    InterlockedExchange(&g_start_req, 1);
    log_msg("picker: START requested");
}

void spui_eng_abort_capture(void)
{
    InterlockedExchange(&g_cap_abort, 1);
    ui_status("capture: cancelling at next file boundary...");
    log_msg("picker: capture ABORT requested (file boundary)");
}

void spui_eng_cancel(void)
{
    InterlockedExchange(&g_cancel, 1);
}

/* ---- the snapshot door ----------------------------------------------------- */
void spui_eng_poll(SpuiSnap *out)
{
    static char rows[SPUI_ROWS_N][SPUI_TEXTW];
    int i, mask = 0, scroll = 0;

    memset(out, 0, sizeof(*out));
    ui_snapshot(out->status, (int)sizeof(out->status),
                out->result, (int)sizeof(out->result),
                &out->state, &out->step, &out->total);
    out->sperm = (int)g_probe_sperm;
    out->fperm = (int)g_probe_fperm;

    probe_picker_snapshot(rows, &mask, &scroll);   /* lock-held row copy */
    (void)scroll;
    out->picker_mask = mask;
    out->avail_mask  = g_avail_mask;
    for (i = 0; i < SPUI_ROWS_N; i++) {
        lstrcpynA(out->row_text[i], rows[i], SPUI_LABELW);
        out->row_checked[i]   = (mask >> i) & 1;
        out->row_available[i] = (g_avail_mask >> i) & 1;
    }

    /* BAR CONTRACT inputs: geometry is the same live census the C itself
     * plans with (sp_dsk0_geometry, spui_plan), the cursor trio is read
     * under the lock its writers use. Rust rebuilds the identical roster()
     * with these numbers - no bar math exists on this side. */
    out->plan = spui_plan(mask);
    {
        unsigned long secs = 0, bps = 0;
        if (sp_dsk0_geometry(&secs, &bps)) {
            out->dsk_sectors = (unsigned int)secs;
            out->dsk_bps     = (unsigned int)bps;
        }
    }
    EnterCriticalSection(&g_ui_lock);
    out->sess_done  = (unsigned long long)g_probe_sess_done;
    out->sess_total = (unsigned long long)g_probe_sess_total;
    out->nor_bytes  = (unsigned long long)g_probe_nor_bytes;
    LeaveCriticalSection(&g_ui_lock);
    out->fore_bytes = (unsigned long long)g_fg_bytes;  /* 32-bit aligned read */

    out->running = !(out->state == 2 || out->state == 3);  /* done/cancelled */
}
