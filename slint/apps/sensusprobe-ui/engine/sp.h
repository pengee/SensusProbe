/* sp.h - SensusProbe shared declarations (design spec: ~/.opencode/plan/sensusprobe-design.md v1.1)
 *
 * Static-import discipline (spec App. B): only coredll staples are called directly;
 * anything else is resolved at runtime through apisurface.c and its absence is data. */
#ifndef SPROBE_SP_H
#define SPROBE_SP_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SPROBE_APP_VERSION 1

/* ---------------- growable buffer + formatting (no CRT printf on CE) ---------- */
typedef struct { char *p; size_t len, cap; int oom; } Buf;
void buf_init(Buf *b);
void buf_free(Buf *b);
int  buf_reserve(Buf *b, size_t extra);
void buf_s(Buf *b, const char *s);
void buf_n(Buf *b, const char *s, int n);
void buf_c(Buf *b, char c);
void buf_i(Buf *b, int v);
void buf_u(Buf *b, unsigned v);
void buf_x(Buf *b, unsigned v);            /* 0x%08x */
void buf_ll(Buf *b, LONGLONG v);
void buf_hex(Buf *b, const unsigned char *d, int n);
void buf_esc(Buf *b, const char *u8);      /* JSON string escape, no quotes added */
void buf_utc(Buf *b, const SYSTEMTIME *st);/* 2026-12-25T10:11:12Z */
int  w2u(const WCHAR *w, char *dst, int dstcch);   /* CP_UTF8, returns dst */

/* u32 -> decimal */
void u32s(unsigned v, char *out);
/* "<prefix>_<v>" report key; total taken from the declared array via sizeof */
void u16key_n(char *out, int total, const char *prefix, int v);
#define u16key(out, prefix, v) u16key_n((out), (int)sizeof(out), (prefix), (v))

unsigned long crc32_update(unsigned long crc, const void *data, size_t len);

/* lstrcpynA/W: CE7 has no lstrcpyn at all (neither header nor coredll), so these are OURS -
 * deliberately NOT the old zero-filling lstrcpyn semantics: truncating copy, always NUL,
 * never touches dst[cch] and beyond. (Call sites append at offsets where zero-fill-to-cch
 * would overrun the frame - review C1. New code: same rule: writes <= cch chars.)
/* Macro-routed so desktop host builds (where Microsoft's zero-filling lstrcpynA/W DO
 * exist) exercise the shipped semantics, not Microsoft's.
 * CONTRACT: cch = REMAINING capacity at dst (like snprintf). Call sites that append
 * must pass sizeof(buf) - used. Full-size cch is only safe on fresh buffers, or when
 * src provably fits (every current site: short literals or short names - enforced by
 * tools/host_test.c ASAN runs). */
char  *sp_lcpA(char *dst, const char *src, int cch);
WCHAR *sp_lcpW(WCHAR *dst, const WCHAR *src, int cch);
#define lstrcpynA sp_lcpA
#define lstrcpynW sp_lcpW

/* APPEND: always use these at dst's end; total_cch = TOTAL size of dst.
 * (lstrcpynA/W keep snprintf-style cch = remaining, for fresh-buffer use.) */
char  *sp_cat(char *dst, int total_cch, const char *src);
WCHAR *sp_wcat(WCHAR *dst, int total_cch, const WCHAR *src);
#define catA  sp_cat
#define wcatW sp_wcat

/* ---------------- report model (txt + strict json in lockstep) -------------- */
void rep_begin_run(const char *sw_version, const char *run_id);
void rep_section(const char *name);        /* closes previous section */
void rep_end(void);
void rep_s(const char *key, const char *val);
void rep_w(const char *key, const WCHAR *val);
void rep_i(const char *key, int v);
void rep_hex(const char *key, unsigned v);
void rep_ll(const char *key, LONGLONG v);
void rep_ok(const char *key, int v);       /* "ok" / "fail" */
void rep_err(const char *key, DWORD err);  /* <key>_error = 0x... */
void rep_note(const char *text);
void rep_shadow(int on);                   /* QK: mirror rep_* into log_msg (crash-safe) */
/* writes inventory.txt / inventory.json into dir and registers both in g_files */
int  rep_finish_files(const char *dir);

/* files physically written next to the inventories (blobs) */
typedef struct { char name[96]; unsigned long bytes; unsigned long crc32; } ReportFile;
extern ReportFile g_files[64];
extern int g_file_count;
int rep_add_file(const char *dir, const char *name, const void *data, unsigned long len);

/* packages manifest extraction (host-testable, spec 9) */
typedef void (*ManifestCb)(const WCHAR *key, const WCHAR *val, void *ctx);
int manifest_extract(const BYTE *raw, DWORD rd, ManifestCb cb, void *ctx);

/* ---------------- logging: \\Temp + stick when present ---------------------- */
void log_open(const WCHAR *exe_path);
void log_msg(const char *s);               /* tick-prefixed line */
void log_close(void);

/* ---------------- apisurface (spec 4.0) ------------------------------------- */
typedef BOOL (WINAPI *PFN_GET_DEVINFO_FILE)(HANDLE, void *);
void  api_init(void);
void *api(const char *name);               /* NULL = absent (= report data) */
void  api_report(void);

/* ---------------- shared state UI <-> worker -------------------------------- */
extern volatile LONG g_probe_state;        /* 0 idle 1 running 2 done 3 cancelled
                                            * 4 targets-picker 5 capture (M3) */
extern volatile LONG g_probe_step, g_probe_total;
/* RA per-byte progress (capture lane only, 0..1000 per-mille; 0 = not yet
 * reported, UI falls back to file-count math). Raw single-value writes ->
 * no torn reads across the GUI/worker boundary. */
extern volatile LONG g_probe_sperm;        /* session bytes done (incl. verify pass) */
extern volatile LONG g_probe_fperm;        /* current file bytes done               */
extern volatile DWORD g_cap_start_tick;    /* capture-lane entry tick (ETA source)  */
extern volatile LONG g_cancel;
extern volatile LONG g_cap_abort;          /* M3: in-app CANCEL during capture
                                            * (aborts the run, NOT the process) */
extern CRITICAL_SECTION g_ui_lock;
void ui_status(const char *s);             /* multi-line allowed (\\n) */
void ui_result(const char *s);
void ui_snapshot(char *status, int cstat, char *result, int cres,
                 int *state, int *step, int *total);

/* ---------------- M3 picker model (PURE: no Win32 calls, no globals) ---------
 * The tap grid, toggle/subsumption semantics, tail-range math and the state
 * machine live HERE so probe.c, main.cpp and tools/host_test.c compile the
 * exact same code (house rule: model math unit-testable on the host).
 * Geometry is on the 768x1024 surface, y measured FROM THE TILE TOP (the tile
 * rect origin varies with the HMI variant; main.cpp supplies it). Source:
 * docs/m3_ui_design_20261226.md + binding 2026-12-26 amendments. */
/* QZ AMENDMENT (field-driven, capture sensusprobe-QY): with 5 rows the 4-row
 * scroll window made row 5 invisible and left the ^/v arrows as silent dead
 * taps (5 logged taps on DOWN, zero state change). The window now shows ALL
 * rows (list raised, arrows gone): buttons end 506+72=578, inside BOTH tile
 * heights (newHmi 590 / oldHmi 587). scroll_clamp stays (pure, tested) and
 * is a constant 0 while VISIBLE >= ROWS. */
#define SPUI_ROWS      5
#define SPUI_VISIBLE   SPUI_ROWS                      /* all rows visible      */
/* RA ERGO (field, QZ run): with ROW_H 54 the button band sat at screen
 * 840..912 - where this touchscreen demonstrably under-reports (all 12 QY
 * taps that hit anything were y <= 822; the QZ START only responded on its
 * very top edge - digitizer Y compresses ~3% near the bottom edge). Rows
 * 54->44 and gap 12->8 lift START/CANCEL into the PROVEN band (oldHmi
 * 786..876 / newHmi 770..860) and BTN_H 72->90 buys back the target area
 * lost to the same compression. Header band (0..144) stays reserved -
 * shell-crop risk not worth it; numbers re-checkable against the QZ run's
 * 'tap ignored' INPUT lines once the stick is home. */
#define SPUI_ROW_H     44                             /* row pitch, px         */
#define SPUI_LIST_TOP  224                            /* first row top, from tile top */
#define SPUI_BTN_Y     (SPUI_LIST_TOP + SPUI_VISIBLE * SPUI_ROW_H + 8)
#define SPUI_BTN_H     90
#define SPUI_TEXTW     96                             /* paint row text width  */
#define SPUI_HIT_X0    24
#define SPUI_HIT_X1    744

/* picker row order per the amendment (all default-checked when deliverable) */
#define SP_ROW_NOR     0                              /* DRF1 -> nor-full.bin      */
#define SP_ROW_EMMC    1                              /* DSK0 -> emmc-NNN.bin      */
#define SP_ROW_TAIL    2                              /* SWDL tail (subset of row1) */
#define SP_ROW_KEYS    3                              /* nor.c key walk -> sensusprobe */
#define SP_ROW_FORE    4                              /* forensics -> sensusprobe  */
#define SP_ROW_B(i)    (1 << (i))
#define SP_ROW_RAWMASK (SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_TAIL))

/* spui_hit() results (QZ: UP/DOWN scroll codes deleted with the arrows) */
#define SPUI_H_NONE    0
#define SPUI_H_ROW     1
#define SPUI_H_START   4
#define SPUI_H_CANCEL  5
/* RC ERGO (RB field): ONE control per screen. The picker shows ONLY START;
 * once START is accepted the running view shows ONLY a wide CANCEL (its own
 * hit zone, spui_hit 'running'). The RB run proved the complaint was NOT the
 * hit area (taps 778..833 all registered) but the missing feedback - and a
 * picker CANCEL that only ever aborted something that had not started. The
 * wide band doubles the proven target; accidental START needs two taps on two
 * screens now, which is the honest confirmation step. */
#define SPUI_B_ONE_X0  192
#define SPUI_B_ONE_X1  744

/* cfg cap= modes (store.c parses, probe.c drives) */
#define SPUI_CAP_OFF   0                              /* probe-only, today's flow  */
#define SPUI_CAP_AUTO  1                              /* all rows, no picker wait  */
#define SPUI_CAP_PICK  2                              /* default: show picker      */

/* machine states beyond the legacy 0..3 (g_probe_state values) */
#define SP_ST_TARGETS  4
#define SP_ST_CAPTURE  5

/* raw-capture engine choice after subsumption */
#define SPUI_PLAN_NONE  0
#define SPUI_PLAN_CAP32 1                             /* sls13n closed set         */
#define SPUI_PLAN_TAIL  2                             /* sensusprobe custom range  */

/* spui_state_next events */
#define SPUI_EV_SCAN_DONE 0
#define SPUI_EV_START     1
#define SPUI_EV_CANCEL    2
#define SPUI_EV_CAP_DONE  3

#define SPTAIL_START_LBA 10747904ul                   /* handoff_32_constants E6: MBR hole[1] */
#define SPUI_CHUNK       0x40000ul                    /* 256 KiB, cap32/exporter chunking */

static int spui_scroll_clamp(int scroll, int nrows)
{
    int max = nrows - SPUI_VISIBLE;
    if (max < 0) max = 0;
    if (scroll < 0) return 0;
    if (scroll > max) return max;
    return scroll;
}

/* tap -> what. row_out receives the ABSOLUTE row index (scroll applied) for
 * SPUI_H_ROW, else -1. tile_top = tile rect top on the surface (paint coords).
 * running=0 (picker): the button band is START; running=1 (capture/harvest in
 * progress): the same band is the wide CANCEL (RC one-control-per-screen). */
static int spui_hit(int x, int y, int scroll, int tile_top, int running,
                    int *row_out)
{
    int sy;
    if (row_out) *row_out = -1;
    if (x < SPUI_HIT_X0 || x > SPUI_HIT_X1) return SPUI_H_NONE;
    sy = y - tile_top;
    if (sy >= SPUI_LIST_TOP && sy < SPUI_LIST_TOP + SPUI_VISIBLE * SPUI_ROW_H) {
        if (row_out)
            *row_out = spui_scroll_clamp(scroll, SPUI_ROWS)
                     + (sy - SPUI_LIST_TOP) / SPUI_ROW_H;
        return SPUI_H_ROW;
    }
    if (sy >= SPUI_BTN_Y && sy < SPUI_BTN_Y + SPUI_BTN_H) {
        if (x >= SPUI_B_ONE_X0 && x <= SPUI_B_ONE_X1)
            return running ? SPUI_H_CANCEL : SPUI_H_START;
    }
    return SPUI_H_NONE;
}

static int spui_toggle(int mask, int row)
{
    if (row < 0 || row >= SPUI_ROWS) return mask;
    return mask ^ SP_ROW_B(row);
}

/* Amendment (binding): the SWDL tail row is byte-subsumed by the full eMMC
 * row. When both are checked, capture eMMC only - row 3 visibly un-checks at
 * START (probe.c writes the corrected mask back before any IO). */
static int spui_subsume(int mask)
{
    if ((mask & SP_ROW_B(SP_ROW_EMMC)) && (mask & SP_ROW_B(SP_ROW_TAIL)))
        mask &= ~SP_ROW_B(SP_ROW_TAIL);
    return mask;
}

static int spui_plan(int mask)
{
    mask = spui_subsume(mask);
    if (mask & (SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_EMMC))) return SPUI_PLAN_CAP32;
    if (mask & SP_ROW_B(SP_ROW_TAIL)) return SPUI_PLAN_TAIL;
    return SPUI_PLAN_NONE;
}

/* INTEGRITY RULE (amendment): capture.txt (the sls13n completeness marker) is
 * written ONLY by a cap32_run over checked NOR/eMMC rows that ends complete
 * (cap32_run returns 1 iff every listed file re-verified from media). A
 * tail-only selection is a sensusprobe-profile custom range and must NEVER
 * produce capture.txt - hence 0 here. Never a partial picture. */
static int spui_emits_catalog(int mask)
{
    return spui_plan(mask) == SPUI_PLAN_CAP32;
}

/* SWDL tail custom range: [SPTAIL_START_LBA, total_sectors) on DSK0.
 * 3.2: 10747904..13434880 = 1312 MiB. Smaller device = refuse (0). */
static int spui_tail_range(unsigned long total_sectors, unsigned long bps,
                           unsigned long long *start_byte, unsigned long long *bytes)
{
    if (!bps) bps = 512;
    if (total_sectors <= SPTAIL_START_LBA) return 0;
    if (start_byte) *start_byte = (unsigned long long)SPTAIL_START_LBA * bps;
    if (bytes)      *bytes      = (unsigned long long)(total_sectors - SPTAIL_START_LBA) * bps;
    return 1;
}
static unsigned spui_chunk_count(unsigned long long bytes, unsigned long chunk)
{
    if (!chunk) return 0;
    return (unsigned)((bytes + chunk - 1) / chunk);
}

/* RA progress math (pure, host-locked). permille: 0..1000, total 0 -> 0. */
static int spui_permille(unsigned long long done, unsigned long long total)
{
    if (!total) return 0;
    if (done >= total) return 1000;
    return (int)((done * 1000ull) / total);
}
/* ETA minutes from the session rate so far: -1 = not computable yet,
 * 999 = beyond display range (shown as ">16 h"). Raw rate, no smoothing -
 * honest on this bus (sleep/resume changes speed mid-run; the number just
 * follows reality). */
static int spui_eta_minutes(unsigned long long done, unsigned long long total,
                            unsigned long elapsed_s)
{
    unsigned long long est;
    if (!done || !total || done >= total) return -1;
    est = ((unsigned long long)elapsed_s * (total - done) + done - 1) / done; /* ceil s */
    est = (est + 59) / 60;
    return est > 999ull ? 999 : (int)est;
}

/* Free-space gate at START (spec D: total + 2 MiB - the same margin
 * cap32_space_ok re-checks): raw rows walk in draw order, a row whose
 * cumulative footprint no longer fits is dropped (visible '!space').
 * Export-lane rows (keys/forensics) are never space-trimmed. */
static int spui_space_trim(const unsigned long long row_bytes[SPUI_ROWS],
                           int mask, unsigned long long free_bytes, int *dropped)
{
    const unsigned long long margin = 0x200000ull;    /* CAP32_FREE_MARGIN */
    static const int order[3] = { SP_ROW_NOR, SP_ROW_EMMC, SP_ROW_TAIL };
    unsigned long long used = 0;
    int keep = 0, i;
    if (dropped) *dropped = 0;
    for (i = 0; i < 3; i++) {
        int r = order[i];
        if (!(mask & SP_ROW_B(r))) continue;
        if (used + row_bytes[r] + margin <= free_bytes) {
            used += row_bytes[r];
            keep |= SP_ROW_B(r);
        } else if (dropped) {
            *dropped |= SP_ROW_B(r);
        }
    }
    return (mask & ~SP_ROW_RAWMASK) | keep;
}

/* pure machine transition (host-tested): st in {1,SP_ST_TARGETS,SP_ST_CAPTURE},
 * cap_mode SPUI_CAP_*, mask = current picker selection. */
static int spui_state_next(int st, int ev, int cap_mode, int mask)
{
    switch (ev) {
    case SPUI_EV_SCAN_DONE:
        if (st != 1) return st;
        if (cap_mode == SPUI_CAP_OFF) return 2;       /* today's flow: inline export */
        if (cap_mode == SPUI_CAP_AUTO) return SP_ST_CAPTURE;
        return SP_ST_TARGETS;
    case SPUI_EV_START:
        if (st != SP_ST_TARGETS) return st;
        if (spui_plan(mask) == SPUI_PLAN_NONE
            && !(mask & (SP_ROW_B(SP_ROW_KEYS) | SP_ROW_B(SP_ROW_FORE))))
            return SP_ST_TARGETS;                     /* nothing selected: stay */
        return SP_ST_CAPTURE;
    case SPUI_EV_CANCEL:
        if (st == 1 || st == SP_ST_TARGETS || st == SP_ST_CAPTURE) return 3;
        return st;
    case SPUI_EV_CAP_DONE:
        return (st == SP_ST_CAPTURE) ? 2 : st;
    default:
        return st;
    }
}

/* M3 glue: probe.c owns the picker model, main.cpp paints it and forwards
 * REMAPPED taps here. */
void probe_set_viewport(int tile_top, int tile_h);
void ui_on_tap(int x, int y);          /* corrected surface coords */
int  probe_picker_snapshot(char rows[SPUI_ROWS][SPUI_TEXTW], int *mask, int *scroll);

/* capture.c: the capture lane (export rows 4/5 via exporter, raw rows via
 * cap32_run / custom tail). Returns the export-lane result (1 = sensusprobe
 * folder fully exported), runs on the probe worker thread. */
int  sp_capture_run(int mask);

/* GL/EGL strings captured on the GUI thread before the worker starts */
void probe_set_gl(const char *gl[4], const char *egl[3]);

DWORD WINAPI probe_thread(LPVOID arg);

/* ---------------- paths ------------------------------------------------------ */
extern WCHAR g_app_dir[MAX_PATH];
extern WCHAR g_data_dir[MAX_PATH];         /* ...\data\ or \Temp\SensusProbe\ */
extern char  g_report_dir[MAX_PATH];

/* ---------------- steps ------------------------------------------------------ */
void step_apisurface(void);
void step_osinfo(void);
void step_volumes(void);
void step_blockdev(void);
void step_store_census(void);          /* store.c (UNICODE TU) */
void step_forensics(void);             /* forensics.c (QM log harvest) */
void store_state_finish(int ok);       /* store.c: post-export auto-ladder */
void store_ladder_summary(char *out, int n); /* one-line digest for tile UI */
void sp_cfg_load(void);                /* store.c: idempotent stick-cfg parse */
int  sp_cfg_grab_ids(void);            /* cfg grab_ids=1 */
const char *sp_cfg_grab_spec(void);    /* cfg grab=PATH[,PATH...] */
void step_flash(void);
void step_nor(void);                 /* nor.c: census NOR lanes (cfg nor=1) */
void step_nor_run(void);             /* nor.c: the lanes themselves (caller holds
                                      * consent: cfg nor=1 OR picker KEYS+START) */
int  sp_cfg_nor(void);               /* cfg nor=1 */
void sp_state_nor_begin(void);       /* store.c: pending "NorStep" (ring-blame
                                      * exempt) + state flush; nor.c entry */
void sp_state_nor_end(void);         /* back to pending "export" on clean exit */
int  sp_cfg_cap(void);               /* cfg cap=auto/off (M3, default pick) */
/* M3 capture lane helpers (store.c, additive; SG_REQ-only - the ONE sanctioned
 * raw read on a store handle, see store.c header / README handle-type ban): */
int  sp_dsk0_geometry(unsigned long *sectors32, unsigned long *bps); /* from live census */
HANDLE sp_sg_open(const char *norm); /* "DSK0" -> OpenStore handle (INVALID on fail) */
void sp_sg_close(HANDLE h);
int  sp_sg_read_range(void *ctx, int src, unsigned long long abs_byte,
                      void *dst, unsigned long n); /* Cap32ReadFn contract, eMMC src */
unsigned long sp_sg_bad_count(void); /* zero-filled sectors since open        */
void sp_sg_stats(unsigned long long *first_bad, DWORD *first_err,
                 unsigned long *ok4, unsigned long *ok1); /* QZ C telemetry    */
void sp_state_cap_begin(void);       /* pending "Cap32" (store-less) + flush  */
void sp_state_cap_end(void);         /* back to pending "export" on clean exit */
void step_registry(void);
void step_procs(void);
void step_modules(void);
void step_packages(void);
void step_graphics(void);
void step_psxgate(void);             /* psxgate.c: the PSXensus gate - RWX, code coherence,
                                      * VFP/NEON, clock, and USB MB/s (CDDA lane) */
int  export_to_usb(void);                  /* 1 exported ok; result text via ui_result */

/* USB findings from the volumes step */
extern int   g_usb_selftest_ok;            /* sticks that passed the 1 MiB write test */
extern WCHAR g_usb_root[8][MAX_PATH];      /* e.g. "\\UH10" (selftest-passing first) */
extern int   g_usb_root_count;

/* shared block-handle prober (blockdev.c, reused by flash.c) */
void probe_block_handle(HANDLE h, const char *tag);

/* small shared helpers */
int  ensure_dirw(const WCHAR *path);
int  fmt_utc_w(const SYSTEMTIME *st, char *out, int cch);
void fmt_filetime_str(const FILETIME *ft, char *out, int cch);

#ifdef __cplusplus
}
#endif
#endif /* SPROBE_SP_H */
