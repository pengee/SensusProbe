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
extern volatile LONG g_probe_state;        /* 0 idle 1 running 2 done 3 cancelled */
extern volatile LONG g_probe_step, g_probe_total;
extern volatile LONG g_cancel;
extern CRITICAL_SECTION g_ui_lock;
void ui_status(const char *s);             /* multi-line allowed (\\n) */
void ui_result(const char *s);
void ui_snapshot(char *status, int cstat, char *result, int cres,
                 int *state, int *step, int *total);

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
void step_nor(void);                 /* nor.c: QT NOR lanes (cfg nor=1) */
int  sp_cfg_nor(void);               /* cfg nor=1 */
void sp_state_nor_begin(void);       /* store.c: pending "NorStep" (ring-blame
                                      * exempt) + state flush; nor.c entry */
void sp_state_nor_end(void);         /* back to pending "export" on clean exit */
void step_registry(void);
void step_procs(void);
void step_modules(void);
void step_packages(void);
void step_graphics(void);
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
