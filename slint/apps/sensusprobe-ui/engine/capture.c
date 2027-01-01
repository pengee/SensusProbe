/* capture.c - M3 capture lane (picker START / cfg cap=auto). Runs on the
 * probe worker thread ONLY; one job at a time (cap32 doctrine, cap32-design 4).
 *
 * Lanes (docs/m3_ui_design_20261226.md + binding 2026-12-26 amendments):
 *  1. EXPORT lane (rows keys/forensics): the UNCHANGED exporter pass puts
 *     inventory + nor.c key-walk output + forensics into sensusprobe-<stamp>
 *     (manifest.json + DONE.txt as today). Never the sls13n folder.
 *  2. RAW lane (rows NOR / eMMC): cap32_run publishes the sls13n closed set
 *     (nor-full.bin, emmc-000..NNN, capture.txt LAST = the completeness
 *     marker). eMMC reads go through sp_sg_read_range - the SG_REQ pump,
 *     the ONE sanctioned raw read on a store handle (README handle-type ban;
 *     ReadFile/SetFilePointer here would be the QI/QK DISMOUNT reboot bug).
 *     Unreadable sectors (the vendor read-protect zone near LBA 0, proven by
 *     the community's full dump) are ZERO-FILLED and COUNTED, not fatal -
 *     capture.txt certifies the container, the log line certifies the holes
 *     (QZ doctrine; abort only on an unresponsive device or >1 GiB zeroed).
 *     NOR reads go through cap32_drf1_* (proven device-manager lane, same
 *     class nor.c walks with consent).
 *  3. TAIL-only (row 3 alone): NO cap32, NO capture.txt - a sensusprobe-
 *     profile custom range folder sensusprobe-tail-<stamp>\swdl-tail.bin
 *     + manifest.json, streamed via the same SG path in 256 KiB chunks with
 *     the .partial -> publish -> reopen-CRC protocol the exporter uses.
 *
 * INTEGRITY RULE: capture.txt appears ONLY as the last file of a cap32_run
 * that returned 1 (every record re-verified from media). A partial picture
 * never carries the marker (cap32 aborts before writing it, D8). A tail-only
 * run never produces one at all (spui_emits_catalog == 0).
 *
 * PENDING MARKER: sp_state_cap_begin/end wrap the raw run with the store-less
 * "Cap32" marker in SensusProbe-state.txt (nor.c NorStep doctrine; a death in
 * consented capture counts as a death but never learned-skips a census store).
 *
 * CANCEL: cap32 checks job.cancelled BETWEEN files (a started file always
 * completes and self-verifies). g_cancel = shell Suspend/exit, g_cap_abort =
 * in-app CANCEL button; both sweep any *.partial left in the session folder
 * (user-cancel cleanup per the amendment; cap32 itself already deletes the
 * in-flight temp when a write/read fails).
 */
#include "sp.h"
#include "cap32.h"
#include <stdlib.h>
#include <string.h>

/* E2 allowed-diff (UI byte cursor; engine_bridge.c reads under g_ui_lock,
 * no C path does). No 64-bit Interlocked exists on this coredll, so the
 * LONGLONG pair is lock-guarded; every writer here takes the lock too. */
volatile LONGLONG g_probe_sess_done = 0;
volatile LONGLONG g_probe_sess_total = 0;
volatile LONGLONG g_probe_nor_bytes = 0;    /* DRF1 oracle, stored pre-leg  */
extern CRITICAL_SECTION g_ui_lock;

typedef struct {
    void   *drf;                 /* cap32_drf1 lane handle (NOR row)      */
    HANDLE  store;               /* sp_sg lane handle (eMMC row)          */
    char    vol_id[80];          /* stick identity captured at start      */
    int     nor_sel;             /* progress-map inputs                   */
    int     nparts;
    /* RA byte-progress status context (worker thread only) */
    int     step, total;         /* current file index / file count       */
    char    what[48];            /* current file label (from cap_progress)*/
    unsigned long long pos_last; /* last chunk 'done' reported (rate text)*/
} CapCtx;

/* ---------------- Cap32Job callbacks ---------------------------------------- */

static int cap_read(void *ctx, int src, unsigned long long abs_byte,
                    void *dst, unsigned long n)
{
    CapCtx *c = (CapCtx *)ctx;
    if (src == CAP32_SRC_NOR) return cap32_drf1_read(c->drf, abs_byte, dst, n);
    return sp_sg_read_range(c->store, src, abs_byte, dst, n);
}

static int cap_vol_ok(void *ctx)
{
    CapCtx *c = (CapCtx *)ctx;
    char cur[80];
    if (!cap32_glue_vol_id(g_usb_root[0], cur, (int)sizeof(cur))) return 0;
    return strcmp(cur, c->vol_id) == 0;
}

static int cap_cancelled(void *ctx)
{
    (void)ctx;
    return InterlockedCompareExchange(&g_cancel, 0, 0) != 0
        || InterlockedCompareExchange(&g_cap_abort, 0, 0) != 0;
}

/* progress(step,total) -> "capturing 3/27: emmc-002.bin" (file counts +
 * current leaf per the design). Step layout is cap32_run's own:
 * [nor] parts* [sidecar OFF] verify catalog. */
static void cap_progress(void *ctx, int step, int total)
{
    CapCtx *c = (CapCtx *)ctx;
    char msg[96], nb[12];
    int s = step, pfx = c->nor_sel ? 1 : 0;

    InterlockedExchange(&g_probe_step, step);
    InterlockedExchange(&g_probe_total, total);
    lstrcpynA(msg, "capturing ", (int)sizeof(msg));
    u32s((unsigned)step, nb);          catA(msg, (int)sizeof(msg), nb);
    catA(msg, (int)sizeof(msg), "/");  u32s((unsigned)total, nb);
    catA(msg, (int)sizeof(msg), nb);
    if (c->nor_sel && s == 1)
        catA(msg, (int)sizeof(msg), ": nor-full.bin");
    else {
        s -= pfx;
        if (s <= c->nparts) {
            char d3[4];
            int idx = s - 1;                     /* parts are emmc-000..NNN-1 */
            catA(msg, (int)sizeof(msg), ": emmc-");
            d3[0] = (char)('0' + (idx / 100) % 10);
            d3[1] = (char)('0' + (idx / 10) % 10);
            d3[2] = (char)('0' + idx % 10);
            d3[3] = 0;
            catA(msg, (int)sizeof(msg), d3);
            catA(msg, (int)sizeof(msg), ".bin");
        } else if (s == c->nparts + 1)
            catA(msg, (int)sizeof(msg), ": verify pass");
        else
            catA(msg, (int)sizeof(msg), ": capture.txt");
    }
    /* RA: keep step/label for the byte-level line (cap_file_progress) */
    c->step = step; c->total = total; c->pos_last = 0;
    lstrcpynA(c->what, msg + strlen("capturing "), (int)sizeof(c->what));
    ui_status(msg);
}

/* RA: byte-level progress -> permilles (every chunk) + human status line
 * (~every 16 MiB, plus on finish). sess_* already include the verify pass. */
static void cap_file_progress(void *ctx, unsigned long long done,
                              unsigned long long stot,
                              unsigned long long sd, unsigned long long sstot)
{
    CapCtx *c = (CapCtx *)ctx;
    int sp = spui_permille(sd, sstot), fp = spui_permille(done, stot);
    unsigned long elapsed_s;
    int eta, repaint;

    InterlockedExchange(&g_probe_sperm, sp);
    InterlockedExchange(&g_probe_fperm, fp);
    EnterCriticalSection(&g_ui_lock);                 /* E2 diff: cursor */
    g_probe_sess_done = (LONGLONG)sd;
    g_probe_sess_total = (LONGLONG)sstot;
    LeaveCriticalSection(&g_ui_lock);

    repaint = (done == stot)
           || ((done >> 24) != (unsigned long long)(c->pos_last >> 24)); /* per 16 MiB */
    c->pos_last = done;
    if (!repaint) return;

    elapsed_s = (unsigned long)((DWORD)(GetTickCount() - g_cap_start_tick) / 1000u);
    eta = spui_eta_minutes(sd, sstot, elapsed_s);
    {
        char m[128], nb[12];
        /* RD (QC): two hard lines - "capturing 12/27: emmc-011.bin 43%" /
         * "session 38%  ETA ~31 min". PaintStatus truncates lines at 42
         * chars, so the single-line form silently ate the ETA. */
        lstrcpynA(m, "capturing ", (int)sizeof(m));
        catA(m, (int)sizeof(m), c->what);                    /* "12/27: emmc-011.bin" */
        catA(m, (int)sizeof(m), " ");
        u32s((unsigned)(fp / 10), nb);      catA(m, (int)sizeof(m), nb);
        catA(m, (int)sizeof(m), "%\nsession ");
        u32s((unsigned)(sp / 10), nb);      catA(m, (int)sizeof(m), nb);
        catA(m, (int)sizeof(m), "%");
        if (eta < 0)
            catA(m, (int)sizeof(m), "  ETA ...");
        else if (eta >= 999)
            catA(m, (int)sizeof(m), "  ETA >16h");
        else {
            catA(m, (int)sizeof(m), "  ETA ~");
            u32s((unsigned)eta, nb);        catA(m, (int)sizeof(m), nb);
            catA(m, (int)sizeof(m), " min");
        }
        ui_status(m);
    }
}

/* ---------------- helpers --------------------------------------------------- */

static void stamp_compact(WCHAR *out, int cch)
{   /* "YYYYMMDD-HHMMSS" (UTC) - same shape exporter.c folders use */
    SYSTEMTIME st;
    char ts[24];
    int i;
    GetSystemTime(&st);
    fmt_utc_w(&st, ts, (int)sizeof(ts));
    for (i = 0; i < 4; i++)  out[i] = (WCHAR)ts[i];
    out[4] = (WCHAR)ts[5]; out[5] = (WCHAR)ts[6];
    out[6] = (WCHAR)ts[8]; out[7] = (WCHAR)ts[9];
    out[8] = L'-';
    out[9] = (WCHAR)ts[11]; out[10] = (WCHAR)ts[12];
    out[11] = (WCHAR)ts[14]; out[12] = (WCHAR)ts[15];
    out[13] = (WCHAR)ts[17]; out[14] = (WCHAR)ts[18];
    out[15] = 0;
    (void)cch;
}

/* user/shell cancel cleanup: remove any *.partial left in an aborted session
 * (filesystem handle on the stick - the store-handle ban does not apply). */
static void sweep_partials(const WCHAR *dir)
{
    WCHAR pat[2 * MAX_PATH], fp[3 * MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;

    if (!dir || !dir[0]) return;
    lstrcpynW(pat, dir, 2 * MAX_PATH);
    wcatW(pat, 2 * MAX_PATH, L"\\*.partial");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        lstrcpynW(fp, dir, 3 * MAX_PATH);
        wcatW(fp, 3 * MAX_PATH, L"\\");
        wcatW(fp, 3 * MAX_PATH, fd.cFileName);
        if (DeleteFileW(fp)) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (n) {
        char m[48], nb[12];
        lstrcpynA(m, "capture: cleaned ", (int)sizeof(m));
        u32s((unsigned)n, nb);           catA(m, (int)sizeof(m), nb);
        catA(m, (int)sizeof(m), " aborted temp(s)");
        log_msg(m);
    }
}

/* ---------------- TAIL-only custom range (sensusprobe profile) --------------
 * .partial -> stream 256 KiB SG chunks (running CRC) -> FlushFileBuffers ->
 * size check -> publish rename -> reopen + CRC re-verify: the exporter
 * publish path applied to a device range, arbitrary leaf name allowed (the
 * cap32 managed-vocabulary gate protects the CLOSED sls13n set and must not
 * be bent for our own profile). manifest.json then carries {name,bytes,crc32}
 * in the exporter's exact schema. NO capture.txt anywhere. */
static int tail_publish_stream(const WCHAR *dir, const WCHAR *leafw, HANDLE store,
                               unsigned long long start_byte,
                               unsigned long long size, unsigned long *crc_out,
                               CapCtx *c, unsigned long long sess_base,
                               unsigned long long sess_total)
{
    WCHAR wfin[3 * MAX_PATH], wtmp[3 * MAX_PATH];
    unsigned char *buf;
    HANDLE h;
    unsigned long long left, off = 0;
    unsigned long crc = 0, wr, chunks, done = 0;
    int ok = 0;

    lstrcpynW(wfin, dir, 3 * MAX_PATH);
    wcatW(wfin, 3 * MAX_PATH, L"\\");
    wcatW(wfin, 3 * MAX_PATH, leafw);
    lstrcpynW(wtmp, wfin, 3 * MAX_PATH);
    wcatW(wtmp, 3 * MAX_PATH, L".partial");

    if (GetFileAttributesW(wfin) != INVALID_FILE_ATTRIBUTES) {
        log_msg("capture: tail target exists - refusing to replace");
        return 0;
    }
    buf = (unsigned char *)malloc(SPUI_CHUNK);
    if (!buf) { log_msg("capture: tail alloc failed"); return 0; }
    h = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        char m[64], nb[12];
        lstrcpynA(m, "capture: tail temp create failed err=", (int)sizeof(m));
        u32s((unsigned)GetLastError(), nb); catA(m, (int)sizeof(m), nb);
        log_msg(m); free(buf); return 0;
    }

    chunks = spui_chunk_count(size, SPUI_CHUNK);
    InterlockedExchange(&g_probe_total, (LONG)chunks);
    /* RC: the tail leg drives the SAME per-milles as the cap32 lanes - write
     * pass covers [sess_base, +size), the reopen verify pass [+size, +2*size)
     * of the session span, so file+session bars and ETA move through the
     * whole tail too (RB field: they sat frozen while the tail ran). */
    if (c) {
        lstrcpynA(c->what, "swdl-tail.bin", (int)sizeof(c->what));
        c->pos_last = 0;
        cap_file_progress(c, 0, size, sess_base, sess_total);
    }
    for (left = size; left; ) {
        unsigned long n = (left > SPUI_CHUNK) ? SPUI_CHUNK : (unsigned long)left;
        if (cap_cancelled(NULL)) {
            log_msg("capture: tail cancelled");
            break;
        }
        if (!sp_sg_read_range(store, CAP32_SRC_EMMC, start_byte + off, buf, n)) {
            log_msg("capture: tail SG read failed (device fault)");
            break;
        }
        if (!WriteFile(h, buf, n, &wr, NULL) || wr != n) {
            log_msg("capture: tail stick write failed");
            break;
        }
        crc = crc32_update(crc, buf, n);
        off  += n;
        left -= n;
        done++;
        if (c) cap_file_progress(c, off, size, sess_base + off, sess_total);
        else if ((done & 0xFF) == 0) {
            char m[64], nb[12];
            lstrcpynA(m, "tail: ", (int)sizeof(m));
            u32s(done, nb);             catA(m, (int)sizeof(m), nb);
            catA(m, (int)sizeof(m), "/"); u32s(chunks, nb);
            catA(m, (int)sizeof(m), nb);
            catA(m, (int)sizeof(m), " chunks");
            ui_status(m);
        }
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    if (left) goto fail;

    {   /* size check via GetFileSize (catalog-scale sizes only, <4 GiB) */
        DWORD hi = 0, lo;
        int s_ok = 0;
        HANDLE hv = CreateFileW(wtmp, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hv != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            lo = GetFileSize(hv, &hi);
            s_ok = !(lo == INVALID_FILE_SIZE && GetLastError() != 0)
                && hi == 0 && (unsigned long long)lo == size;
            CloseHandle(hv);
        }
        if (!s_ok) { log_msg("capture: tail temp size mismatch"); goto fail; }
    }
    if (!MoveFileW(wtmp, wfin)) {
        char m[64], nb[12];
        lstrcpynA(m, "capture: tail publish rename failed err=", (int)sizeof(m));
        u32s((unsigned)GetLastError(), nb); catA(m, (int)sizeof(m), nb);
        log_msg(m);
        goto fail;
    }
    {   /* reopen + CRC re-verify from media (exporter semantics) */
        HANDLE hv = CreateFileW(wfin, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        unsigned long crc2 = 0, rd;
        unsigned long long voff = 0;
        if (c) {
            lstrcpynA(c->what, "swdl-tail.bin verify", (int)sizeof(c->what));
            c->pos_last = 0;
        }
        if (hv == INVALID_HANDLE_VALUE) goto fail;
        while (ReadFile(hv, buf, SPUI_CHUNK, &rd, NULL) && rd) {
            crc2 = crc32_update(crc2, buf, rd);
            voff += rd;
            if (c) cap_file_progress(c, voff, size,
                                     sess_base + size + voff, sess_total);
        }
        CloseHandle(hv);
        if (crc2 != crc) { log_msg("capture: tail re-verify MISMATCH"); goto fail; }
    }
    free(buf);
    if (crc_out) *crc_out = crc;
    return 1;

fail:
    DeleteFileW(wtmp);
    free(buf);
    return 0;
}

static int tail_manifest(const WCHAR *dir, const char *leaf,
                         unsigned long bytes, unsigned long crc)
{
    WCHAR wtmp[3 * MAX_PATH], wfin[3 * MAX_PATH];
    Buf m;
    HANDLE h;
    DWORD wr;
    int ok = 0;

    buf_init(&m);
    buf_s(&m, "{\"schema\":1,\"files\":[{\"name\":\"");
    buf_esc(&m, leaf);
    buf_s(&m, "\",\"bytes\":");
    buf_u(&m, bytes);
    buf_s(&m, ",\"crc32\":\"");
    buf_x(&m, crc);                     /* exporter manifest grammar (0x%08x) */
    buf_s(&m, "\"}]}\n");
    if (!m.p) { buf_free(&m); return 0; }

    lstrcpynW(wfin, dir, 3 * MAX_PATH);
    wcatW(wfin, 3 * MAX_PATH, L"\\manifest.json");
    lstrcpynW(wtmp, wfin, 3 * MAX_PATH);
    wcatW(wtmp, 3 * MAX_PATH, L".partial");
    DeleteFileW(wtmp);                  /* our own temp name only */
    h = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        if (WriteFile(h, m.p, (DWORD)m.len, &wr, NULL) && wr == (DWORD)m.len) {
            FlushFileBuffers(h);
            ok = 1;
        }
        CloseHandle(h);
    }
    buf_free(&m);
    if (ok && !MoveFileW(wtmp, wfin)) ok = 0;
    if (!ok) DeleteFileW(wtmp);
    return ok;
}

static int capture_tail_custom(CapCtx *c, unsigned long long sess_base)
{
    WCHAR dir[3 * MAX_PATH];
    unsigned long secs = 0, bps = 0, crc = 0;
    unsigned long long sb = 0, nb = 0;
    HANDLE store;

    if (!sp_dsk0_geometry(&secs, &bps) || bps != 512) {
        ui_result("Tail capture refused: no DSK0 geometry from scan");
        log_msg("capture: tail refused - DSK0 geometry unavailable");
        return 0;
    }
    if (!spui_tail_range(secs, bps, &sb, &nb)) {
        ui_result("Tail capture refused: device smaller than SWDL region");
        log_msg("capture: tail refused - sectors below SWDL start LBA");
        return 0;
    }
    lstrcpynW(dir, g_usb_root[0], 3 * MAX_PATH);
    wcatW(dir, 3 * MAX_PATH, L"\\sensusprobe-tail-");
    {
        WCHAR st16[20];
        stamp_compact(st16, (int)sizeof(st16));
        wcatW(dir, 3 * MAX_PATH, st16);
    }
    if (!ensure_dirw(dir)) {
        ui_result("Tail capture failed: could not create folder on stick");
        log_msg("capture: tail mkdir failed");
        return 0;
    }
    store = sp_sg_open("DSK0");
    if (store == INVALID_HANDLE_VALUE) {
        ui_result("Tail capture refused: DSK0 SG lane unavailable");
        log_msg("capture: tail refused - sp_sg_open failed");
        return 0;
    }
    ui_status("tail: streaming SWDL range (SG_REQ chunks)...");
    {
        char m[160], num[12];
        lstrcpynA(m, "capture: tail range bytes=", (int)sizeof(m));
        u32s((unsigned)(nb & 0xFFFFFFFFu), num); catA(m, (int)sizeof(m), num);
        catA(m, (int)sizeof(m), " @");
        u32s((unsigned)(sb & 0xFFFFFFFFu), num); catA(m, (int)sizeof(m), num);
        log_msg(m);
    }
    if (!tail_publish_stream(dir, L"swdl-tail.bin", store, sb, nb, &crc,
                             c, sess_base, sess_base + 2ull * nb)) {
        sp_sg_close(store);
        ui_result("Tail capture FAILED (partial session left visibly incomplete)");
        return 0;
    }
    sp_sg_close(store);
    if (!tail_manifest(dir, "swdl-tail.bin", (unsigned long)nb, crc)) {
        ui_result("Tail wrote, but manifest.json FAILED");
        log_msg("capture: tail manifest failed");
        return 0;
    }
    {
        char dsta[2 * MAX_PATH], msg[2 * MAX_PATH + 96], num[12];
        w2u(dir, dsta, (int)sizeof(dsta));
        lstrcpynA(msg, "Tail OK: ", (int)sizeof(msg));
        catA(msg, (int)sizeof(msg), dsta);
        catA(msg, (int)sizeof(msg), "\\swdl-tail.bin (");
        { unsigned long mib = (unsigned long)(nb >> 20);
          u32s(mib, num); catA(msg, (int)sizeof(msg), num); }
        catA(msg, (int)sizeof(msg), " MiB, sensusprobe profile - no capture.txt)");
        ui_result(msg);
    }
    log_msg("capture: tail lane done");
    return 1;
}

/* ---------------- the lane (called by probe.c at START) --------------------- */

int sp_capture_run(int mask)
{
    int export_ret = 0, plan;
    CapCtx cx;

    memset(&cx, 0, sizeof(cx));
    cx.store = INVALID_HANDLE_VALUE;
    {
        char m[48], nb[12];
        lstrcpynA(m, "capture: start mask=0x", (int)sizeof(m));
        /* hex echo (no %x on CE): nibble loop */
        {
            static const char hx[] = "0123456789abcdef";
            int i;
            for (i = 3; i >= 0; i--) {
                char d[2]; d[0] = hx[(mask >> (i * 4)) & 0xF]; d[1] = 0;
                catA(m, (int)sizeof(m), d);
            }
        }
        (void)nb;
        log_msg(m);
    }

    if (g_usb_selftest_ok != 1) {
        ui_result(g_usb_selftest_ok == 0
                  ? "Capture refused: no writable USB stick"
                  : "Capture refused: multiple writable sticks");
        log_msg("capture: refused - stick selftest not exactly-one-passed");
        return 0;
    }

    /* ---- 1) export lane (rows keys/forensics): sensusprobe-<stamp> ---- */
    if (mask & (SP_ROW_B(SP_ROW_KEYS) | SP_ROW_B(SP_ROW_FORE))) {
        ui_status("exporting to USB...");
        log_msg("capture: export lane start");
        {   /* E2 allowed-diff: SEH neutralized (stage_lane.py), see PROVENANCE */
            export_ret = export_to_usb();
        }
        if (!export_ret)
            log_msg("capture: WARNING export lane incomplete");
    } else {
        ui_result("Export skipped (keys/forensics unchecked) - reports stay in the data dir");
        log_msg("capture: export lane skipped by picker");
    }

    /* ---- 2/3) raw lanes ---- */
    plan = spui_plan(mask);
    if (plan == SPUI_PLAN_NONE)
        return export_ret;
    if (InterlockedCompareExchange(&g_cancel, 0, 0))
        return export_ret;

    ui_status("capture: pre-flight...");
    if (!cap32_glue_vol_id(g_usb_root[0], cx.vol_id, (int)sizeof(cx.vol_id))) {
        ui_result("Capture refused: stick volume identity unreadable");
        log_msg("capture: refused - vol_id unreadable");
        return export_ret;
    }

    if (plan == SPUI_PLAN_TAIL) {
        /* RC: tail-only runs drive the same per-milles as cap32 - the ETA
         * clock starts here (no cap32 leg exists to start it). */
        InterlockedExchange(&g_probe_sperm, 0);
        InterlockedExchange(&g_probe_fperm, 0);
        g_cap_start_tick = GetTickCount();
        EnterCriticalSection(&g_ui_lock);              /* E2 diff: cursor */
        g_probe_sess_done = 0;
        g_probe_sess_total = 0;
        LeaveCriticalSection(&g_ui_lock);
        ui_status("capture: SWDL tail custom range...");
        (void)capture_tail_custom(&cx, 0ull);
        return export_ret;
    }

    /* ---- cap32 sls13n closed set ---- */
    {
        Cap32Job job;
        Cap32Geom g;
        Cap32Part probe_parts[CAP32_MAX_PARTS];
        SYSTEMTIME lt;
        int ok;

        memset(&job, 0, sizeof(job));
        job.targets = 0;
        if (mask & SP_ROW_B(SP_ROW_NOR))  job.targets |= CAP32_T_NOR;
        if (mask & SP_ROW_B(SP_ROW_EMMC)) job.targets |= CAP32_T_EMMC;

        if (job.targets & CAP32_T_EMMC) {
            unsigned long secs = 0, bps = 0;
            if (!sp_dsk0_geometry(&secs, &bps)) {
                ui_result("Capture refused: no DSK0 geometry from scan");
                log_msg("capture: refused - DSK0 geometry unavailable");
                return export_ret;
            }
            job.total_sectors    = secs;
            job.bytes_per_sector = bps;
            job.part_mib         = 0;              /* cap32 default 256 */
            g.total_sectors      = secs;
            g.bytes_per_sector   = bps ? bps : 512;
            g.part_mib           = job.part_mib ? job.part_mib : CAP32_PART_MIB_DEF;
            cx.nparts = cap32_plan_parts(&g, probe_parts, CAP32_MAX_PARTS);
            if (cx.nparts < 1) {
                ui_result("Capture refused: eMMC geometry rejected by planner");
                log_msg("capture: refused - cap32 planner rejected geometry");
                return export_ret;
            }
        }
        cx.nor_sel = (job.targets & CAP32_T_NOR) ? 1 : 0;

        /* RC: NOR+tail owes a tail leg AFTER cap32 - put its 2x bytes on the
         * session denominator NOW so the bar spans the whole run. Unknown
         * geometry (tail function would refuse anyway) degrades to 0 = old
         * behavior. */
        if ((mask & SP_ROW_B(SP_ROW_TAIL)) && !(mask & SP_ROW_B(SP_ROW_EMMC))) {
            unsigned long ts = 0, tb = 0;
            unsigned long long tsb = 0, tnb = 0;
            if (sp_dsk0_geometry(&ts, &tb)
                && spui_tail_range(ts, tb ? tb : 512, &tsb, &tnb))
                job.sess_extra = 2ull * tnb;
        }

        if (job.targets & CAP32_T_NOR) {
            cx.drf = cap32_drf1_open(NULL);        /* L"DRF1:" */
            if (!cx.drf) {
                ui_result("Capture refused: DRF1 open failed (see log)");
                log_msg("capture: refused - DRF1 open failed");
                return export_ret;
            }
            /* DEVICE oracle decides nor-full.bin size - 8 MiB (the 3.0 format
             * constant) would truncate: 3.2 keys live above that line */
            job.nor_bytes = cap32_drf1_size(cx.drf);
            EnterCriticalSection(&g_ui_lock);         /* E2 diff: nor size */
            g_probe_nor_bytes = (LONGLONG)job.nor_bytes;
            LeaveCriticalSection(&g_ui_lock);
            if (job.nor_bytes == 0 || job.nor_bytes > CAP32_NOR_MAX) {
                ui_result("Capture refused: DRF1 size unreadable");
                log_msg("capture: refused - DRF1 FILE_END size implausible");
                cap32_drf1_close(cx.drf); cx.drf = NULL;
                return export_ret;
            }
            if (job.nor_bytes != CAP32_NOR_BYTES_32)
                log_msg("capture: DRF1 size != field-proven 12582912 - publishing device-sized");
        }
        if (job.targets & CAP32_T_EMMC) {
            cx.store = sp_sg_open("DSK0");
            if (cx.store == INVALID_HANDLE_VALUE) {
                ui_result("Capture refused: DSK0 SG lane unavailable");
                log_msg("capture: refused - sp_sg_open(DSK0) failed");
                if (cx.drf) { cap32_drf1_close(cx.drf); cx.drf = NULL; }
                return export_ret;
            }
        }

        GetLocalTime(&lt);                          /* session name is LOCAL time */
        job.root        = g_usb_root[0];            /* no trailing '\\' (volumes.c) */
        job.stamp       = &lt;
        job.vol_id      = cx.vol_id;
        job.read_range  = cap_read;
        job.vol_ok      = cap_vol_ok;
        job.cancelled   = cap_cancelled;
        job.progress    = cap_progress;
        job.file_progress = cap_file_progress;      /* RA byte-level + ETA   */
        job.cb_ctx      = &cx;

        ui_status("capture: started (this takes a while)");
        /* RA progress baseline: reset per-milles, start the ETA clock */
        InterlockedExchange(&g_probe_sperm, 0);
        InterlockedExchange(&g_probe_fperm, 0);
        g_cap_start_tick = GetTickCount();
        EnterCriticalSection(&g_ui_lock);              /* E2 diff: cursor */
        g_probe_sess_done = 0;
        g_probe_sess_total = 0;
        LeaveCriticalSection(&g_ui_lock);
        sp_state_cap_begin();                       /* pending "Cap32" on the stick */
        {   /* E2 allowed-diff: SEH neutralized (stage_lane.py); a cap32 crash
             * now lands on the kit crash filter + host_fail, never a silent 0 */
            ok = cap32_run(&job);
        }
        sp_state_cap_end();                         /* clears only if still "Cap32" */

        if (cx.drf)   { cap32_drf1_close(cx.drf); cx.drf = NULL; }
        if (cx.store != INVALID_HANDLE_VALUE) { sp_sg_close(cx.store); cx.store = INVALID_HANDLE_VALUE; }

        {   unsigned long bad = sp_sg_bad_count();
            if (bad) {
                char m[160], nb[24];
                unsigned long long fb = ~0ull;
                DWORD fe = 0;
                unsigned long n4 = 0, n1 = 0;
                sp_sg_stats(&fb, &fe, &n4, &n1);
                lstrcpynA(m, "capture: eMMC zero-filled ", (int)sizeof(m));
                u32s(bad, nb);                 catA(m, (int)sizeof(m), nb);
                catA(m, (int)sizeof(m), " unreadable sectors (see docs/analysis_thirdparty_emmc_dump)");
                if (fb != ~0ull) {
                    static const char hx[] = "0123456789ABCDEF";
                    int i;
                    catA(m, (int)sizeof(m), ", first bad LBA=0x");
                    for (i = 7; i >= 0; i--) { char d[2];
                        d[0] = hx[((unsigned)(fb & 0xFFFFFFFFull) >> (i * 4)) & 0xF]; d[1] = 0;
                        catA(m, (int)sizeof(m), d); }
                    catA(m, (int)sizeof(m), " err=0x");
                    for (i = 7; i >= 0; i--) { char d[2];
                        d[0] = hx[(fe >> (i * 4)) & 0xF]; d[1] = 0;
                        catA(m, (int)sizeof(m), d); }
                }
                catA(m, (int)sizeof(m), ", tiers 4s=");
                u32s(n4, nb);                  catA(m, (int)sizeof(m), nb);
                catA(m, (int)sizeof(m), " 1s=");
                u32s(n1, nb);                  catA(m, (int)sizeof(m), nb);
                log_msg(m);
            }
        }

        if (ok) {
            char dsta[2 * MAX_PATH], msg[2 * MAX_PATH + 64], nb[12];
            w2u(job.session_dir, dsta, (int)sizeof(dsta));
            lstrcpynA(msg, "Capture OK: ", (int)sizeof(msg));
            catA(msg, (int)sizeof(msg), dsta);
            catA(msg, (int)sizeof(msg), " (");
            u32s(job.published, nb); catA(msg, (int)sizeof(msg), nb);
            catA(msg, (int)sizeof(msg), " files + capture.txt, verified)");
            ui_result(msg);
            InterlockedExchange(&g_probe_step, (LONG)job.published);
        } else {
            ui_result("Capture FAILED - session left visibly incomplete (see log)");
            if (job.err[0]) log_msg(job.err);
            if (cap_cancelled(&cx))
                sweep_partials(job.session_dir);    /* cancel cleanup (amendment) */
        }

        /* NOR+tail selection: the sls13n lane is done, the tail row still
         * owes its sensusprobe-profile folder (it is NEVER part of the
         * closed set). With eMMC selected the tail was subsumed upstream. */
        if ((mask & SP_ROW_B(SP_ROW_TAIL)) && !(mask & SP_ROW_B(SP_ROW_EMMC)))
            (void)capture_tail_custom(&cx, 2ull * job.nor_bytes);
    }
    return export_ret;
}
