/* cap32.c - M3 capture engine: sls13n "sensus-capture" format-parity export.
 *
 * Contract: docs/m3_format_parity_20261226.md. Layer 1 (everything below the
 * big banner) is the pure format core: no store-manager, DRF or OEM-DLL use,
 * only the plain Win32 file-API subset already proven by exporter.c, so it
 * builds and runs under tools/host_test.c (ASAN) as the real capture path.
 * Layer 2 (bottom) is the thin on-device glue: cap32_run sequences
 * NOR -> eMMC parts -> emmc.txt -> capture.txt through Layer 1; the only
 * device-specific hook is the job's read_range callback.
 *
 * Deviations from QX exporter.c are deliberate (D5/D6/D7/D8/D9/D11 of the
 * parity spec): LOCAL-time session name, fresh-dir-only retry -01..-99, no
 * DeleteFileW before rename (CREATE_NEW refuses instead of clobber), no
 * DONE.txt (the published capture.txt IS the marker), abort on first failure,
 * UPPERCASE 8-hex CRC. Chunking stays 256 KiB, CRC stays crc32_update.
 */
#include "sp.h"
#include "cap32.h"
#include <stdlib.h>
#include <string.h>

/* ==================== Layer 1: pure format core ============================ */

static int eq_str(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return !*a && !*b;
}

static int ends_with(const char *s, const char *suf)
{
    size_t ls = strlen(s), lf = strlen(suf);
    return ls >= lf && memcmp(s + ls - lf, suf, lf) == 0;
}

static void hex8u_buf(Buf *b, unsigned long v)
{
    static const char hx[] = "0123456789ABCDEF";   /* D11: UPPERCASE (buf_x is lower) */
    int i;
    for (i = 7; i >= 0; i--) buf_c(b, hx[(v >> (i * 4)) & 0xF]);
}

static char *put2(char *o, int v) { *o++ = (char)('0' + (v / 10) % 10); *o++ = (char)('0' + v % 10); return o; }
static char *put4(char *o, int v) { *o++ = (char)('0' + (v / 1000) % 10); *o++ = (char)('0' + (v / 100) % 10);
                                   *o++ = (char)('0' + (v / 10) % 10);  *o++ = (char)('0' + v % 10); return o; }

/* ---------------- leaf grammar (Catalog.h managedFile) ---------------- */

int cap32_leaf_ok(const char *leaf)
{
    int n = 0;
    if (!leaf) return 0;
    for (; leaf[n]; n++) {
        unsigned char c = (unsigned char)leaf[n];
        if (c < 0x21 || c > 0x7E) return 0;        /* no spaces, no control, ASCII only */
        if (n >= CAP32_MAX_LEAF) return 0;         /* 47 max */
    }
    return n >= 1;
}

int cap32_managed_ok(const char *leaf)
{
    char t[CAP32_MAX_LEAF + 8];
    int n;
    if (!cap32_leaf_ok(leaf)) return 0;
    lstrcpynA(t, leaf, (int)sizeof(t));
    n = (int)strlen(t);
    if (n >= 8 && ends_with(t, ".partial")) t[n - 8] = 0;   /* tolerated AS A NAME (temp) */
    if (eq_str(t, CAP32_CATALOG_NAME) || eq_str(t, CAP32_SIDECAR_NAME)
        || eq_str(t, CAP32_NOR_NAME))
        return 1;
    if (strlen(t) == 12 && memcmp(t, "emmc-", 5) == 0
        && t[5] >= '0' && t[5] <= '9' && t[6] >= '0' && t[6] <= '9' && t[7] >= '0' && t[7] <= '9'
        && memcmp(t + 8, ".bin", 5) == 0)
        return 1;
    return 0;
}

/* ---------------- session planner (D5: LOCAL time, fresh-only) ---------------- */

int cap32_session_name(const SYSTEMTIME *st, int attempt, char *out, int outcch)
{
    char nm[32];                                   /* "capture-" 8 + 14 + "-NN" 3 = 25 */
    char *p;
    if (!st || attempt < 0 || attempt > 99 || outcch < 26) return 0;
    lstrcpynA(nm, CAP32_SESSION_PFX, (int)sizeof(nm));
    p = nm + strlen(nm);
    p = put4(p, st->wYear); p = put2(p, st->wMonth); p = put2(p, st->wDay);
    *p++ = '-';
    p = put2(p, st->wHour); p = put2(p, st->wMinute); p = put2(p, st->wSecond);
    if (attempt) { *p++ = '-'; p = put2(p, attempt); }
    *p = 0;
    if ((int)strlen(nm) + 1 > outcch) return 0;
    lstrcpynA(out, nm, outcch);
    return 1;
}

int cap32_session_create(const WCHAR *root, const SYSTEMTIME *local,
                         WCHAR *out_dir, int cch_dir, int *attempt_out)
{
    int a;
    if (!root || !root[0] || !out_dir || cch_dir < 32) return 0;
    for (a = 0; a <= 99; a++) {                    /* max 100 tries, their bound */
        char na[32];
        WCHAR wna[32], full[2 * MAX_PATH];
        if (!cap32_session_name(local, a, na, (int)sizeof(na))) return 0;
        MultiByteToWideChar(CP_UTF8, 0, na, -1, wna, (int)(sizeof(wna) / sizeof(wna[0])));
        lstrcpynW(full, root, 2 * MAX_PATH);
        wcatW(full, 2 * MAX_PATH, L"\\");
        wcatW(full, 2 * MAX_PATH, wna);
        if (CreateDirectoryW(full, NULL)) {        /* must-be-new: success is the ONLY reuse */
            lstrcpynW(out_dir, full, cch_dir);
            if (attempt_out) *attempt_out = a;
            return 1;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) return 0;
        /* D6: NEVER delete / replace / write into an existing session dir */
    }
    return 0;
}

/* ---------------- part planner ---------------- */

int cap32_geom_ok(const Cap32Geom *g)
{
    if (!g) return 0;
    if (g->total_sectors == 0) return 0;
    if (g->bytes_per_sector != 512) return 0;      /* format hard-codes 512 (magic line) */
    if (g->part_mib < CAP32_PART_MIB_MIN || g->part_mib > CAP32_PART_MIB_MAX) return 0;
    /* keep part start sectors in the 32-bit space (SG_REQ semantics) */
    if ((unsigned long long)g->total_sectors > 0xFFFFFFFFull) return 0;
    return 1;
}

int cap32_plan_parts(const Cap32Geom *g, Cap32Part *out, int max_parts)
{
    unsigned long long total, part_bytes, n64, start;
    int i;
    if (!cap32_geom_ok(g) || !out || max_parts <= 0) return -1;
    total      = (unsigned long long)g->total_sectors * g->bytes_per_sector;
    part_bytes = (unsigned long long)g->part_mib << 20;
    n64        = (total + part_bytes - 1) / part_bytes;   /* byte-ceil */
    if (n64 > (unsigned long long)max_parts) return -1;
    if (n64 > CAP32_MAX_PARTS) return -1;          /* 63 recs - nor - sidecar */
    if ((total & (g->bytes_per_sector - 1)) != 0) return -1; /* sector-aligned coverage */
    for (i = 0; i < (int)n64; i++) {
        unsigned long long sz;
        char nb[8];
        start = (unsigned long long)i * part_bytes;
        sz    = total - start;
        if (sz > part_bytes) sz = part_bytes;
        if (sz > 0xFFFFFFFFul) return -1;          /* catalog %lu is 32-bit */
        lstrcpynA(out[i].leaf, "emmc-", (int)sizeof(out[i].leaf));
        {   /* fixed 3-digit index (D2 vocabulary) */
            char d3[4];
            d3[0] = (char)('0' + (i / 100) % 10);
            d3[1] = (char)('0' + (i / 10) % 10);
            d3[2] = (char)('0' + i % 10);
            d3[3] = 0;
            catA(out[i].leaf, (int)sizeof(out[i].leaf), d3);
        }
        catA(out[i].leaf, (int)sizeof(out[i].leaf), ".bin");
        out[i].start_byte   = start;
        out[i].bytes        = sz;
        out[i].start_sector = (unsigned long)(start / g->bytes_per_sector);
        out[i].sectors      = (unsigned long)(sz / g->bytes_per_sector);
        (void)nb;
    }
    return (int)n64;
    /* NOTE vs Ihu30Format.h::complete: theirs is MiB-ceil (sizeMiB=sectors/2048).
     * For whole-MiB devices (all real IHUs: 6608 / 6560 MiB) the two are
     * IDENTICAL. For a non-MiB sector count the MiB formula TRUNCATES <1 MiB;
     * we cover the full device instead - m3_parity_check demands
     * sum(parts) == sectors*512, which truncation can never satisfy. */
}

/* ---------------- capture.txt catalog ---------------- */

void cap32_cat_init(Cap32Cat *c)
{
    memset(c, 0, sizeof(*c));
    lstrcpynA(c->tag, CAP32_DEVICE_TAG, (int)sizeof(c->tag));
}

void cap32_cat_tag(Cap32Cat *c, const char *tag)
{
    int n = 0;
    if (!tag) return;
    for (; tag[n]; n++) {
        unsigned char ch = (unsigned char)tag[n];
        if (ch < 0x21 || ch > 0x7E) return;
        if (n >= 31) return;                       /* Catalog.h device[32] */
    }
    if (n < 1) return;
    lstrcpynA(c->tag, tag, (int)sizeof(c->tag));
}

int cap32_cat_add(Cap32Cat *c, const char *leaf, unsigned long crc, unsigned long bytes)
{
    int i;
    if (!c || c->n >= CAP32_MAX_RECS) return 0;
    if (!cap32_managed_ok(leaf)) return 0;         /* closed vocabulary + grammar */
    if (eq_str(leaf, CAP32_CATALOG_NAME)) return 0;/* never list itself (spec 2.1) */
    if (ends_with(leaf, ".partial")) return 0;     /* .partial leaf inside the catalog is rejected */
    if (bytes == 0) return 0;                      /* parser rejects zero-size */
    for (i = 0; i < c->n; i++)
        if (eq_str(c->rec[i].leaf, leaf)) return 0;
    lstrcpynA(c->rec[c->n].leaf, leaf, (int)sizeof(c->rec[c->n].leaf));
    c->rec[c->n].crc32 = crc;
    c->rec[c->n].bytes = bytes;
    c->n++;
    return 1;
}

int cap32_cat_render(const Cap32Cat *c, Buf *out)
{
    Buf t;
    int i, ok = 0;
    if (!c || !c->n || !out) return 0;
    buf_init(&t);
    buf_s(&t, CAP32_CAT_HEAD);
    buf_s(&t, c->tag[0] ? c->tag : CAP32_DEVICE_TAG);
    buf_s(&t, "\r\n");
    for (i = 0; i < c->n && !t.oom; i++) {
        char sz[12];
        hex8u_buf(&t, c->rec[i].crc32);
        buf_c(&t, ' ');
        u32s(c->rec[i].bytes, sz);                 /* unpadded decimal (%lu) */
        buf_s(&t, sz);
        buf_c(&t, ' ');
        buf_s(&t, c->rec[i].leaf);
        buf_s(&t, "\r\n");
    }
    if (t.p && !t.oom && t.len > 0 && t.len < CAP32_CATALOG_MAX) {
        buf_n(out, t.p, (int)t.len);
        ok = out->p && !out->oom;
    }
    buf_free(&t);
    return ok;
}

/* ---------------- emmc.txt sidecar - DERIVED-UNV (spec 2.4, 8.1, 8.4) -------
 * UNVERIFIED: sensus-dump/restore.py is not on disk and sls13n/sensus-dump is
 * private, so NO field semantics here is confirmed. Shape from compiled format
 * strings in CaptureWorker.exe [BIN]:
 *   "SENSUS-EMMC-1 %s %lu 512 %lu %08lX" - 2nd field: CANDIDATE partMiB;
 *       trailing %08lX: CANDIDATE MBR CRC32 (their open question 8.4).
 *   "Format=%s files=%lu sectors=%lu"    - mode line ("parts"), our best fit.
 *   "%lu %lu %lu %08lX"                  - per-part firstLBA sectors bytes crc.
 *   identity line placement UNKNOWN; appended last.
 * NEVER ship this body in a release until one real 3.0 capture.txt+emmc.txt
 * pair confirms it (spec: "Do not guess-copy the sidecar"). Hence the
 * job.emit_sidecar gate, DEFAULT OFF. The set stays valid without it (it is
 * only listed when emitted); everything is regenerable from geometry+CRCs. */
int cap32_sidecar_render(const Cap32Geom *g, const Cap32Part *parts, int nparts,
                         const unsigned long *part_crc, unsigned long mbr_crc,
                         Buf *out)
{
    Buf t;
    int i, ok = 0;
    char nb[12];
    if (!cap32_geom_ok(g) || !parts || nparts < 1 || nparts > CAP32_MAX_PARTS
        || !part_crc || !out)
        return 0;
    buf_init(&t);
    buf_s(&t, CAP32_SIDECAR_HEAD);                 /* DERIVED-UNV semantics (see banner) */
    buf_s(&t, CAP32_DEVICE_TAG);
    buf_c(&t, ' ');
    buf_u(&t, (unsigned)g->part_mib);              /* CANDIDATE field (open question 8.4) */
    buf_s(&t, " 512 ");
    buf_u(&t, (unsigned)g->total_sectors);
    buf_c(&t, ' ');
    hex8u_buf(&t, mbr_crc);                        /* CANDIDATE MBR CRC32 */
    buf_s(&t, "\r\n");
    buf_s(&t, "Format=parts files=");
    buf_u(&t, (unsigned)nparts);
    buf_s(&t, " sectors=");
    buf_u(&t, (unsigned)g->total_sectors);
    buf_s(&t, "\r\n");
    for (i = 0; i < nparts && !t.oom; i++) {
        buf_u(&t, (unsigned)parts[i].start_sector);
        buf_c(&t, ' ');
        buf_u(&t, (unsigned)parts[i].sectors);
        buf_c(&t, ' ');
        u32s((unsigned long)parts[i].bytes, nb);
        buf_s(&t, nb);
        buf_c(&t, ' ');
        hex8u_buf(&t, part_crc[i]);
        buf_s(&t, "\r\n");
    }
    buf_s(&t, CAP32_IDY_TAG " DSK0: ");            /* [BIN] identity line, placement UNVERIFIED */
    buf_u(&t, (unsigned)g->total_sectors);
    buf_s(&t, " x 512 bytes, MBR CRC32 ");
    hex8u_buf(&t, mbr_crc);
    buf_s(&t, "\r\n");
    if (t.p && !t.oom && t.len > 0 && t.len < CAP32_CATALOG_MAX) {
        buf_n(out, t.p, (int)t.len);
        ok = out->p && !out->oom;
    }
    buf_free(&t);
    return ok;
}

/* ---------------- publish state machine (D6/D8: fresh-only, abort-first) ---- */

static void path_join(WCHAR *dst, int cch, const WCHAR *dir, const char *leafA)
{
    WCHAR wl[CAP32_MAX_LEAF + 8];
    lstrcpynW(dst, dir, cch);
    wcatW(dst, cch, L"\\");
    MultiByteToWideChar(CP_UTF8, 0, leafA, -1, wl, (int)(sizeof(wl) / sizeof(wl[0])));
    wcatW(dst, cch, wl);
}

/* read a whole file from media, CRC it, optionally capture the first <=512 B */
static int crc_file(const WCHAR *path, unsigned long *crc_out,
                    unsigned long long *size_out,
                    unsigned char *head_out, unsigned long *head_len_out)
{
    HANDLE h;
    BYTE *buf;
    unsigned long crc = 0, rd;
    unsigned long long total = 0, hlen = 0;
    if (head_out && head_len_out) *head_len_out = 0;
    buf = (BYTE *)malloc(CAP32_CHUNK);
    if (!buf) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(buf); return 0; }
    for (;;) {
        if (!ReadFile(h, buf, CAP32_CHUNK, &rd, NULL) || rd == 0) break;
        crc = crc32_update(crc, buf, rd);
        total += rd;
        if (head_out && hlen < 512) {
            unsigned long take = rd;
            if (hlen + take > 512) take = 512 - (unsigned long)hlen;
            memcpy(head_out + hlen, buf, take);
            hlen += take;
        }
    }
    CloseHandle(h);
    free(buf);
    if (crc_out) *crc_out = crc;
    if (size_out) *size_out = total;
    if (head_len_out) *head_len_out = (unsigned long)hlen;
    return 1;
}

/* QZ C: name the failing stage + position (the QY field run could only be
 * diagnosed as "publish emmc-000.bin failed" - stick-private log lines that
 * cost nothing but make any future field failure self-explaining). */
static void pub_fail_log(const char *what, const char *leaf,
                         unsigned long long pos, DWORD err)
{
    char m[128], nb[24];
    lstrcpynA(m, "cap32: ", (int)sizeof(m));
    catA(m, (int)sizeof(m), what);
    catA(m, (int)sizeof(m), " ");
    catA(m, (int)sizeof(m), leaf);
    catA(m, (int)sizeof(m), " @");
    u32s((unsigned)(pos & 0xFFFFFFFFull), nb);
    catA(m, (int)sizeof(m), nb);              /* chunk-granular < 4 GiB: low word */
    catA(m, (int)sizeof(m), " err=");
    { static const char hx[] = "0123456789ABCDEF"; int i;
      for (i = 7; i >= 0; i--) { char d[2]; d[0] = hx[(err >> (i * 4)) & 0xF]; d[1] = 0;
                                 catA(m, (int)sizeof(m), d); } }
    log_msg(m);
}

/* QZ C: trail line per published file - on a completed run capture.txt is the
 * catalog, but on an ABORTED one these lines are the only record of what is
 * trustworthy on the stick. */
static void pub_done_log(const char *leaf, unsigned long long bytes,
                         unsigned long crc)
{
    char m[96], nb[24];
    lstrcpynA(m, "cap32: published ", (int)sizeof(m));
    catA(m, (int)sizeof(m), leaf);
    catA(m, (int)sizeof(m), " ");
    u32s((unsigned)(bytes & 0xFFFFFFFFull), nb);
    catA(m, (int)sizeof(m), nb);
    catA(m, (int)sizeof(m), " B crc=");
    { static const char hx[] = "0123456789ABCDEF"; int i;
      for (i = 7; i >= 0; i--) { char d[2]; d[0] = hx[(crc >> (i * 4)) & 0xF]; d[1] = 0;
                                 catA(m, (int)sizeof(m), d); } }
    log_msg(m);
}

int cap32_pub_stream(const WCHAR *dir, const char *leaf,
                     Cap32ReadFn rd_fn, int src, void *rd_ctx,
                     unsigned long long base, unsigned long long size,
                     unsigned long *crc_out,
                     unsigned char *head_out, unsigned long *head_len_out,
                     Cap32PosFn pos, void *pos_ctx)
{
    WCHAR wfin[2 * MAX_PATH], wtmp[2 * MAX_PATH];
    BYTE *buf;
    HANDLE h;
    unsigned long long left, off = 0;
    unsigned long crc = 0, wr;
    int ok = 0;

    if (!dir || !cap32_managed_ok(leaf) || !rd_fn) return 0;
    if (ends_with(leaf, ".partial")) return 0;
    if (size == 0 || size > 0xFFFFFFFFull) return 0;   /* catalog field is 32-bit */
    if (base + size < base) return 0;                  /* QZ: device-absolute range must not wrap */

    path_join(wfin, (int)(sizeof(wfin) / sizeof(wfin[0])), dir, leaf);
    path_join(wtmp, (int)(sizeof(wtmp) / sizeof(wtmp[0])), dir, leaf);
    wcatW(wtmp, (int)(sizeof(wtmp) / sizeof(wtmp[0])), L".partial");

    buf = (BYTE *)malloc(CAP32_CHUNK);
    if (!buf) return 0;

    /* D6: CREATE_NEW on BOTH names - refuse, never replace (their Output.begin) */
    if (GetFileAttributesW(wfin) != INVALID_FILE_ATTRIBUTES) { free(buf); return 0; }
    h = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(buf); return 0; }

    if (pos) pos(pos_ctx, 0, size);                    /* RA: announce the step */
    for (left = size; left; ) {
        unsigned long n = (left > CAP32_CHUNK) ? CAP32_CHUNK : (unsigned long)left;
        SetLastError(0);
        if (!rd_fn(rd_ctx, src, base + off, buf, n)) {   /* QZ A: device-absolute */
            pub_fail_log("READ", leaf, base + off, GetLastError());
            break;
        }
        if (!WriteFile(h, buf, n, &wr, NULL) || wr != n) {
            pub_fail_log("WRITE", leaf, base + off, GetLastError());
            break;
        }
        crc = crc32_update(crc, buf, n);
        off += n;
        left -= n;
        if (pos) pos(pos_ctx, off, size);
    }
    FlushFileBuffers(h);                           /* their order: flush -> close -> size */
    CloseHandle(h);
    if (left) goto fail;

    {   /* size check via GetFileSize (GetFileSizeEx is not in the CE7 app
         * import lib; sizes are catalog-capped < 4 GiB anyway) */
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
        if (!s_ok) goto fail;
    }
    if (!MoveFileW(wtmp, wfin)) goto fail;         /* publish (no overwrite: leaf was gated fresh) */

    {   unsigned long crc2 = 0;
        unsigned long long sz2 = 0;
        /* M1 fix (review 2026-12-27): both exits MUST free(buf) - a stick
         * re-read glitch aborts the run while the app survives at the picker,
         * and every retried START would leak another 256 KiB chunk buffer.
         * Deliberately NOT routed to fail: - its DeleteFileW(wtmp) targets
         * "our own temp only" doctrine; after the rename it would no-op but
         * muddy that invariant. */
        if (!crc_file(wfin, &crc2, &sz2, head_out, head_len_out)) { free(buf); return 0; }
        if (sz2 != size || crc2 != crc) { free(buf); return 0; }  /* re-read mismatch -> abort */
        if (crc_out) *crc_out = crc2;
    }
    free(buf);
    return 1;

fail:
    DeleteFileW(wtmp);                             /* our own temp only - never a published leaf */
    free(buf);
    return 0;
}

typedef struct { const unsigned char *p; unsigned long long off, len; } MemSrc;

static int mem_read(void *ctx, int src, unsigned long long abs_byte,
                    void *dst, unsigned long n)
{
    MemSrc *m = (MemSrc *)ctx;
    (void)src;
    if (abs_byte + n > m->len) return 0;
    memcpy(dst, m->p + (size_t)abs_byte, n);
    return 1;
}

int cap32_pub_mem(const WCHAR *dir, const char *leaf, const void *data, unsigned long len)
{
    MemSrc m;
    unsigned long crc = 0;
    if (!data || len == 0) return 0;
    m.p = (const unsigned char *)data; m.off = 0; m.len = len;
    if (!cap32_pub_stream(dir, leaf, mem_read, 0, &m, 0ull, len, &crc, NULL, NULL, NULL, NULL)) return 0;
    return crc == crc32_update(0, data, len);      /* marker semantics: crc32(filebytes) */
}

int cap32_verify_file(const WCHAR *dir, const Cap32Rec *rec)
{
    WCHAR wp[2 * MAX_PATH];
    unsigned long crc = 0;
    unsigned long long sz = 0;
    if (!dir || !rec) return 0;
    path_join(wp, (int)(sizeof(wp) / sizeof(wp[0])), dir, rec->leaf);
    if (!crc_file(wp, &crc, &sz, NULL, NULL)) return 0;
    return sz == (unsigned long long)rec->bytes && crc == rec->crc32;
}

int cap32_verify_all(const WCHAR *dir, const Cap32Cat *cat)
{
    int i;
    if (!dir || !cat) return 0;
    for (i = 0; i < cat->n; i++)
        if (!cap32_verify_file(dir, &cat->rec[i])) return 0;
    return cat->n > 0;
}

int cap32_space_ok(const WCHAR *path, unsigned long long total_bytes)
{
    ULARGE_INTEGER freeb;
    if (!path || !path[0]) return 0;
    memset(&freeb, 0, sizeof(freeb));
    if (!GetDiskFreeSpaceExW(path, &freeb, NULL, NULL)) return 0;
    return freeb.QuadPart >= total_bytes + CAP32_FREE_MARGIN;
}

/* ==================== Layer 2: thin glue =================================== */

/* Volume identity (their connected(): CE_VOLUME_INFO.szStoreName compare).
 * CE7: CeGetVolumeInfoW - coredll export (no new DLL), storemgr.h NOT included
 * here (TCHAR-layout hazard in a non-UNICODE TU, see CMakeLists note on
 * store.c) -> exact local mirror of the WCHAR layout, verified against
 * C:\WINCE700\public\COMMON\sdk\inc\storemgr.h:231 on 2026-12-26. */
#ifdef _WIN32_WCE
typedef struct {
    DWORD cbSize;
    DWORD dwAttributes;
    DWORD dwFlags;
    DWORD dwBlockSize;
    WCHAR szStoreName[32];                         /* STORENAMESIZE */
    WCHAR szPartitionName[32];                     /* PARTITIONNAMESIZE */
} Cap32CeVolInfo;
WINBASEAPI BOOL WINAPI CeGetVolumeInfoW(LPCWSTR, int /*CeVolumeInfoLevelStandard*/, void *);
#endif

int cap32_glue_vol_id(const WCHAR *root, char *out, int cch)
{
    if (!root || !root[0] || !out || cch < 4) return 0;
    out[0] = 0;
#ifdef _WIN32_WCE
    {
        Cap32CeVolInfo vi;
        memset(&vi, 0, sizeof(vi));
        vi.cbSize = sizeof(vi);
        SetLastError(0);
        if (!CeGetVolumeInfoW(root, 0, &vi) || !vi.szStoreName[0]) return 0;
        w2u(vi.szStoreName, out, cch);
        return out[0] != 0;
    }
#else
    {   /* host-test-only stand-in: fs name + serial (identity, not just path) */
        WCHAR fs[24];
        DWORD sn = 0, mc = 0, fl = 0, i, j = 0;
        fs[0] = 0;
        SetLastError(0);
        if (!GetVolumeInformationW(root, NULL, 0, &sn, &mc, &fl, fs,
                                   (DWORD)(sizeof(fs) / sizeof(fs[0]))))
            return 0;
        for (i = 0; fs[i] && j < (unsigned)(cch - 10); i++)
            out[j++] = (char)fs[i];
        out[j] = 0;
        { char nb[12]; u32s((unsigned)sn, nb); catA(out, cch, "-"); catA(out, cch, nb); }
        return out[0] != 0;
    }
#endif
}

/* DRF raw lane: same CreateFileW + paged ReadFile pattern as nor.c lane A
 * (device-manager handle; the OpenStore ReadFile ban does NOT apply). 16
 * consecutive hard failures = dead device breaker (nor.c S1 doctrine). */
typedef struct { HANDLE h; DWORD streak; } Cap32Drf1;

void *cap32_drf1_open(const WCHAR *dev)
{
    Cap32Drf1 *d = (Cap32Drf1 *)calloc(1, sizeof(Cap32Drf1));
    if (!d) return NULL;
    SetLastError(0);                               /* QW: honest error echo */
    d->h = CreateFileW(dev ? dev : L"DRF1:", GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (d->h == INVALID_HANDLE_VALUE) { free(d); return NULL; }
    return d;
}

/* the ONLY trustworthy DRF size oracle (geometry ioctls answer 0x28000002 on
 * this device class - nor.c/QV finding); returns 0 when unreadable */
unsigned long long cap32_drf1_size(void *v)
{
    Cap32Drf1 *d = (Cap32Drf1 *)v;
    LONG hi = 0;
    DWORD lo;
    if (!d || d->h == INVALID_HANDLE_VALUE) return 0;
    SetLastError(0);
    lo = SetFilePointer(d->h, 0, &hi, FILE_END);
    if (lo == INVALID_SET_FILE_POINTER && GetLastError() != 0) return 0;
    return ((unsigned long long)(unsigned long)(DWORD)hi << 32) | (unsigned long long)lo;
}

int cap32_drf1_read(void *v, unsigned long long off, void *dst, unsigned long n)
{
    Cap32Drf1 *d = (Cap32Drf1 *)v;
    unsigned char *p = (unsigned char *)dst;
    if (!d || d->h == INVALID_HANDLE_VALUE) return 0;
    if (off > 0xFFFFFFFFull) return 0;             /* DRF lanes are far < 4 GiB */
    while (n) {
        unsigned long got = 0, want = (n > 4096) ? 4096 : n;   /* NOR_PAGE paging */
        LONG low = (LONG)(off & 0xFFFFFFFFull);
        if (SetFilePointer(d->h, low, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER
            && GetLastError() != 0) {
            if (++d->streak >= 16) return 0;       /* persistent seek rejection */
            continue;
        }
        if (!ReadFile(d->h, p, want, &got, NULL) || got == 0) {
            if (++d->streak >= 16) return 0;
            continue;                              /* retry the same page */
        }
        d->streak = 0;
        p += got; off += got; n -= got;
    }
    return 1;
}

void cap32_drf1_close(void *v)
{
    Cap32Drf1 *d = (Cap32Drf1 *)v;
    if (!d) return;
    if (d->h != INVALID_HANDLE_VALUE) CloseHandle(d->h);
    free(d);
}

/* ---------------- the run ---------------- */

static void jerr(Cap32Job *j, const char *what, DWORD e)
{
    char nb[12];
    if (!j->err[0]) {
        lstrcpynA(j->err, "cap32 ", (int)sizeof(j->err));
        catA(j->err, (int)sizeof(j->err), what);
        if (e) { catA(j->err, (int)sizeof(j->err), " err="); u32s((unsigned)e, nb); catA(j->err, (int)sizeof(j->err), nb); }
    }
}

static int cb_cancelled(Cap32Job *j) { return j->cancelled && j->cancelled(j->cb_ctx); }

static int cb_vol(Cap32Job *j)
{
    if (j->vol_ok) return j->vol_ok(j->cb_ctx);
    if (j->vol_id && j->vol_id[0]) {               /* default: store-name identity */
        char cur[80];
        if (!cap32_glue_vol_id(j->root, cur, (int)sizeof(cur))) return 0;
        return strcmp(cur, j->vol_id) == 0;
    }
    return 0;
}

/* RA: per-file byte progress -> session view (data pass + equal verify pass) */
typedef struct {
    Cap32Job         *j;
    unsigned long long sess_base;
    unsigned long long sess_total;
} Cap32PosCtx;

static void cap32_pos_wrap(void *v, unsigned long long done, unsigned long long size)
{
    Cap32PosCtx *p = (Cap32PosCtx *)v;
    if (p->j->file_progress)
        p->j->file_progress(p->j->cb_ctx, done, size,
                            p->sess_base + done, p->sess_total);
}

int cap32_run(Cap32Job *job)
{
    Cap32Cat cat;
    Cap32Part parts[CAP32_MAX_PARTS];
    unsigned long pcrc[CAP32_MAX_PARTS];
    Cap32Geom g;
    Cap32PosCtx pc;
    unsigned char head[512];
    /* head_len MUST be unsigned long: crc_file() writes the out-param as
     * unsigned long* (C4133 on the RA rebuild exposed the old ull decl -
     * a 32-bit store into an 8-byte slot; benign LE+zero-init, now honest) */
    unsigned long head_len = 0, mbr_crc = 0;
    unsigned long long total_bytes = 0;
    Buf b;
    int nparts = 0, i, step = 0, steps, ok = 0;

    if (!job) return 0;
    job->err[0] = 0; job->session_dir[0] = 0;
    job->published = 0; job->session_attempt = 0;

    /* --- validation (fail-safe: refuse to start a half-defined run) --- */
    if (!job->root || !job->root[0] || !job->read_range || !job->stamp) { jerr(job, "bad args", 0); return 0; }
    if (!job->targets || (job->targets & ~CAP32_T_ALL)) { jerr(job, "bad targets", 0); return 0; }
    if (!job->vol_ok && !(job->vol_id && job->vol_id[0])) { jerr(job, "no volume identity", 0); return 0; }
    if (job->emit_sidecar && !(job->targets & CAP32_T_EMMC)) { jerr(job, "sidecar without eMMC", 0); return 0; }
    if (job->targets & CAP32_T_NOR &&
        (job->nor_bytes == 0 || job->nor_bytes > CAP32_NOR_MAX)) {
        /* never GUESS the NOR size: 3.0's 8 MiB constant would silently
         * truncate a 3.2 DRF1 (12,582,912 B, keys above the 8 MiB line) */
        jerr(job, "nor_bytes unset/implausible - refusing (device oracle required)", 0);
        return 0;
    }
    if (cb_cancelled(job)) { jerr(job, "cancelled before start", 0); return 0; }

    if (job->targets & CAP32_T_EMMC) {
        g.total_sectors    = job->total_sectors;
        g.bytes_per_sector = job->bytes_per_sector ? job->bytes_per_sector : 512;
        g.part_mib         = job->part_mib ? job->part_mib : CAP32_PART_MIB_DEF;
        nparts = cap32_plan_parts(&g, parts, CAP32_MAX_PARTS);
        if (nparts < 0) { jerr(job, "bad geometry", 0); return 0; }
    }
    total_bytes  = (job->targets & CAP32_T_NOR) ? job->nor_bytes : 0;
    total_bytes += (unsigned long long)((nparts ? job->total_sectors : 0))
                 * (job->bytes_per_sector ? job->bytes_per_sector : 512);

    steps = ((job->targets & CAP32_T_NOR) ? 1 : 0) + nparts
          + (job->emit_sidecar ? 1 : 0) + 2;       /* +verify pass +catalog */

    /* RA session bytes: every data byte gets published AND re-read in the
     * verify pass, so the honest denominator is 2x the data volume. (Sidecar
     * + catalog are bytes-sized; ignored.) */
    pc.j = job; pc.sess_base = 0;
    /* RC: job->sess_extra lets the CALLER extend the denominator for lanes
     * that run AFTER this one (tail = 2x tail bytes), so the session bar
     * spans the whole run instead of lying at 100% before the tail starts. */
    pc.sess_total = 2ull * total_bytes + job->sess_extra;

    /* --- pre-flight: liveness, read-only refusal, free-space gate (req 10) --- */
    if (!cb_vol(job)) { jerr(job, "volume gone (pre-flight)", 0); return 0; }
    {
        DWORD attr = GetFileAttributesW(job->root);
        if (attr == INVALID_FILE_ATTRIBUTES) { jerr(job, "target root missing", GetLastError()); return 0; }
        if (attr & FILE_ATTRIBUTE_READONLY) { jerr(job, "target read-only", 0); return 0; }
    }
    if (!cap32_space_ok(job->root, total_bytes)) { jerr(job, "insufficient free space", 0); return 0; }

    if (!cap32_session_create(job->root, job->stamp, job->session_dir,
                              (int)(sizeof(job->session_dir) / sizeof(job->session_dir[0])),
                              &job->session_attempt)) { jerr(job, "no free session dir", GetLastError()); return 0; }
    {
        char msg[2 * MAX_PATH];
        lstrcpynA(msg, "cap32: session ", (int)sizeof(msg));
        w2u(job->session_dir, msg + strlen(msg), (int)(sizeof(msg) - (int)strlen(msg)));
        log_msg(msg);
    }

    cap32_cat_init(&cat);

    /* --- publication order D9: NOR -> parts -> emmc.txt -> catalog last --- */
    if (job->targets & CAP32_T_NOR) {
        unsigned long crc = 0;
        if (cb_cancelled(job)) { jerr(job, "cancelled before NOR", 0); goto done; }
        if (!cb_vol(job)) { jerr(job, "volume gone before NOR", 0); goto done; }
        if (job->progress) job->progress(job->cb_ctx, ++step, steps);
        /* exact DEVICE size (job->nor_bytes, FILE_END oracle): the reader must
         * FAIL a short device (never silently zero-padded -> a dead chip could
         * not masquerade as a valid image) */
        if (!cap32_pub_stream(job->session_dir, CAP32_NOR_NAME, job->read_range,
                              CAP32_SRC_NOR, job->cb_ctx, 0ull, job->nor_bytes, &crc,
                              NULL, NULL, cap32_pos_wrap, &pc)
            || !cap32_cat_add(&cat, CAP32_NOR_NAME, crc, (unsigned long)job->nor_bytes))
        { jerr(job, "publish nor-full.bin failed", 0); goto done; }
        pub_done_log(CAP32_NOR_NAME, job->nor_bytes, crc);
        pc.sess_base += job->nor_bytes;
        job->published++;
    }

    for (i = 0; i < nparts; i++) {
        unsigned long crc = 0;
        if (cb_cancelled(job)) { jerr(job, "cancelled before part", 0); goto done; }
        if (!cb_vol(job)) { jerr(job, "volume gone before part", 0); goto done; }
        if (job->progress) job->progress(job->cb_ctx, ++step, steps);
        /* QZ A: base = device-absolute start of THIS part. Without it every
         * part re-streamed LBA 0 (QY review finding; host-locked by the
         * distinct-per-part CRC check in tools/host_test.c). */
        if (!cap32_pub_stream(job->session_dir, parts[i].leaf, job->read_range,
                              CAP32_SRC_EMMC, job->cb_ctx, parts[i].start_byte,
                              parts[i].bytes, &crc,
                              (i == 0) ? head : NULL, (i == 0) ? &head_len : NULL,
                              cap32_pos_wrap, &pc))
        {
            char w[64];
            lstrcpynA(w, "publish ", (int)sizeof(w));
            catA(w, (int)sizeof(w), parts[i].leaf);
            catA(w, (int)sizeof(w), " failed");
            jerr(job, w, 0);
            goto done;
        }
        pub_done_log(parts[i].leaf, parts[i].bytes, crc);
        pc.sess_base += parts[i].bytes;
        pcrc[i] = crc;
        if (i == 0 && head_len == 512) mbr_crc = crc32_update(0, head, 512);
        if (!cap32_cat_add(&cat, parts[i].leaf, crc, (unsigned long)parts[i].bytes))
        { jerr(job, "catalog add failed", 0); goto done; }
        job->published++;
    }

    if (job->emit_sidecar) {
        unsigned long crc;
        if (job->progress) job->progress(job->cb_ctx, ++step, steps);
        buf_init(&b);
        if (!cap32_sidecar_render(&g, parts, nparts, pcrc, mbr_crc, &b) || !b.p)
        { buf_free(&b); jerr(job, "sidecar render failed", 0); goto done; }
        crc = crc32_update(0, b.p, (size_t)b.len);
        if (!cap32_pub_mem(job->session_dir, CAP32_SIDECAR_NAME, b.p, (unsigned long)b.len)
            || !cap32_cat_add(&cat, CAP32_SIDECAR_NAME, crc, (unsigned long)b.len))
        { buf_free(&b); jerr(job, "publish emmc.txt failed", 0); goto done; }
        buf_free(&b);
        job->published++;
    }

    /* --- full SECOND pass over every data file (Export.h::run pass 2), then
     * the marker: a complete capture.txt IS the completeness marker (D7). --- */
    if (cb_cancelled(job)) { jerr(job, "cancelled before verify pass", 0); goto done; }
    if (!cb_vol(job)) { jerr(job, "volume gone before verify", 0); goto done; }
    if (job->progress) job->progress(job->cb_ctx, ++step, steps);
    {   /* RA: verify per-record (was one opaque cap32_verify_all) so the
         * verify pass gets visible file-by-file session progress too. */
        int all_ok = cat.n > 0;
        for (i = 0; i < cat.n; i++) {
            int fok = all_ok ? cap32_verify_file(job->session_dir, &cat.rec[i]) : 0;
            (void)fok;
            if (job->file_progress)
                job->file_progress(job->cb_ctx, cat.rec[i].bytes, cat.rec[i].bytes,
                                   pc.sess_base + cat.rec[i].bytes, pc.sess_total);
            if (!fok) all_ok = 0;
            pc.sess_base += cat.rec[i].bytes;
        }
        if (!all_ok) { jerr(job, "second verify pass failed", 0); goto done; }
    }

    buf_init(&b);
    if (!cap32_cat_render(&cat, &b) || !b.p)
    { buf_free(&b); jerr(job, "catalog render failed", 0); goto done; }
    if (job->progress) job->progress(job->cb_ctx, ++step, steps);
    if (!cap32_pub_mem(job->session_dir, CAP32_CATALOG_NAME, b.p, (unsigned long)b.len))
    { buf_free(&b); jerr(job, "catalog publish failed", 0); goto done; }
    buf_free(&b);
    ok = 1;

done:
    if (ok) {
        log_msg("cap32: capture.txt published (complete set)");
    } else if (job->session_dir[0]) {
        /* D7/D8: leave the partial session, NO marker - visibly incomplete */
        log_msg("cap32: ABORTED - no capture.txt (incomplete session)");
    }
    return ok;
}
