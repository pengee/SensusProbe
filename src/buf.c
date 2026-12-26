/* buf.c - growable text buffer, number formatting, CRC32, time helpers.
 * Deliberately avoids the CRT printf family (CE coredll CRT is partial). */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

void buf_init(Buf *b) { b->p = NULL; b->len = 0; b->cap = 0; b->oom = 0; }

void buf_free(Buf *b) { free(b->p); buf_init(b); }

int buf_reserve(Buf *b, size_t extra)
{
    size_t want = b->len + extra + 1;
    size_t cap = b->cap ? b->cap : 4096;
    char *np;
    if (b->oom) return 0;
    while (cap < want) cap *= 2;
    if (cap != b->cap) {
        np = (char *)realloc(b->p, cap);
        if (!np) { b->oom = 1; return 0; }
        b->p = np; b->cap = cap;
    }
    return 1;
}

void buf_c(Buf *b, char c)
{
    if (!buf_reserve(b, 1)) return;
    b->p[b->len++] = c;
    b->p[b->len] = 0;
}

void buf_n(Buf *b, const char *s, int n)
{
    size_t l;
    if (!s || n <= 0) return;
    l = strlen(s);
    if ((size_t)n < l) l = (size_t)n;
    if (!buf_reserve(b, l)) return;
    memcpy(b->p + b->len, s, l);
    b->len += l;
    b->p[b->len] = 0;
}

void buf_s(Buf *b, const char *s) { if (s) buf_n(b, s, 0x7fffffff); }

void buf_u(Buf *b, unsigned v)
{
    char t[12];
    int i = 0;
    if (!v) { buf_c(b, '0'); return; }
    while (v) { t[i++] = (char)('0' + v % 10); v /= 10; }
    while (i) buf_c(b, t[--i]);
}

void buf_i(Buf *b, int v)
{
    if (v < 0) { buf_c(b, '-'); buf_u(b, (unsigned)(-(long)v)); }
    else buf_u(b, (unsigned)v);
}

static void hexn(Buf *b, unsigned long v, int digits)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    for (i = digits - 1; i >= 0; i--)
        buf_c(b, hx[(v >> (i * 4)) & 0xF]);
}

void buf_x(Buf *b, unsigned v) { buf_s(b, "0x"); hexn(b, v, 8); }

void buf_ll(Buf *b, LONGLONG v)
{
    ULONGLONG u;
    if (v < 0) { buf_c(b, '-'); u = (ULONGLONG)(-v); }
    else u = (ULONGLONG)v;
    if (!u) { buf_c(b, '0'); return; }
    {
        char t[24];
        int i = 0;
        while (u) { t[i++] = (char)('0' + (unsigned)(u % 10)); u /= 10; }
        while (i) buf_c(b, t[--i]);
    }
}

void buf_hex(Buf *b, const unsigned char *d, int n)
{
    int i;
    for (i = 0; i < n; i++)
        hexn(b, d[i], 2);
}

void buf_esc(Buf *b, const char *u8)
{
    const unsigned char *s = (const unsigned char *)u8;
    if (!s) return;
    for (; *s; s++) {
        switch (*s) {
        case '"':  buf_s(b, "\\\""); break;
        case '\\': buf_s(b, "\\\\"); break;
        case '\n': buf_s(b, "\\n");  break;
        case '\r': buf_s(b, "\\r");  break;
        case '\t': buf_s(b, "\\t");  break;
        default:
            if (*s < 0x20 || *s == 0x7f) { hexn(b, *s, 2); }
            else buf_c(b, (char)*s);
        }
    }
}

int w2u(const WCHAR *w, char *dst, int dstcch)
{
    if (!w || dstcch <= 0) { if (dst && dstcch) dst[0] = 0; return 0; }
    dst[0] = 0;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, dst, dstcch, NULL, NULL);
    dst[dstcch - 1] = 0;
    return 1;
}

void u32s(unsigned v, char *out)
{
    char rev[12];
    int ri = 0, oi = 0;
    if (!v) rev[ri++] = '0';
    while (v) { rev[ri++] = (char)('0' + v % 10); v /= 10; }
    while (ri) out[oi++] = rev[--ri];
    out[oi] = 0;
}

/* lstrcpynA/W live as sp_lcpA/sp_lcpW + macros in sp.h (truncating semantics, review C1) */
char *sp_lcpA(char *dst, const char *src, int cch)
{
    int i = 0;
    if (cch <= 0) return dst;
    for (; i < cch - 1 && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
    return dst;
}

WCHAR *sp_lcpW(WCHAR *dst, const WCHAR *src, int cch)
{
    int i = 0;
    if (cch <= 0) return dst;
    for (; i < cch - 1 && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
    return dst;
}

/* Append helpers: pass the TOTAL element size of dst (which is exactly what the old
 * full-capacity call sites already passed as cch). Internally converts to the
 * remaining capacity - the only safe contract when appending at dst's end (review C1). */
char *sp_cat(char *dst, int total_cch, const char *src)
{
    int used = 0;
    if (total_cch <= 0) return dst;
    while (used < total_cch && dst[used]) used++;   /* bounded scan of our own buffer */
    if (used >= total_cch - 1) return dst;          /* full: no-op truncate already there */
    sp_lcpA(dst + used, src, total_cch - used);
    return dst;
}

WCHAR *sp_wcat(WCHAR *dst, int total_cch, const WCHAR *src)
{
    int used = 0;
    if (total_cch <= 0) return dst;
    while (used < total_cch && dst[used]) used++;
    if (used >= total_cch - 1) return dst;
    sp_lcpW(dst + used, src, total_cch - used);
    return dst;
}

void u16key_n(char *out, int total, const char *prefix, int v)
{
    char num[12];
    if (total <= 0) return;
    sp_lcpA(out, prefix, total);
    u32s((unsigned)(v < 0 ? 0 : v), num);
    sp_cat(out, total, "_");
    sp_cat(out, total, num);
}

/* IEEE CRC32 (poly 0xEDB88320) - same one the capture toolchain uses */
static unsigned long g_crc_tab[256];
static int g_crc_ready = 0;

static void crc_ready(void)
{
    unsigned long c;
    int n, k;
    for (n = 0; n < 256; n++) {
        c = (unsigned long)n;
        for (k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320UL ^ (c >> 1) : c >> 1;
        g_crc_tab[n] = c;
    }
    g_crc_ready = 1;
}

unsigned long crc32_update(unsigned long crc, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    size_t i;
    if (!g_crc_ready) crc_ready();
    crc ^= 0xFFFFFFFFUL;
    for (i = 0; i < len; i++)
        crc = g_crc_tab[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFUL;
}

void buf_utc(Buf *b, const SYSTEMTIME *st)
{
    char t[24];
    fmt_utc_w(st, t, (int)sizeof(t));
    buf_s(b, t);
}

int fmt_utc_w(const SYSTEMTIME *st, char *out, int cch)
{
    if (cch < 21) { if (cch > 0) out[0] = 0; return 0; }
    out[0]=0;
    {
        char *o = out;
        /* manual decimal, 2 or 4 digits */
        *o++ = (char)('0' + (st->wYear / 1000) % 10);
        *o++ = (char)('0' + (st->wYear / 100) % 10);
        *o++ = (char)('0' + (st->wYear / 10) % 10);
        *o++ = (char)('0' + st->wYear % 10);
        *o++ = '-';
        *o++ = (char)('0' + (st->wMonth / 10) % 10);  *o++ = (char)('0' + st->wMonth % 10);
        *o++ = '-';
        *o++ = (char)('0' + (st->wDay / 10) % 10);    *o++ = (char)('0' + st->wDay % 10);
        *o++ = 'T';
        *o++ = (char)('0' + (st->wHour / 10) % 10);   *o++ = (char)('0' + st->wHour % 10);
        *o++ = ':';
        *o++ = (char)('0' + (st->wMinute / 10) % 10); *o++ = (char)('0' + st->wMinute % 10);
        *o++ = ':';
        *o++ = (char)('0' + (st->wSecond / 10) % 10); *o++ = (char)('0' + st->wSecond % 10);
        *o++ = 'Z';
        *o = 0;
    }
    return 1;
}

void fmt_filetime_str(const FILETIME *ft, char *out, int cch)
{
    FILETIME local;
    SYSTEMTIME st;
    out[0] = 0;
    if (FileTimeToLocalFileTime(ft, &local) && FileTimeToSystemTime(&local, &st))
        fmt_utc_w(&st, out, cch);
}
