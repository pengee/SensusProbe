/* SPDX-License-Identifier: GPL-3.0-only
 * The freestanding libc the vendored capture engine needs but the kit crt does
 * not carry. memset/memcpy/memmove/memcmp/strlen already come from the kit
 * (crt0.c); this adds strcmp/strncmp/strchr/strstr/strncpy/wcslen and the heap
 * (malloc/calloc/realloc/free over the CE local heap) plus atoi. Straight-
 * forward, allocation-failure tolerant (LocalAlloc returns NULL -> callers of
 * malloc already check). Keep behaviour C-standard for the inputs the engine
 * feeds it. */
#include <windows.h>
#include <string.h>
#include <stdlib.h>

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)((unsigned char)*a) - (int)((unsigned char)*b);
}

int strncmp(const char *a, const char *b, size_t n)
{
    while (n && *a && *a == *b) { a++; b++; n--; }
    if (!n) return 0;
    return (int)((unsigned char)*a) - (int)((unsigned char)*b);
}

char *strchr(const char *s, int c)
{
    for (;; s++) {
        if (*s == (char)c) return (char *)s;
        if (!*s) return 0;
    }
}

char *strstr(const char *h, const char *n)
{
    size_t nl;
    if (!*n) return (char *)h;
    nl = strlen(n);
    for (; *h; h++) if (!strncmp(h, n, nl)) return (char *)h;
    return 0;
}

char *strncpy(char *dst, const char *src, size_t n)
{
    size_t i;
    for (i = 0; i < n && src[i]; i++) dst[i] = src[i];
    for (; i < n; i++) dst[i] = 0;   /* C pads the tail with NULs */
    return dst;
}

size_t wcslen(const wchar_t *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

/* shlwapi-style helpers (port/windows.h): coredll exports these on WinCE;
 * implementing costs no import and the ASCII fold is exact for every name
 * the lane compares (device/store/module identifiers are ASCII). */
int lstrlenW(LPCWSTR s)
{
    return (int)wcslen(s);
}

int lstrcmpW(LPCWSTR a, LPCWSTR b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)*a - (int)*b;
}

int lstrcmpiW(LPCWSTR a, LPCWSTR b)
{
    for (;; a++, b++) {
        unsigned ca = *a, cb = *b;
        if (ca >= L'A' && ca <= L'Z') ca += 32u;
        if (cb >= L'A' && cb <= L'Z') cb += 32u;
        if (ca != cb) return (int)ca - (int)cb;
        if (!ca) return 0;
    }
}

void *malloc(size_t n)
{
    if (!n) n = 1;
    return LocalAlloc(LMEM_FIXED, (DWORD)n);
}

void *calloc(size_t count, size_t size)
{
    size_t n = count * size;
    if (!n) n = 1;
    return LocalAlloc(LMEM_ZEROINIT, (DWORD)n);
}

void *realloc(void *p, size_t n)
{
    void *q;
    size_t old, copy;
    if (!p) return malloc(n);
    if (!n) { free(p); return 0; }
    old = LocalSize(p);
    q = LocalAlloc(LMEM_FIXED, (DWORD)n);
    if (!q) return 0;
    copy = old < n ? old : n;
    memcpy(q, p, copy);
    LocalFree(p);
    return q;
}

void free(void *p)
{
    if (p) LocalFree(p);
}

int atoi(const char *s)
{
    int neg = 0, v = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
}
