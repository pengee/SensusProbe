/* SPDX-License-Identifier: GPL-3.0-only
 * Port shim <string.h> for the freestanding IHU build. The kit crt (crt0.c)
 * already provides memset/memcpy/memmove/memcmp/strlen (declared in ihu.h);
 * this adds the handful of string routines the vendored capture engine uses,
 * implemented once in engine_libc.c. ce.h (pragma once) brings size_t/wchar_t
 * so this works even when <string.h> lands before <windows.h> in a TU. */
#pragma once
#include <ihu/ce.h>
#include <ihu/ihu.h>   /* the kit's memset/memcpy/memmove/memcmp/strlen decls:
                       * spstate.c uses them with only <string.h> in sight, the
                       * way MSVC's string.h always provided them */

int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
char  *strchr(const char *s, int c);
char  *strstr(const char *h, const char *n);
char  *strncpy(char *dst, const char *src, size_t n);
size_t wcslen(const wchar_t *s);
