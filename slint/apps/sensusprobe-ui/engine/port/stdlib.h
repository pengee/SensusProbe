/* SPDX-License-Identifier: GPL-3.0-only
 * Port shim <stdlib.h> for the freestanding IHU build. The capture engine uses
 * malloc/calloc/realloc/free (routed to the CE heap via LocalAlloc/LocalSize/
 * LocalFree in engine_libc.c) and atoi. Implemented in engine_libc.c. */
#pragma once
#include <ihu/ce.h>

void *malloc(size_t n);
void *calloc(size_t count, size_t size);
void *realloc(void *p, size_t n);
void  free(void *p);
int   atoi(const char *s);
