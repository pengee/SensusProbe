/* SPDX-License-Identifier: GPL-3.0-only
 * Port shim - the IHU kit carries no windows.h; OpenIHU's hand-written ce.h is
 * the WinCE surface (by X119). This header adds what the vendored capture
 * engine uses beyond ce.h, and routes the EXTRA coredll imports through the
 * app-local thunks generated from engine/spec/coredll_ext.spec (kit tool,
 * build/ext) - the submodule is never touched. Compile the vendored files
 * with -D_WIN32_WCE=700 so their CE7 branches light up. */
#pragma once
#include <ihu/ce.h>
#include <ihu/ihu.h>

/* types the engine uses that ce.h does not carry */
typedef char           CHAR;
typedef char          *LPSTR;
typedef const char    *LPCSTR;
typedef wchar_t        WCHAR;
typedef int            INT;
typedef unsigned short USHORT;
typedef void           VOID;
typedef void          *LPVOID;
typedef unsigned long  DWORD_PTR;
typedef long           LONG_PTR;
typedef long long      LONGLONG;
typedef unsigned long long ULONGLONG;
typedef HINSTANCE      HMODULE;
/* production built with UNICODE: TCHAR is WCHAR everywhere in these TUs, and
 * the macro below is the winbase mapping the engine relies on (CE7's
 * GetProcAddress takes WIDE names - apisurface.c has the field notes) */
typedef wchar_t        TCHAR;
typedef const wchar_t *LPCTSTR;
#define GetProcAddress GetProcAddressW
typedef union { struct { DWORD LowPart, HighPart; }; unsigned long long QuadPart; } ULARGE_INTEGER;
typedef union { struct { LONG LowPart, HighPart; }; long long QuadPart; } LARGE_INTEGER;
typedef struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;
/* extern-declared only in the vendored headers (probe.c defined it); the
 * engine_bridge replaces it with a mutex, so an opaque stand-in is enough */
typedef struct { HANDLE h; } CRITICAL_SECTION;

/* clang on thumbv7-windows carries no SEH: the ported TUs lose their __try
 * guards via engine/tools/stage_lane.py (PROVENANCE allowed-diffs); the kit
 * crash filter + Rust host_fail is the visible fail lane. These decls are
 * all probe.c's crash_filter signature needs - the pointer is never
 * dereferenced there (the kit filter owns the real record). */
typedef struct _EXCEPTION_POINTERS EXCEPTION_POINTERS;
typedef EXCEPTION_POINTERS *PEXCEPTION_POINTERS, *LPEXCEPTION_POINTERS;
typedef LONG (WINAPI *LPTOP_LEVEL_EXCEPTION_FILTER)(LPEXCEPTION_POINTERS);
#define EXCEPTION_CONTINUE_SEARCH   0
#define EXCEPTION_EXECUTE_HANDLER   1

#define MAX_PATH 260
#ifndef WINAPI
#define WINAPI
#endif
#define WINBASEAPI
#define CALLBACK

/* code pages (winnls.h) the engine's narrow conversions ask for */
#define CP_ACP                      0u
#define CP_UTF8                     65001u

/* file attributes + error codes the engine branches on (WinError.h values) */
#define FILE_ATTRIBUTE_READONLY     0x00000001u
#define INVALID_FILE_SIZE             0xFFFFFFFFu
#define INVALID_SET_FILE_POINTER      ((DWORD)-1)
#define ERROR_SUCCESS                 0L
#define ERROR_FILE_NOT_FOUND          2L
#define ERROR_PATH_NOT_FOUND          3L
#define ERROR_ACCESS_DENIED           5L
#define ERROR_INVALID_HANDLE          6L
#define ERROR_NOT_ENOUGH_MEMORY       8L
#define ERROR_SHARING_VIOLATION       32L
#define ERROR_WRITE_FAULT             29L
#define ERROR_READ_FAULT              30L
#define ERROR_DISK_FULL               112L
#define ERROR_INVALID_PARAMETER       87L
#define ERROR_ALREADY_EXISTS          183L
#define ERROR_NO_MORE_FILES           18L

/* the engine's extra coredll imports, app-generated (same ihu_x_ thunk pattern
 * as the SDK's own imports_coredll.h - generated file, lives in build/ext) */
#include "imports_coredll_ext.h"
