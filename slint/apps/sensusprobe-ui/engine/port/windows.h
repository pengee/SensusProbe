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

/* calling conventions + MAX_PATH first - later typedefs in THIS header use
 * WINAPI (the 01b7d6e round failed exactly there: clang sees an unknown
 * identifier inside the LPTOP_LEVEL_EXCEPTION_FILTER signature) */
#define MAX_PATH 260
#ifndef WINAPI
#define WINAPI
#endif
#define WINBASEAPI
#define CALLBACK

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
typedef HANDLE         HKEY;
typedef LONG           LSTATUS;
typedef unsigned char *LPBYTE;
typedef LONG          *PLONG;
typedef DWORD         *LPDWORD;
typedef unsigned long long DWORDLONG;
typedef unsigned char *PUCHAR;
#define NO_ERROR                      0L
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

/* implemented by engine_bridge.c as an Interlocked spinlock (the tiny ui_*
 * regions sleep nothing and never re-enter; correct on preemptive CE7 and
 * trivially safe under the cooperative simulator - no new import) */
void InitializeCriticalSection(CRITICAL_SECTION *cs);
void EnterCriticalSection(CRITICAL_SECTION *cs);
void LeaveCriticalSection(CRITICAL_SECTION *cs);

/* shlwapi-style helpers the lane TUs call (coredll exports them; the kit
 * header does not carry them - engine_libc.c implements, ASCII case fold is
 * exact for every name these call sites ever compare) */
int  lstrlenW(LPCWSTR s);
int  lstrcmpW(LPCWSTR a, LPCWSTR b);
int  lstrcmpiW(LPCWSTR a, LPCWSTR b);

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
#define ERROR_INVALID_FUNCTION        1L
#define ERROR_NO_MORE_ITEMS           259L
#define ERROR_INVALID_INDEX           1413L

/* module loading (flash.c datafile probe; storeapi bind) */
#define LOAD_LIBRARY_AS_DATAFILE      0x00000040u

/* ---- memory-info / version / registry surface for the E2 lane -------------
 * Values and layouts hand-mirrored from the WinCE700 SDK on this PC
 * (winnt.h / winbase.h / winioctl.h / OAK diskio.h), verified 2027-01-01 -
 * same discipline as cap32.c's own hand-declared CeGetVolumeInfoW. */
typedef size_t   SIZE_T;
typedef const void *LPCVOID;

typedef struct {
    union {
        DWORD dwOemId;
        struct { WORD wProcessorArchitecture; WORD wReserved; };
    };
    DWORD  dwPageSize;
    LPVOID lpMinimumApplicationAddress;
    LPVOID lpMaximumApplicationAddress;
    DWORD  dwActiveProcessorMask;
    DWORD  dwNumberOfProcessors;
    DWORD  dwProcessorType;
    DWORD  dwAllocationGranularity;
    WORD   wProcessorLevel;
    WORD   wProcessorRevision;
} SYSTEM_INFO;

typedef struct {
    DWORD dwLength, dwMemoryLoad;
    DWORD dwTotalPhys, dwAvailPhys;
    DWORD dwTotalPageFile, dwAvailPageFile;
    DWORD dwTotalVirtual, dwAvailVirtual;
} MEMORYSTATUS;

typedef struct {
    void  *BaseAddress;
    void  *AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} MEMORY_BASIC_INFORMATION;

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW;

/* winioctl.h machinery (the blockdev.c hand-defs reproduce these exactly) */
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define METHOD_BUFFERED           0
#define FILE_ANY_ACCESS           0
#define FILE_READ_ACCESS          0x0001
#define FILE_WRITE_ACCESS         0x0002
#define FILE_DEVICE_DISK          0x00000007u
/* store.c's sanctioned raw read: CTL_CODE(FILE_DEVICE_DISK,0x702,BUF,RD)
 * = 0x00075C08, the exact QZ-proven number (OAK diskio.h) */
#define IOCTL_DISK_READ \
    CTL_CODE(FILE_DEVICE_DISK, 0x702, METHOD_BUFFERED, FILE_READ_ACCESS)

/* winnt.h flags the kit's ce.h does not carry */
#define FILE_SHARE_DELETE         0x00000004u
#define FILE_FLAG_NO_BUFFERING    0x20000000u
#define FILE_FLAG_SEQUENTIAL_SCAN 0x08000000u
#define PAGE_NOACCESS             0x01
#define PAGE_READONLY             0x02
#define PAGE_EXECUTE_READ         0x20
#define PAGE_EXECUTE_READWRITE    0x40
#define PAGE_GUARD                0x100
#define PAGE_NOCACHE              0x200
#define MEM_COMMIT                0x1000
#define MEM_RESERVE               0x2000
#define MEM_RELEASE               0x8000
#define MEM_FREE                  0x10000
#define MEM_PRIVATE               0x20000
#define MEM_MAPPED                0x40000
#define MEM_IMAGE                 0x1000000      /* = SEC_IMAGE */
#define KEY_READ                  0x00020019     /* RIGHTS_READ|QUERY|ENUM|NOTIFY */
#define REG_EXPAND_SZ             ( 2 )
#define REG_MULTI_SZ              ( 7 )

/* the engine's extra coredll imports, app-generated (same ihu_x_ thunk pattern
 * as the SDK's own imports_coredll.h - generated file, lives in build/ext) */
#include "imports_coredll_ext.h"
