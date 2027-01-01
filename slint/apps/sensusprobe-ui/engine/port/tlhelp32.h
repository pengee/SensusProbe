/* SPDX-License-Identifier: GPL-3.0-only
 * Hand-mirrored decls - Microsoft SDK headers never enter this repo. Verified
 * against C:\WINCE700\public\COMMON\sdk\inc\tlhelp32.h on 2027-01-01 (the
 * WinCE PROCESSENTRY32 carries the extra th32MemoryBase/th32AccessKey tail,
 * so layout fidelity matters). Types + flags only: procs.c and modules.c
 * resolve CreateToolhelp32Snapshot & co dynamically via apisurface.c api(). */
#pragma once
#include <windows.h>

#define TH32CS_SNAPHEAPLIST 0x00000001
#define TH32CS_SNAPPROCESS  0x00000002
#define TH32CS_SNAPTHREAD   0x00000004
#define TH32CS_SNAPMODULE   0x00000008
#define TH32CS_SNAPNOHEAPS  0x40000000
#define TH32CS_SNAPALL      (TH32CS_SNAPHEAPLIST | TH32CS_SNAPPROCESS | \
                             TH32CS_SNAPTHREAD  | TH32CS_SNAPMODULE)
#define TH32CS_GETALLMODS   0x80000000

typedef struct {
    DWORD  dwSize;
    DWORD  cntUsage;
    DWORD  th32ProcessID;
    DWORD  th32DefaultHeapID;
    DWORD  th32ModuleID;
    DWORD  cntThreads;
    DWORD  th32ParentProcessID;
    LONG   pcPriClassBase;
    DWORD  dwFlags;
    TCHAR  szExeFile[MAX_PATH];
    DWORD  th32MemoryBase;
    DWORD  th32AccessKey;
} PROCESSENTRY32, *PPROCESSENTRY32, *LPPROCESSENTRY32;

typedef struct {
    DWORD  dwSize;
    DWORD  cntUsage;
    DWORD  th32ThreadID;
    DWORD  th32OwnerProcessID;
    LONG   tpBasePri;
    LONG   tpDeltaPri;
    DWORD  dwFlags;
    DWORD  th32AccessKey;
    DWORD  th32CurrentProcessID;
} THREADENTRY32, *PTHREADENTRY32, *LPTHREADENTRY32;

typedef struct {
    DWORD   dwSize;
    DWORD   th32ModuleID;
    DWORD   th32ProcessID;
    DWORD   GlblcntUsage;
    DWORD   ProccntUsage;
    BYTE   *modBaseAddr;
    DWORD   modBaseSize;
    HMODULE hModule;
    TCHAR   szModule[MAX_PATH];
    TCHAR   szExePath[MAX_PATH];
    DWORD   dwFlags;
} MODULEENTRY32, *PMODULEENTRY32, *LPMODULEENTRY32;
