/* SPDX-License-Identifier: GPL-3.0-only
 * Hand-mirrored decls - Microsoft SDK headers never enter this repo. Layout
 * verified against C:\WINCE700\public\COMMON\sdk\inc\storemgr.h on 2027-01-01.
 * Types only: store.c resolves every store-manager entry point dynamically
 * (sres() over LoadLibraryExW("storeapi.dll")), so nothing here is imported.
 * WinCE builds the store manager with TCHAR=WCHAR (store.c's own layout
 * comment) - mirrored by the typedef below. */
#pragma once
#include <windows.h>

#define DEVICENAMESIZE    8
#define STORENAMESIZE     32
#define FILESYSNAMESIZE   32
#define FORMATNAMESIZE    32
#define PARTITIONNAMESIZE 32
#define PROFILENAMESIZE   32
#define FOLDERNAMESIZE    32
#define VOLUMENAMESIZE    64
#define FSDDESCSIZE       32

/* the OEM header's handle type for an open store (kept for FN typedefs) */
typedef HANDLE STORE, *PSTORE;

/* a sector number or range */
typedef ULONGLONG SECTORNUM;

typedef struct {
    DWORD cbSize;
    TCHAR szProfile[PROFILENAMESIZE];
    DWORD dwDeviceClass;
    DWORD dwDeviceType;
    DWORD dwDeviceFlags;
} STORAGEDEVICEINFO, *PSTORAGEDEVICEINFO;

typedef struct {
    DWORD      cbSize;
    TCHAR      szDeviceName[DEVICENAMESIZE];
    TCHAR      szStoreName[STORENAMESIZE];
    DWORD      dwDeviceClass;
    DWORD      dwDeviceType;
    STORAGEDEVICEINFO sdi;
    DWORD      dwDeviceFlags;
    SECTORNUM  snNumSectors;
    DWORD      dwBytesPerSector;
    SECTORNUM  snFreeSectors;
    SECTORNUM  snBiggestPartCreatable;
    FILETIME   ftCreated;
    FILETIME   ftLastModified;
    DWORD      dwAttributes;
    DWORD      dwPartitionCount;
    DWORD      dwMountCount;
} STOREINFO, *PSTOREINFO;

typedef struct {
    DWORD     cbSize;
    TCHAR     szPartitionName[PARTITIONNAMESIZE];
    TCHAR     szFileSys[FILESYSNAMESIZE];
    TCHAR     szVolumeName[VOLUMENAMESIZE];
    SECTORNUM snNumSectors;
    FILETIME  ftCreated;
    FILETIME  ftLastModified;
    DWORD     dwAttributes;
    BYTE      bPartType;
} PARTINFO, *PPARTINFO;
