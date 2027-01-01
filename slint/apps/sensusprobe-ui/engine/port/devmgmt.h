/* SPDX-License-Identifier: GPL-3.0-only
 * Hand-mirrored decls - Microsoft SDK headers never enter this repo. Verified
 * against C:\WINCE700\public\COMMON\sdk\inc\winbase.h (windev.h section) on
 * 2027-01-01. blockdev.c only ever needs this struct: it reaches
 * GetDeviceInformationByFileHandle through apisurface.c api(), never as a
 * static import. */
#pragma once
#include <windows.h>

typedef struct {
    DWORD  dwSize;
    HANDLE hDevice;
    HANDLE hParentDevice;
    WCHAR  szLegacyName[6];          /* e.g. "COM1:" */
    WCHAR  szDeviceKey[MAX_PATH];    /* e.g. Drivers\BlockDevice\MMC1 */
    WCHAR  szDeviceName[MAX_PATH];
    WCHAR  szBusName[MAX_PATH];
} DEVMGR_DEVICE_INFORMATION, *PDEVMGR_DEVICE_INFORMATION;
