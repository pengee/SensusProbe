/* osinfo.c - spec 4.1: kernel/version facts, esp. GetUserKData(12) = gate N1/E1. */
#include "sp.h"

typedef DWORD (WINAPI *PFN_GUKD)(DWORD);

void step_osinfo(void)
{
    OSVERSIONINFOW osvi;
    SYSTEM_INFO si;
    MEMORYSTATUS ms;
    PFN_GUKD pGuKD;

    rep_section("osinfo");

    /* gate N1/E1: build word 0x400002 on IHU 3.0.
     * H1 fix (review): static-importing this unproven ordinal would be a load-time
     * death risk exactly at the constant we exist to measure -> runtime resolve,
     * absence = data (both historical export names tried). */
    pGuKD = (PFN_GUKD)api("GetUserKData");
    if (!pGuKD) pGuKD = (PFN_GUKD)api("__GetUserKData");
    if (pGuKD) {
        DWORD v = pGuKD(12);
        rep_hex("getuserkdata_12", v);
        rep_ok("getuserkdata_12_is_3_0_value", v == 0x400002);
    } else {
        rep_s("getuserkdata_12", "api_absent");
    }

    memset(&osvi, 0, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (GetVersionExW(&osvi)) {
        rep_i("version_major", (int)osvi.dwMajorVersion);
        rep_i("version_minor", (int)osvi.dwMinorVersion);
        rep_i("build_number", (int)osvi.dwBuildNumber);
        rep_i("platform_id", (int)osvi.dwPlatformId);
        rep_w("csd_version", osvi.szCSDVersion);
    } else {
        rep_err("getversionex", GetLastError());
    }

    memset(&si, 0, sizeof(si));
    GetSystemInfo(&si);
    rep_hex("oem_id", si.dwOemId);
    rep_i("page_size", (int)si.dwPageSize);
    rep_i("alloc_granularity", (int)si.dwAllocationGranularity);
    rep_i("processor_architecture", (int)si.wProcessorArchitecture);
    rep_i("processor_level", (int)si.wProcessorLevel);
    rep_i("processor_revision", (int)si.wProcessorRevision);
    rep_i("processor_type", (int)si.dwProcessorType);
    rep_i("number_of_processors", (int)si.dwNumberOfProcessors);
    rep_hex("app_address_max", (unsigned)(DWORD_PTR)si.lpMaximumApplicationAddress);

    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatus(&ms);
    rep_i("mem_load_pct", (int)ms.dwMemoryLoad);
    rep_ll("phys_total_bytes", (LONGLONG)ms.dwTotalPhys);
    rep_ll("phys_avail_bytes", (LONGLONG)ms.dwAvailPhys);
    rep_ll("virt_total_bytes", (LONGLONG)ms.dwTotalVirtual);
    rep_ll("virt_avail_bytes", (LONGLONG)ms.dwAvailVirtual);

    {
        void *pmx = api("GlobalMemoryStatusEx");
        if (pmx) {
            /* MEMORYSTATUSEX - only if present (census doubles as data) */
            struct {
                DWORD dwLength, dwMemoryLoad;
                DWORDLONG ullTotalPhys, ullAvailPhys, ullTotalPageFile,
                          ullAvailPageFile, ullTotalVirtual, ullAvailVirtual,
                          ullAvailExtendedVirtual;
            } mx;
            memset(&mx, 0, sizeof(mx));
            mx.dwLength = sizeof(mx);
            if (((BOOL(WINAPI *)(void *))pmx)(&mx)) {
                rep_ll("phys_total_ex_bytes", (LONGLONG)mx.ullTotalPhys);
                rep_ll("phys_avail_ex_bytes", (LONGLONG)mx.ullAvailPhys);
            }
        }
    }

}
