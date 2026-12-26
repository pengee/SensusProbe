/* apisurface.c - spec 4.0: runtime census of optional coredll APIs.
 * Anything a probe step wants beyond the Appendix-B allow-list resolves here;
 * absence is report data (launch-safety + free 3.0->3.2 API-delta evidence). */
#include "sp.h"
#include <string.h>

typedef struct { const char *name; void *ptr; } ApiEnt;

static const char *N_GetDeviceInformationByFileHandle = "GetDeviceInformationByFileHandle";
static const char *N_GetDeviceInformationByDeviceHandle = "GetDeviceInformationByDeviceHandle";
static const char *N_GetPartitionInfo    = "GetPartitionInfo";
static const char *N_GlobalMemoryStatusEx = "GlobalMemoryStatusEx";
static const char *N_GetSystemPowerStatus = "GetSystemPowerStatus";
static const char *N_SetFilePointerEx    = "SetFilePointerEx";
static const char *N_GetFileSizeEx       = "GetFileSizeEx";
static const char *N_MoveFileExW         = "MoveFileExW";
static const char *N_WaitForSingleObjectEx = "WaitForSingleObjectEx";
static const char *N_GetFileTime         = "GetFileTime";
static const char *N_GetVolumeInformationW = "GetVolumeInformationW";
static const char *N_GetDiskFreeSpaceExW = "GetDiskFreeSpaceExW";
static const char *N_CreateToolhelp32Snapshot = "CreateToolhelp32Snapshot";

static ApiEnt g_apis[] = {
    { "GetDeviceInformationByFileHandle",   NULL },
    { "GetDeviceInformationByDeviceHandle", NULL },
    { "GetPartitionInfo",                   NULL },
    { "GlobalMemoryStatusEx",               NULL },
    { "GetSystemPowerStatus",               NULL },
    { "SetFilePointerEx",                   NULL },
    { "GetFileSizeEx",                      NULL },
    { "MoveFileExW",                        NULL },
    { "WaitForSingleObjectEx",              NULL },
    { "GetFileTime",                        NULL },
    { "GetVolumeInformationW",              NULL },
    { "GetDiskFreeSpaceExW",                NULL },
    /* trimmed SDK import libs do not cover these although IHU coredll exports them:
     * resolving dynamically turns a load-time death into census data (spec 4.0) */
    { "CreateToolhelp32Snapshot",           NULL },
    { "CloseToolhelp32Snapshot",            NULL },
    { "Process32First",                     NULL },
    { "Process32Next",                      NULL },
    { "Module32First",                      NULL },
    { "Module32Next",                       NULL },
    { "SetUnhandledExceptionFilter",        NULL },
    /* niche export - resolved dynamically so absence can never be a load-time
     * death (review H1); both historical name spellings tried by osinfo */
    { "GetUserKData",                       NULL },
    { "__GetUserKData",                     NULL },
    /* kfuncs.h inlines GetCurrentProcessId to __GetUserKData; call sites must use
     * this pointer instead (rule #1 - see README import note) */
    { "GetCurrentProcessId",                NULL },
    /* CE7 store manager (store.c resolves coredll first, storeapi.dll second;
     * absent here does NOT mean absent overall - see store_census section) */
    { "IsStorageManagerRunning",            NULL },
    { "OpenStore",                          NULL },
    { "FindFirstStore",                     NULL },
    { "FindNextStore",                      NULL },
    { "FindCloseStore",                     NULL },
    { "FindFirstPartition",                 NULL },
    { "FindNextPartition",                  NULL },
    { "FindClosePartition",                 NULL },
    { "OpenPartition",                      NULL },
    { 0, NULL }
};

void api_init(void)
{
    HMODULE core = GetModuleHandleW(L"coredll.dll");
    int i;
    if (!core) core = (HMODULE)LoadLibraryW(L"coredll.dll"); /* always mapped; belt */

    /* CE7's GetProcAddress takes WIDE names (headers map GetProcAddress->W).
     * Passing narrow char* here is what made the entire QD census read
     * "absent" - names were parsed as UTF-16 garbage. All census names are
     * ASCII, so convert with a plain loop (no MultiByteToWideChar import). */
    for (i = 0; g_apis[i].name; i++) {
        WCHAR wname[64];
        int j;
        for (j = 0; j < 63 && g_apis[i].name[j]; j++)
            wname[j] = (WCHAR)(unsigned char)g_apis[i].name[j];
        wname[j] = 0;
        g_apis[i].ptr = core ? (void *)GetProcAddress(core, wname) : NULL;
    }
}

void *api(const char *name)
{
    int i;
    for (i = 0; g_apis[i].name; i++) {
        const char *a = g_apis[i].name, *b = name;
        int same = 1;
        while (*a && *b) {
            char ca = *a, cb = *b;
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
            if (ca != cb) { same = 0; break; }
            a++; b++;
        }
        if (same && !*a && !*b) return g_apis[i].ptr;
    }
    return NULL;
}

void api_report(void)
{
    int i, ok = 0, absent = 0;
    rep_section("apisurface");
    rep_s("name_lookup", "wide (QE+)");     /* QD's all-absent census was a narrow-name bug */
    for (i = 0; g_apis[i].name; i++) {
        rep_s(g_apis[i].name, g_apis[i].ptr ? "resolved" : "absent");
        if (g_apis[i].ptr) ok++; else absent++;
    }
    rep_i("resolved_count", ok);
    rep_i("absent_count", absent);
}

void step_apisurface(void) { api_report(); }
