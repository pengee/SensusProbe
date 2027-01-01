/* procs.c - spec 4.7: process names only (+ generation markers). Pids are kept
 * in-process only (for the modules cross-snapshot); never leave the unit. */
#include "sp.h"
#include <string.h>
#include <tlhelp32.h>

WCHAR g_proc_names[64][64];
DWORD g_pids[64];
int   g_pid_count = 0;

static const WCHAR *kMarkers[] = {
    L"QtArbiter.exe", L"DTS.exe", L"MapUpdate.exe", L"OTAManager.exe",
    L"AndroidAuto.exe", L"DiPO.exe", L"HMIManager.exe", L"device.exe", L"filesys.exe"
};

void step_procs(void)
{
    typedef HANDLE (WINAPI *PFN_CTS)(DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_CTT)(HANDLE);
    typedef BOOL (WINAPI *PFN_P32F)(HANDLE, LPPROCESSENTRY32);
    PFN_CTS pCTS = (PFN_CTS)api("CreateToolhelp32Snapshot");
    PFN_CTT pCTT = (PFN_CTT)api("CloseToolhelp32Snapshot");
    PFN_P32F pFirst = (PFN_P32F)api("Process32First");
    PFN_P32F pNext = (PFN_P32F)api("Process32Next");
    HANDLE hs;
    PROCESSENTRY32 pe;
    int n = 0;

    rep_section("processes");
    if (!pCTS || !pFirst || !pNext) {
        rep_s("toolhelp", "api_absent");
        return;
    }
    hs = pCTS(TH32CS_SNAPPROCESS, 0);
    if (hs == INVALID_HANDLE_VALUE) {
        rep_err("snapshot_process", GetLastError());
        return;
    }
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (pFirst(hs, &pe)) {
        do {
            int m;
            if (n < 64) {
                lstrcpynW(g_proc_names[g_pid_count], pe.szExeFile, 64);
                g_pids[g_pid_count] = pe.th32ProcessID;
                g_pid_count++;
            }
            {
                char key[24];
                u16key(key, "proc", n);
                rep_w(key, pe.szExeFile);
            }
            for (m = 0; m < (int)(sizeof(kMarkers) / sizeof(kMarkers[0])); m++) {
                if (kMarkers[m] && lstrcmpiW(pe.szExeFile, kMarkers[m]) == 0) {
                    char mk[64], u[80];
                    w2u(kMarkers[m], u, (int)sizeof(u));
                    lstrcpynA(mk, "running_", (int)sizeof(mk));
                    lstrcpynA(mk + strlen(mk), u, (int)(sizeof(mk) - strlen(mk)));
                    rep_ok(mk, 1);
                    kMarkers[m] = (WCHAR *)0; /* once */
                }
            }
            n++;
        } while (pNext(hs, &pe) && n < 400);
    }
    rep_i("process_count", n);
    if (pCTT) pCTT(hs);
}
