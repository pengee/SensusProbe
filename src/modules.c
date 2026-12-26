/* modules.c - spec 4.5: key-DLL census (existence/size/time in \Windows vs \SD2\APL)
 * + own module list + attempted cross-process snapshot of the storage driver host
 * (device.exe) for twcache/mmc load addresses (3.0 pinned them: E3). */
#include "sp.h"
#include <string.h>
#include <tlhelp32.h>

static const WCHAR *kCensus[] = {
    L"twcache.dll", L"mmc.dll", L"DRF.dll", L"flashlite4_arm.dll", L"wceshunt.dll",
    L"RemoteAccessLib.dll", L"InstallDataValidationLib.dll", L"bsPatchLib.dll",
    L"dnssd.dll", L"IVIExtension.dll", L"QtVictoriaIF.dll", L"Qt5Core.dll",
    L"DTS.exe", L"MapUpdate.exe", L"OTAManager.exe"
};
static const WCHAR *kDirs[] = { L"\\Windows", L"\\SD2\\APL" };

/* captured by the procs step (runs first) */
extern WCHAR g_proc_names[64][64];
extern DWORD g_pids[64];
extern int   g_pid_count;

static int find_pid_by_name(const WCHAR *name)
{
    int i;
    for (i = 0; i < g_pid_count; i++)
        if (lstrcmpiW(g_proc_names[i], name) == 0)
            return i;
    return -1;
}

void step_modules(void)
{
    typedef HANDLE (WINAPI *PFN_CTS)(DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_CTT)(HANDLE);
    typedef BOOL (WINAPI *PFN_M32)(HANDLE, LPMODULEENTRY32);
    PFN_CTS pCTS = (PFN_CTS)api("CreateToolhelp32Snapshot");
    PFN_CTT pCTT = (PFN_CTT)api("CloseToolhelp32Snapshot");
    PFN_M32 pFirst = (PFN_M32)api("Module32First");
    PFN_M32 pNext = (PFN_M32)api("Module32Next");
    int f, d, i;

    rep_section("dll_census");
    for (f = 0; f < (int)(sizeof(kCensus) / sizeof(kCensus[0])); f++) {
        for (d = 0; d < (int)(sizeof(kDirs) / sizeof(kDirs[0])); d++) {
            WCHAR path[MAX_PATH];
            WIN32_FIND_DATAW fd;
            HANDLE hf;
            char file[80], dir[40], key[160], key2[176];

            lstrcpynW(path, kDirs[d], MAX_PATH);
            wcatW(path, MAX_PATH, L"\\");
            wcatW(path, MAX_PATH, kCensus[f]);
            hf = FindFirstFileW(path, &fd);
            if (hf == INVALID_HANDLE_VALUE) continue;
            FindClose(hf);

            w2u(kCensus[f], file, (int)sizeof(file));
            w2u(kDirs[d], dir, (int)sizeof(dir));

            lstrcpynA(key, "found_", (int)sizeof(key));
            lstrcpynA(key + strlen(key), dir, (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), "/", (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), file, (int)(sizeof(key) - strlen(key)));
            {
                char t[24];
                fmt_filetime_str(&fd.ftLastWriteTime, t, (int)sizeof(t));
                rep_s(key, t);
            }
            lstrcpynA(key2, "bytes_", (int)sizeof(key2));
            lstrcpynA(key2 + strlen(key2), dir, (int)(sizeof(key2) - strlen(key2)));
            lstrcpynA(key2 + strlen(key2), "/", (int)(sizeof(key2) - strlen(key2)));
            lstrcpynA(key2 + strlen(key2), file, (int)(sizeof(key2) - strlen(key2)));
            rep_ll(key2, (LONGLONG)fd.nFileSizeLow | ((LONGLONG)fd.nFileSizeHigh << 32));
        }
    }

    /* own modules (always allowed) */
    rep_section("modules_own");
    if (!pCTS || !pFirst || !pNext) {
        rep_s("toolhelp", "api_absent");
        return;
    }
    {
        /* pid via runtime resolve (never the kfuncs inline - see rule #1); on CE a 0
         * th32ProcessID means the calling process anyway, so both paths are correct */
        DWORD (WINAPI *pGetPid)(void) = (DWORD(WINAPI *)(void))api("GetCurrentProcessId");
        DWORD ownPid = pGetPid ? pGetPid() : 0;
        HANDLE hs = pCTS(TH32CS_SNAPMODULE, ownPid);
        if (hs == INVALID_HANDLE_VALUE) {
            rep_err("snapshot_own", GetLastError());
        } else {
            MODULEENTRY32 me;
            int n = 0;
            memset(&me, 0, sizeof(me));
            me.dwSize = sizeof(me);
            if (pFirst(hs, &me)) {
                do {
                    char key[24];
                    if (n >= 80) break;
                    u16key(key, "m", n);
                    rep_w(key, me.szModule);
                    n++;
                } while (pNext(hs, &me));
            }
            rep_i("own_module_count", n);
            if (pCTT) pCTT(hs);
        }
    }

    /* cross-process attempt on known storage-stack hosts - E3 evidence if allowed */
    rep_section("modules_cross");
    {
        static const WCHAR *kTargets[] = { L"device.exe", L"filesys.exe" };
        int tried = 0, allowed = 0, t;
        for (t = 0; t < (int)(sizeof(kTargets) / sizeof(kTargets[0])); t++) {
            int idx = find_pid_by_name(kTargets[t]);
            HANDLE hs;
            MODULEENTRY32 me;
            char name[40], num[12];
            if (idx < 0) continue;
            tried++;
            w2u(kTargets[t], name, (int)sizeof(name));

            hs = pCTS(TH32CS_SNAPMODULE, g_pids[idx]);
            if (hs == INVALID_HANDLE_VALUE) {
                char key[96];
                lstrcpynA(key, "snapshot_fail_", (int)sizeof(key));
                lstrcpynA(key + strlen(key), name, (int)(sizeof(key) - strlen(key)));
                rep_hex(key, GetLastError());
                continue;
            }
            allowed++;
            memset(&me, 0, sizeof(me));
            me.dwSize = sizeof(me);
            if (pFirst(hs, &me)) {
                int n = 0;
                char key[120];
                do {
                    if (n >= 400) break;
                    if (lstrcmpiW(me.szModule, L"twcache.dll") == 0 ||
                        lstrcmpiW(me.szModule, L"mmc.dll") == 0 ||
                        lstrcmpiW(me.szModule, L"DRF.dll") == 0 ||
                        lstrcmpiW(me.szModule, L"flashlite4_arm.dll") == 0) {
                        char u[80];
                        w2u(me.szModule, u, (int)sizeof(u));
                        lstrcpynA(key, "base_", (int)sizeof(key));
                        lstrcpynA(key + strlen(key), name, (int)(sizeof(key) - strlen(key)));
                        lstrcpynA(key + strlen(key), "_", (int)(sizeof(key) - strlen(key)));
                        lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key)));
                        rep_hex(key, (unsigned)(DWORD_PTR)me.modBaseAddr);
                        lstrcpynA(key, "basemods_", (int)sizeof(key));
                        lstrcpynA(key + strlen(key), name, (int)(sizeof(key) - strlen(key)));
                        lstrcpynA(key + strlen(key), "_", (int)(sizeof(key) - strlen(key)));
                        lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key)));
                        rep_ll(key, (LONGLONG)me.modBaseSize);
                    }
                    n++;
                } while (pNext(hs, &me));
                lstrcpynA(key, "module_count_", (int)sizeof(key));
                lstrcpynA(key + strlen(key), name, (int)(sizeof(key) - strlen(key)));
                rep_i(key, n);
            } else {
                char key[96];
                lstrcpynA(key, "module_first_fail_", (int)sizeof(key));
                lstrcpynA(key + strlen(key), name, (int)(sizeof(key) - strlen(key)));
                rep_hex(key, GetLastError());
            }
            if (pCTT) pCTT(hs);
        }
        rep_i("cross_snapshots_attempted", tried);
        rep_i("cross_snapshots_allowed", allowed);
        if (tried && !allowed)
            rep_s("cross_snapshot_verdict", "restricted (E3 -> M1.5 collector covers)");
    }
}
