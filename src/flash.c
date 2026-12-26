/* flash.c - spec 4.3: DRF* NOR probing + VirtualQuery mapping survey (no dereference)
 * + driver-file census. NOR gates N2/N3/N5/N6 answered here (registry in registry.c). */
#include "sp.h"
#include <string.h>

static const WCHAR *kDriverDirs[] = { L"\\Windows", L"\\SD2\\APL" };
static const WCHAR *kDriverFiles[] = { L"DRF.dll", L"twcache.dll", L"mmc.dll" };

static void probe_drf(int index)
{
    WCHAR dev[8];
    char tag[16];
    int n = 0, mode;
    HANDLE h;
    int share_modes[] = { FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_SHARE_READ, 0 };
    const char *mode_name[] = { "share_rw", "share_read", "exclusive" };
    DWORD mode_err[3];

    dev[n++] = L'D'; dev[n++] = L'R'; dev[n++] = L'F';
    dev[n++] = (WCHAR)(L'0' + index % 10);
    dev[n++] = L':';
    dev[n] = 0;
    w2u(dev, tag, (int)sizeof(tag));

    rep_section(tag);
    for (mode = 0; mode < 3; mode++) {
        h = CreateFileW(dev, GENERIC_READ, share_modes[mode], NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
        mode_err[mode] = GetLastError();
        if (h != INVALID_HANDLE_VALUE) break;
    }
    if (h == INVALID_HANDLE_VALUE) {
        rep_s("open", "fail_all_modes");
        rep_hex("err_share_rw", mode_err[0]);
        rep_hex("err_share_read", mode_err[1]);
        rep_hex("err_exclusive", mode_err[2]);
        return;
    }
    rep_s("open", mode_name[mode]);
    probe_block_handle(h, tag);
    CloseHandle(h);
}

static void survey_region(LONGLONG from, LONGLONG to, LONGLONG step,
                          int cap, const char *label)
{
    MEMORY_BASIC_INFORMATION mbi;
    LONGLONG a;
    int found = 0;

    for (a = from; a < to && found < cap; ) {
        SIZE_T r = VirtualQuery((LPCVOID)(DWORD_PTR)a, &mbi, sizeof(mbi));
        if (r == 0) { a += step; continue; }
        if (mbi.State != MEM_FREE) {
            Buf b; buf_init(&b);
            buf_s(&b, label);
            buf_s(&b, " base=");
            buf_x(&b, (unsigned)(DWORD_PTR)mbi.BaseAddress);
            buf_s(&b, " size=");
            {
                static const char hx[] = "0123456789abcdef";
                unsigned long s = (unsigned long)mbi.RegionSize;
                int i, started = 0;
                buf_s(&b, "0x");
                for (i = 28; i >= 0; i -= 4) {
                    unsigned nib = (s >> i) & 0xF;
                    if (nib || started || i == 0) { buf_c(&b, hx[nib]); started = 1; }
                }
            }
            buf_s(&b, " state=");
            buf_s(&b, mbi.State == MEM_COMMIT ? "commit" : mbi.State == MEM_RESERVE ? "reserve" : "?");
            buf_s(&b, " protect=");
            buf_x(&b, (unsigned)mbi.Protect);
            buf_s(&b, " type=");
            buf_s(&b, mbi.Type == MEM_IMAGE ? "image" : mbi.Type == MEM_MAPPED ? "mapped"
                                         : mbi.Type == MEM_PRIVATE ? "private" : "0");
            if (b.p) rep_note(b.p);
            buf_free(&b);
            found++;
            a = (LONGLONG)(DWORD_PTR)mbi.BaseAddress + (LONGLONG)mbi.RegionSize;
            if (a <= from) a += step;
        } else {
            a += (mbi.RegionSize && mbi.RegionSize > (SIZE_T)step) ? (LONGLONG)mbi.RegionSize : step;
        }
    }
    {
        char key[48];
        lstrcpynA(key, "survey_", (int)sizeof(key));
        lstrcpynA(key + strlen(key), label, (int)(sizeof(key) - strlen(key)));
        rep_i(key, found);
    }
}

void step_flash(void)
{
    int i, d, f;
    log_msg("flash: DRF 0..7 + mapping survey + driver files");

    for (i = 0; i < 8; i++) {
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) return;
        probe_drf(i);
    }

    rep_section("mapping_survey");
    /* dense window around the 3.0 NOR mapping (0xCEB10000 + 8 MiB) */
    survey_region(0xCEB00000LL, 0xCEC00000LL, 0x10000LL, 64, "dense_ceb");
    /* coarse device-space grid to locate whatever 3.2 uses instead */
    survey_region(0x80000000LL, 0xE0000000LL, 0x200000LL, 192, "grid");

    rep_section("flash_driver_files");
    for (f = 0; f < (int)(sizeof(kDriverFiles) / sizeof(kDriverFiles[0])); f++) {
        for (d = 0; d < (int)(sizeof(kDriverDirs) / sizeof(kDriverDirs[0])); d++) {
            WCHAR path[MAX_PATH];
            WIN32_FIND_DATAW fd;
            HANDLE hf;
            char key[64];
            w2u(kDriverDirs[d], key, (int)sizeof(key));
            /* key like "windows_drf_dll" would be nicer; keep raw for faithfulness */
            lstrcpynW(path, kDriverDirs[d], MAX_PATH);
            wcatW(path, MAX_PATH, L"\\");
            wcatW(path, MAX_PATH, kDriverFiles[f]);
            hf = FindFirstFileW(path, &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                char t[24];
                char k[96];
                FindClose(hf);
                fmt_filetime_str(&fd.ftLastWriteTime, t, (int)sizeof(t));
                lstrcpynA(k, "present_", (int)sizeof(k));
                lstrcpynA(k + strlen(k), key, (int)(sizeof(k) - strlen(k)));
                lstrcpynA(k + strlen(k), "\\", (int)(sizeof(k) - strlen(k)));
                { char u[80]; w2u(kDriverFiles[f], u, (int)sizeof(u));
                  lstrcpynA(k + strlen(k), u, (int)(sizeof(k) - strlen(k))); }
                rep_s(k, t);
                { char k2[96]; char sz[32];
                  lstrcpynA(k2, "size_", (int)sizeof(k2));
                  lstrcpynA(k2 + strlen(k2), key, (int)(sizeof(k2) - strlen(k2)));
                  lstrcpynA(k2 + strlen(k2), "\\", (int)(sizeof(k2) - strlen(k2)));
                  { char u[80]; w2u(kDriverFiles[f], u, (int)sizeof(u));
                    lstrcpynA(k2 + strlen(k2), u, (int)(sizeof(k2) - strlen(k2))); }
                  (void)sz;
                  rep_ll(k2, (LONGLONG)fd.nFileSizeLow | ((LONGLONG)fd.nFileSizeHigh << 32)); }
            }
        }
    }

    /* loadable-as-datafile census (no code executes) - "driver loadable" signal */
    for (f = 0; f < (int)(sizeof(kDriverFiles) / sizeof(kDriverFiles[0])); f++) {
        for (d = 0; d < (int)(sizeof(kDriverDirs) / sizeof(kDriverDirs[0])); d++) {
            WCHAR path[MAX_PATH];
            HMODULE hm;
            char key[96], u[64], du[40];
            lstrcpynW(path, kDriverDirs[d], MAX_PATH);
            wcatW(path, MAX_PATH, L"\\");
            wcatW(path, MAX_PATH, kDriverFiles[f]);
            /* full path on purpose: a bare basename hits the app dir first
             * (self-collision, review M2) and never checks \SD2\APL */
            hm = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
            w2u(kDriverFiles[f], u, (int)sizeof(u));
            w2u(kDriverDirs[d], du, (int)sizeof(du));
            lstrcpynA(key, "datafile_load_", (int)sizeof(key));
            lstrcpynA(key + strlen(key), du, (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), "/", (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key)));
            rep_ok(key, hm != NULL);
            if (hm) FreeLibrary(hm);
        }
    }
}
