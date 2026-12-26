/* volumes.c - spec 4.4: volume enumeration + USB write self-test (crux-killer). */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

int   g_usb_selftest_ok = 0;
WCHAR g_usb_root[8][MAX_PATH];
int   g_usb_root_count = 0;

static const WCHAR *kPrefixes[] = { L"HDD", L"SD", L"UH", L"MMC", L"NAND", L"RAM" };

static BOOL name_matches_volume(const WCHAR *name)
{
    int p;
    for (p = 0; p < (int)(sizeof(kPrefixes) / sizeof(kPrefixes[0])); p++) {
        int i = 0;
        while (kPrefixes[p][i] && name[i] == kPrefixes[p][i]) i++;
        if (!kPrefixes[p][i]) {
            /* rest must be all digits */
            while (name[i]) {
                if (name[i] < L'0' || name[i] > L'9') return FALSE;
                i++;
            }
            if (i > (int)lstrlenW(kPrefixes[p])) return TRUE;
        }
    }
    return FALSE;
}

static void selftest_usb(const WCHAR *root)
{
    WCHAR path[MAX_PATH * 2];
    char tag[16];
    HANDLE h;
    unsigned char *chunk;
    unsigned long crc = 0, rd_crc = 0;
    DWORD wr = 0, rd = 0, i;
    int pass = 0;
    DWORD err = 0;

    w2u(root, tag, (int)sizeof(tag));

    lstrcpynW(path, root, MAX_PATH * 2);
    wcatW(path, MAX_PATH * 2, L"\\SensusProbe-selftest");
    if (!CreateDirectoryW(path, NULL)) {
        err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            rep_hex("selftest_mkdir_error", err);
            return;
        }
    }
    wcatW(path, MAX_PATH * 2, L"\\test.bin");

    chunk = (unsigned char *)malloc(65536);
    if (!chunk) { rep_err("selftest_alloc", 0); return; }
    for (i = 0; i < 65536; i++) chunk[i] = (unsigned char)(i * 31 + 7);

    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        rep_hex("selftest_create_error", GetLastError());
        free(chunk);
        return;
    }
    for (i = 0; i < 16; i++) {           /* 16 x 64 KiB = 1 MiB */
        if (!WriteFile(h, chunk, 65536, &wr, NULL) || wr != 65536) break;
        crc = crc32_update(crc, chunk, 65536);
    }
    FlushFileBuffers(h);
    CloseHandle(h);

    if (i == 16) {
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            pass = 1;
            while (pass) {
                if (!ReadFile(h, chunk, 65536, &rd, NULL) || rd == 0) break;
                rd_crc = crc32_update(rd_crc, chunk, rd);
            }
            pass = (rd_crc == crc);
            CloseHandle(h);
        } else {
            err = GetLastError();
        }
    } else {
        err = GetLastError();
    }

    {
        char key[40];
        lstrcpynA(key, "selftest_", (int)sizeof(key));
        lstrcpynA(key + strlen(key), tag, (int)(sizeof(key) - strlen(key)));
        rep_ok(key, pass);
        if (!pass && err) rep_hex("selftest_error", err);
    }

    DeleteFileW(path);
    path[lstrlenW(path) - 9] = 0; /* strip \test.bin -> dir */
    RemoveDirectoryW(path);

    if (pass && g_usb_root_count < 8) {
        lstrcpynW(g_usb_root[g_usb_root_count], root, MAX_PATH);
        g_usb_root_count++;
        g_usb_selftest_ok++;
    }
    free(chunk);
}

static void probe_volume(const WCHAR *root)
{
    typedef BOOL (WINAPI *PFN_GVI)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
    PFN_GVI pGVI = (PFN_GVI)api("GetVolumeInformationW");
    WCHAR volroot[MAX_PATH + 2];
    WCHAR name[64], fs[32], path[MAX_PATH];
    DWORD serial = 0, maxcomp = 0, flags = 0;
    ULARGE_INTEGER freeb, totalb, availb;
    char tag[16];
    DWORD attrib;

    lstrcpynW(volroot, root, MAX_PATH + 2);
    wcatW(volroot, MAX_PATH + 2, L"\\");
    w2u(root, tag, (int)sizeof(tag));

    rep_section(tag);

    name[0] = fs[0] = 0;
    if (!pGVI) {
        rep_s("get_volume_information", "api_absent");
    } else if (pGVI(volroot, name, 64, &serial, &maxcomp, &flags, fs, 32)) {
        rep_w("volume_name", name);
        rep_w("filesystem", fs);
        rep_hex("serial", serial);
        rep_i("max_component_len", (int)maxcomp);
        rep_hex("feature_flags", flags);
    } else {
        rep_err("get_volume_information", GetLastError());
    }
    attrib = GetFileAttributesW(volroot);
    if (attrib != INVALID_FILE_ATTRIBUTES)
        rep_ok("read_only", (attrib & FILE_ATTRIBUTE_READONLY) != 0);

    lstrcpynW(path, root, MAX_PATH);
    wcatW(path, MAX_PATH, L"\\");
    if (GetDiskFreeSpaceExW(path, &availb, &totalb, NULL)) {
        rep_ll("free_bytes", (LONGLONG)availb.QuadPart);
        rep_ll("total_bytes", (LONGLONG)totalb.QuadPart);
    } else {
        rep_err("get_disk_free_space_ex", GetLastError());
    }

    if (root[1] == L'U' && root[2] == L'H')
        selftest_usb(root);
}

void step_volumes(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;

    log_msg("volumes: root enumeration");
    rep_section("volumes_root");
    h = FindFirstFileW(L"\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) {
        rep_err("find_root", GetLastError());
        return;
    }
    do {
        WCHAR root[MAX_PATH + 4];
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.cFileName[0] == L'\\' || fd.cFileName[0] == L'.') continue;
        if (!name_matches_volume(fd.cFileName)) continue;
        root[0] = L'\\';
        lstrcpynW(root + 1, fd.cFileName, MAX_PATH);
        probe_volume(root);
        n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    rep_section("volumes_summary");
    rep_i("volume_count", n);
    rep_i("usb_selftest_ok", g_usb_selftest_ok);
}
