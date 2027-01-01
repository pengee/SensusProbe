/* packages.c - spec 4.9: inventory of \\HDD3\\Qt\\0x* and \\HDD3\\_Qt\\0x* incl.
 * ManifestFile.ini parse (UTF-16LE aware). Confirms 0x82 free, Qt-vs-_Qt,
 * and whether the SensusCapture reader DLLs actually landed. */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

static const WCHAR *kRoots[] = { L"\\HDD3\\Qt", L"\\HDD3\\_Qt" };

static const WCHAR *kWantKeys[] = {
    L"PackageID", L"ApplicationName", L"ApplicationVersion", L"PartNumber",
    L"ViewProcessName", L"AppStatus", L"QtVersionRequirement"
};

/* recursive size/count (bounded) */
static void walk_size(const WCHAR *dir, int depth, unsigned long long *bytes,
                      unsigned long *files, unsigned long *dirs)
{
    WCHAR pattern[2 * MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (depth > 5 || *files > 4000) return;
    lstrcpynW(pattern, dir, 2 * MAX_PATH);
    wcatW(pattern, 2 * MAX_PATH, L"\\*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        WCHAR child[2 * MAX_PATH];
        if (fd.cFileName[0] == L'.') continue;
        lstrcpynW(child, dir, 2 * MAX_PATH);
        wcatW(child, 2 * MAX_PATH, L"\\");
        wcatW(child, 2 * MAX_PATH, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            (*dirs)++;
            walk_size(child, depth + 1, bytes, files, dirs);
        } else {
            (*files)++;
            *bytes += (unsigned long long)fd.nFileSizeLow
                    | ((unsigned long long)fd.nFileSizeHigh << 32);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static WCHAR *my_wcschr(const WCHAR *s, WCHAR c)
{
    for (; *s; s++) if (*s == c) return (WCHAR *)s;
    return (WCHAR *)0;
}

static int ascii_ni_eq(const WCHAR *a, const WCHAR *b, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        WCHAR ca = a[i], cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca += (WCHAR)(L'a' - L'A');
        if (cb >= L'A' && cb <= L'Z') cb += (WCHAR)(L'a' - L'A');
        if (ca != cb) return 0;
    }
    return 1;
}

/* decode manifest bytes -> aligned, double-NUL-terminated WCHAR buffer (caller frees).
 * C3 fix: never alias (raw+2) as WCHAR* (odd address = ARM misaligned fault), never
 * leave the buffer unterminated, never feed unterminated ANSI to MultiByteToWideChar. */
static WCHAR *decode_manifest(const BYTE *raw, DWORD rd)
{
    const BYTE *p;
    size_t cch;
    WCHAR *wide;

    if (rd >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        p = raw + 2;
        cch = (rd - 2) / 2;
    } else if (rd >= 4 && raw[1] == 0 && raw[3] == 0) {
        p = raw;                       /* UTF-16LE without BOM */
        cch = rd / 2;
    } else {
        int n = MultiByteToWideChar(CP_ACP, 0, (LPCSTR)raw, (int)rd, NULL, 0);
        if (n <= 0) return NULL;
        wide = (WCHAR *)malloc((n + 2) * sizeof(WCHAR));
        if (!wide) return NULL;
        MultiByteToWideChar(CP_ACP, 0, (LPCSTR)raw, (int)rd, wide, n);
        wide[n] = 0;
        wide[n + 1] = 0;
        return wide;
    }
    wide = (WCHAR *)malloc((cch + 2) * sizeof(WCHAR));
    if (!wide) return NULL;
    if (cch) memcpy(wide, p, cch * sizeof(WCHAR));
    wide[cch] = 0;
    wide[cch + 1] = 0;
    return wide;
}

int manifest_extract(const BYTE *raw, DWORD rd, ManifestCb cb, void *ctx)
{
    WCHAR *wide;
    int k, hits = 0;

    if (!raw || rd < 4) return -1;
    wide = decode_manifest(raw, rd);
    if (!wide) return -1;

    for (k = 0; k < (int)(sizeof(kWantKeys) / sizeof(kWantKeys[0])); k++) {
        const WCHAR *p = wide;
        size_t klen = lstrlenW(kWantKeys[k]);
        while (*p) {
            const WCHAR *eol = my_wcschr(p, L'\n');
            size_t llen = eol ? (size_t)(eol - p) : wcslen(p);
            const WCHAR *line = p;
            while (llen && (*line == L' ' || *line == L'\r' || *line == L'\t')) { line++; llen--; }
            if (llen > klen && ascii_ni_eq(line, kWantKeys[k], (int)klen)) {
                const WCHAR *q = line + klen;
                WCHAR val[160];
                const WCHAR *v;
                int vi = 0;
                while (q < line + llen && (*q == L' ' || *q == L'\t')) q++;
                if (q < line + llen && *q == L'=') {
                    v = q + 1;
                    while (*v == L' ') v++;
                    while (*v && *v != L'\r' && *v != L'\n' && vi < 150) {
                        if (*v != L'"') val[vi++] = *v;
                        v++;
                    }
                    val[vi] = 0;
                    while (vi && (val[vi - 1] == L' ' || val[vi - 1] == L'"')) val[--vi] = 0;
                    cb(kWantKeys[k], val, ctx);
                    hits++;
                    break;
                }
            }
            if (!eol) break;
            p = eol + 1;
        }
    }
    free(wide);
    return hits;
}

static void manifest_cb(const WCHAR *key, const WCHAR *val, void *ctx)
{
    const char *tag = (const char *)ctx;
    char kbuf[200], ku[48];
    lstrcpynA(kbuf, tag, (int)sizeof(kbuf));
    lstrcpynA(kbuf + strlen(kbuf), "_", (int)(sizeof(kbuf) - strlen(kbuf)));
    w2u(key, ku, (int)sizeof(ku));
    lstrcpynA(kbuf + strlen(kbuf), ku, (int)(sizeof(kbuf) - strlen(kbuf)));
    rep_w(kbuf, val);
}

/* read one manifest file and emit its keys through manifest_extract */
static void parse_manifest(const WCHAR *path, const char *tag)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    BYTE *raw = NULL;
    DWORD rd = 0, size;

    if (h == INVALID_HANDLE_VALUE) {
        char key[140];
        lstrcpynA(key, tag, (int)sizeof(key));
        lstrcpynA(key + strlen(key), "_manifest_error", (int)(sizeof(key) - strlen(key)));
        rep_hex(key, GetLastError());
        return;
    }
    size = GetFileSize(h, NULL);
    if (size == 0 || size == 0xFFFFFFFF || size > 65536) { CloseHandle(h); return; }
    raw = (BYTE *)malloc(size + 4);
    if (!raw || !ReadFile(h, raw, size, &rd, NULL) || rd != size) {
        free(raw);
        CloseHandle(h);
        return;
    }
    CloseHandle(h);

    (void)manifest_extract(raw, rd, manifest_cb, (void *)tag);
    free(raw);
}

static int sibling_exists(const WCHAR *dir, const WCHAR *name)
{
    WCHAR path[2 * MAX_PATH];
    DWORD a;
    lstrcpynW(path, dir, 2 * MAX_PATH);
    wcatW(path, 2 * MAX_PATH, L"\\");
    wcatW(path, 2 * MAX_PATH, name);
    a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

void step_packages(void)
{
    int r;
    log_msg("packages: inventory Qt + _Qt");
    for (r = 0; r < 2; r++) {
        WCHAR pattern[2 * MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        char rootkey[40], ru[40];
        int entries = 0;

        w2u(kRoots[r], ru, (int)sizeof(ru));
        lstrcpynA(rootkey, "packages_", (int)sizeof(rootkey));
        lstrcpynA(rootkey + strlen(rootkey), ru + 1, (int)(sizeof(rootkey) - strlen(rootkey)));
        /* backslashes in key become \\ in json - escaping handled by rep */
        rep_section(rootkey);

        lstrcpynW(pattern, kRoots[r], 2 * MAX_PATH);
        wcatW(pattern, 2 * MAX_PATH, L"\\*");
        h = FindFirstFileW(pattern, &fd);
        if (h == INVALID_HANDLE_VALUE) {
            char key[64];
            lstrcpynA(key, "root_open_", (int)sizeof(key));
            lstrcpynA(key + strlen(key), ru, (int)(sizeof(key) - strlen(key)));
            rep_hex(key, GetLastError());
            continue;
        }
        do {
            WCHAR dir[2 * MAX_PATH], man[2 * MAX_PATH + 24];
            char tag[96], u[80];
            unsigned long long bytes = 0;
            unsigned long files = 0, dirs = 0;

            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (fd.cFileName[0] == L'.') continue;
            entries++;
            w2u(fd.cFileName, u, (int)sizeof(u));
            lstrcpynA(tag, "pkg_", (int)sizeof(tag));
            lstrcpynA(tag + strlen(tag), u, (int)(sizeof(tag) - strlen(tag)));

            lstrcpynW(dir, kRoots[r], 2 * MAX_PATH);
            wcatW(dir, 2 * MAX_PATH, L"\\");
            wcatW(dir, 2 * MAX_PATH, fd.cFileName);

            walk_size(dir, 0, &bytes, &files, &dirs);
            {
                char key[120];
                lstrcpynA(key, tag, (int)sizeof(key));
                lstrcpynA(key + strlen(key), "_files", (int)(sizeof(key) - strlen(key)));
                rep_i(key, (int)files);
                lstrcpynA(key, tag, (int)sizeof(key));
                lstrcpynA(key + strlen(key), "_dirs", (int)(sizeof(key) - strlen(key)));
                rep_i(key, (int)dirs);
                lstrcpynA(key, tag, (int)sizeof(key));
                lstrcpynA(key + strlen(key), "_bytes", (int)(sizeof(key) - strlen(key)));
                rep_ll(key, (LONGLONG)bytes);
            }
            if (sibling_exists(dir, L"data")) {
                char key[120]; lstrcpynA(key, tag, (int)sizeof(key));
                lstrcpynA(key + strlen(key), "_has_data", (int)(sizeof(key) - strlen(key)));
                rep_ok(key, 1);
            }
            if (sibling_exists(dir, L"SpaComponents")) {
                char key[120]; lstrcpynA(key, tag, (int)sizeof(key));
                lstrcpynA(key + strlen(key), "_has_spacomponents", (int)(sizeof(key) - strlen(key)));
                rep_ok(key, 1);
            }
            if (sibling_exists(dir, L"languages")) {
                char key[120]; lstrcpynA(key, tag, (int)sizeof(key));
                lstrcpynA(key + strlen(key), "_has_languages", (int)(sizeof(key) - strlen(key)));
                rep_ok(key, 1);
            }

            /* manifest at 0x*\ or 0x*\app\ */
            lstrcpynW(man, dir, 2 * MAX_PATH + 24);
            wcatW(man, 2 * MAX_PATH + 24, L"\\ManifestFile.ini");
            if (GetFileAttributesW(man) != INVALID_FILE_ATTRIBUTES) {
                parse_manifest(man, tag);
            } else {
                lstrcpynW(man, dir, 2 * MAX_PATH + 24);
                wcatW(man, 2 * MAX_PATH + 24, L"\\app\\ManifestFile.ini");
                if (GetFileAttributesW(man) != INVALID_FILE_ATTRIBUTES) {
                    char tag2[110];
                    lstrcpynA(tag2, tag, (int)sizeof(tag2));
                    lstrcpynA(tag2 + strlen(tag2), "_app", (int)(sizeof(tag2) - strlen(tag2)));
                    parse_manifest(man, tag2);
                }
            }
            /* reader DLL landing check (Q0 tail): any .exe/.dll names under this pkg */
            if (entries <= 16) {
                /* cheap marker: record first exe seen in app dir */
                WCHAR pp[2 * MAX_PATH + 8];
                WIN32_FIND_DATAW pd;
                HANDLE hp;
                lstrcpynW(pp, dir, 2 * MAX_PATH + 8);
                wcatW(pp, 2 * MAX_PATH + 8, L"\\*.*");
                hp = FindFirstFileW(pp, &pd);
                if (hp != INVALID_HANDLE_VALUE) {
                    int n = 0;
                    do {
                        if (n >= 24) break;
                        if (!(pd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                            char key[140];
                            lstrcpynA(key, tag, (int)sizeof(key));
                            lstrcpynA(key + strlen(key), "_f", (int)(sizeof(key) - strlen(key)));
                            { char num[8]; u32s((unsigned)n, num);
                              lstrcpynA(key + strlen(key), num, (int)(sizeof(key) - strlen(key))); }
                            rep_w(key, pd.cFileName);
                            n++;
                        }
                    } while (FindNextFileW(hp, &pd));
                    FindClose(hp);
                }
            }
        } while (FindNextFileW(h, &fd) && entries < 40);
        FindClose(h);
        {
            char key[64];
            lstrcpynA(key, "entry_count_", (int)sizeof(key));
            lstrcpynA(key + strlen(key), ru, (int)(sizeof(key) - strlen(key)));
            rep_i(key, entries);
        }
    }
}
