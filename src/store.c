/* store.c - QJ: CE7 Store Manager census - METADATA-ONLY BY DEFAULT.
 *
 * QI FIELD INCIDENT (2026-12-25): first census called OpenPartition + ReadFile
 * on mounted partitions and the IHU REBOOTED mid-census (kernel/server-side -
 * in-process SEH cannot and need not catch it). QJ therefore:
 *   1) gates every escalation behind a level from SensusProbe-cfg.txt on the
 *      stick (default level 0 = safe metadata walk), and
 *   2) logs a breadcrumb BEFORE every external call family, so if a level
 *      hard-crashes the unit, the last line of SensusProbe-run.txt names the
 *      exact call - the bisect advances by editing the stick file, no reflash.
 *
 * LEVELS (cfg key: level=N):
 *   0  FindFirstStore/FindNextStore walk + report store metadata   (default)
 *   1  + OpenStore + FindFirstPartition/Next (partition metadata)
 *   2  + OpenPartition + GetPartitionInfo (handle, close; no reads)
 *   3  + raw reads (head crc, 16-sector head blob, tail/GPT-backup) on
 *      UNMOUNTED partitions only
 *   4  + raw reads on MOUNTED partitions too (QI behavior - known to have
 *      rebooted the unit once; explicit opt-in only)
 * cfg key "nostore=1" skips the census entirely (kill-switch if even the
 * metadata walk proves fatal).
 *
 * HARD READ-ONLY CONTRACT regardless of level: no Mount/Dismount/Format/
 * Create/Delete/Rename/SetPartitionAttributes anywhere; partition handles are
 * only ReadFile'd - never written.
 *
 * AUTO-GUARD (default ON since pre-flash QK revision): stores that are
 * obviously hostile/pointless are never escalated (level>=1) even if the
 * level allows it - detection from level-0 metadata only (no extra calls):
 *   - zero geometry (sectors==0 or bytes_per_sector==0): no media present
 *     (DSK4 optical drive reported exactly this in the QJ level-0 run)
 *   - optical device type bits (DVD/CDROM/ATAPI): proven-dead data path,
 *     prime OpenStore crash suspect
 * Reason is reported per store as escalation: skipped_auto_*. Escape hatch:
 * cfg 'autoguard=0' re-enables full manual control; 'skip=' remains for
 * targeted overrides of killers auto-detection cannot name (e.g. skip=DSK0).
 *
 * Compiled with UNICODE/_UNICODE (see CMakeLists): storemgr.h structs carry
 * TCHAR arrays and the OS store manager was built TCHAR=WCHAR, so this TU must
 * mirror that or every cbSize/layout check fails.
 */
#include "sp.h"
#include <stdlib.h>
#include <string.h>
#include <storemgr.h>

typedef HANDLE (WINAPI *FN_OPENSTORE)(LPCTSTR);
typedef HANDLE (WINAPI *FN_FINDFIRSTSTORE)(PSTOREINFO);
typedef BOOL (WINAPI *FN_FINDNEXTSTORE)(HANDLE, PSTOREINFO);
typedef BOOL (WINAPI *FN_FINDCLOSESTORE)(HANDLE);
typedef HANDLE (WINAPI *FN_FINDFIRSTPART)(HANDLE, PPARTINFO);
typedef BOOL (WINAPI *FN_FINDNEXTPART)(HANDLE, PPARTINFO);
typedef BOOL (WINAPI *FN_FINDCLOSEPART)(HANDLE);
typedef HANDLE (WINAPI *FN_OPENPART)(HANDLE, LPCTSTR);
typedef BOOL (WINAPI *FN_GETPARTINFO)(HANDLE, PPARTINFO);
typedef BOOL (WINAPI *FN_ISSMRUNNING)(void);

static int g_store_level = 0;
/* skip list: store names whose escalation (level>=1) must be bypassed
 * (cfg key: skip=NAME[,NAME...]; level-0 metadata always runs - proven safe) */
static char g_skip[8][24];
static int g_skip_n = 0;
static int g_autoguard = 1;   /* cfg autoguard=0 -> off; see header */

/* level-0 metadata decides it: returns report-string reason to not escalate, or 0 */
static const char *auto_guard_reason(unsigned __int64 sectors, DWORD bps,
                                     DWORD dtype, DWORD dflags)
{
    (void)dflags;  /* READONLY|MEDIASENSE tracked but zero-geometry is the robust test */
    if (!sectors || !bps) return "skipped_auto_no_media";
    if (dtype & ((1u << 8) | (1u << 9) | (1u << 4)))  /* DVD | CDROM | ATAPI */
        return "skipped_auto_optical";
    return 0;
}

static int skip_hit(const char *dev_san)
{
    int i;
    for (i = 0; i < g_skip_n; i++) {
        char norm[24];
        int n = 0;
        const char *a = dev_san;
        const char *b = g_skip[i];
        /* normalize dev name: uppercase, drop trailing '_' (was ':') */
        while (*a && n < 23) {
            char c = *a++;
            if (c >= 'a' && c <= 'z') c = (char)(c - 32);
            if (c == '_' && *a == 0) break;   /* trailing ':' artifact -> drop */
            norm[n++] = c;
        }
        norm[n] = 0;
        {
            int k;
            for (k = 0; ; k++) {
                char cb = b[k];
                if (cb >= 'a' && cb <= 'z') cb = (char)(cb - 32);
                if (norm[k] != cb) break;
                if (cb == 0) return 1;        /* exact match both strings ended */
            }
        }
    }
    return 0;
}

/* ---------------- helpers ---------------- */

static void w2u8(const WCHAR *w, char *d, int n)
{
    d[0] = 0;
    if (w && w[0]) WideCharToMultiByte(CP_UTF8, 0, w, -1, d, n, NULL, NULL);
}

static void san(char *s)
{
    for (; *s; s++)
        if (*s == ':' || *s == '\\' || *s == '/' || *s == ' ') *s = '_';
}

static void kbuild(char *out, int n, const char *p1, int num, const char *p2)
{
    int len;
    lstrcpynA(out, p1, n);
    len = (int)strlen(out);
    if (num >= 0 && len < n - 1) {
        char nn[8];
        u32s((unsigned)num, nn);
        lstrcpynA(out + len, nn, n - len);
        len = (int)strlen(out);
    }
    if (p2 && len < n - 1)
        lstrcpynA(out + len, p2, n - len);
}

/* CE7 trimmed coredll.lib lacks lstrcpyA/lstrcatA/lstrcmpA - local helpers
 * with the C1-safe contract (cch = remaining capacity at dst) */
static void sappW(WCHAR *d, int cap, const WCHAR *s)
{
    int l = (int)lstrlenW(d), k = 0;
    while (s[k] && l < cap - 1) d[l++] = s[k++];
    d[l] = 0;
}
static void scpy(char *d, int n, const char *s) { lstrcpynA(d, s, n); }
static void sapp(char *d, int n, const char *s)
{
    int l = (int)strlen(d);
    if (l < n - 1) lstrcpynA(d + l, s, n - l);
}
static int seq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static void *sres(HMODULE hApi, const char *nm, const char **src_out)
{
    void *p = api(nm);
    if (p) { *src_out = "coredll"; return p; }
    if (hApi) {
        WCHAR w[64];
        int j;
        for (j = 0; j < 63 && nm[j]; j++) w[j] = (WCHAR)nm[j];
        w[j] = 0;
        p = (void *)GetProcAddress(hApi, w);   /* UNICODE TU -> GetProcAddressW */
        if (p) { *src_out = "storeapi"; return p; }
    }
    *src_out = "absent";
    return NULL;
}

static void ft_ll(const char *key, FILETIME ft)
{
    rep_ll(key, ((LONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
}

/* cfg on any \UHn (simple key=value lines, '#' comments): level=N, nostore=1 */
static void load_cfg(void)
{
    WCHAR path[48];
    char line[128], msg[160];
    int n;

    lstrcpynW(path, L"\\UH", 4);
    for (n = 0; n < 16; n++) {
        WCHAR num[8];
        int j = 0, i = n;
        WCHAR wpath[48];
        HANDLE h;
        DWORD rd = 0;

        if (i >= 10) num[j++] = (WCHAR)(L'0' + i / 10);
        num[j++] = (WCHAR)(L'0' + i % 10);
        num[j] = 0;
        lstrcpynW(wpath, path, (int)(sizeof(wpath) / sizeof(WCHAR)));
        sappW(wpath, (int)(sizeof(wpath) / sizeof(WCHAR)), num);
        sappW(wpath, (int)(sizeof(wpath) / sizeof(WCHAR)), L"\\SensusProbe-cfg.txt");

        h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        w2u8(wpath, msg, (int)sizeof(msg));
        sapp(msg, (int)sizeof(msg), ": found");
        log_msg(msg);
        while (ReadFile(h, line, sizeof(line) - 1, &rd, NULL) && rd > 0) {
            char *eq, *val;
            line[rd] = 0;
            /* first line only parsing is enough: cfg is small, read whole-file
             * lazily - keep it simple: scan buffer for tokens each chunk */
            for (eq = line; *eq; ) {
                while (*eq == ' ' || *eq == '\r' || *eq == '\n' || *eq == '\t') eq++;
                if (!*eq) break;
                if (*eq == '#') { while (*eq && *eq != '\n') eq++; continue; }
                val = eq;
                while (*val && *val != '=' && *val != '\n') val++;
                if (*val == '=') {
                    *val = 0; val++;
                    if (seq(eq, "level") == 0)
                        g_store_level = atoi(val);
                    else if (seq(eq, "nostore") == 0 && atoi(val) != 0)
                        g_store_level = -1;
                    else if (seq(eq, "autoguard") == 0)
                        g_autoguard = atoi(val) != 0;
                    else if (seq(eq, "skip") == 0) {
                        while (*val == ' ') val++;
                        while (*val && *val != '\r' && *val != '\n' && *val != '#'
                               && g_skip_n < 8) {
                            int j = 0;
                            while (*val && *val != ',' && *val != '\r' && *val != '\n'
                                   && *val != ' ' && j < 23)
                                g_skip[g_skip_n][j++] = *val++;
                            g_skip[g_skip_n][j] = 0;
                            if (j > 0) g_skip_n++;
                            while (*val == ',' || *val == ' ') val++;
                        }
                    }
                } else break;
                eq = val;
            }
        }
        CloseHandle(h);
        { char b[48]; scpy(b, (int)sizeof(b), "cfg: level="); u32s((unsigned)(g_store_level < 0 ? 0 : g_store_level), b + strlen(b));
          if (g_store_level < 0) scpy(b, (int)sizeof(b), "cfg: nostore=1"); log_msg(b); }
        if (g_skip_n > 0) {
            char b[48]; scpy(b, (int)sizeof(b), "cfg: skip entries=");
            u32s((unsigned)g_skip_n, b + strlen(b)); log_msg(b);
        }
        if (!g_autoguard) log_msg("cfg: autoguard=0 (manual mode)");
        return; /* first cfg found wins */
    }
}

/* ---------------- reporting ---------------- */

static void report_part(int idx, const PPARTINFO pi, DWORD bps)
{
    char key[96], tmp[96];

    w2u8(pi->szPartitionName, tmp, (int)sizeof(tmp));
    kbuild(key, (int)sizeof(key), "part", idx, "_name");   rep_s(key, tmp);
    kbuild(key, (int)sizeof(key), "part", idx, "_sectors"); rep_ll(key, (LONGLONG)pi->snNumSectors);
    kbuild(key, (int)sizeof(key), "part", idx, "_bytes");
    rep_ll(key, (LONGLONG)pi->snNumSectors * (LONGLONG)(bps ? bps : 512));
    w2u8(pi->szFileSys, tmp, (int)sizeof(tmp));
    kbuild(key, (int)sizeof(key), "part", idx, "_fs");     rep_s(key, tmp);
    w2u8(pi->szVolumeName, tmp, (int)sizeof(tmp));
    kbuild(key, (int)sizeof(key), "part", idx, "_volume"); rep_s(key, tmp);
    kbuild(key, (int)sizeof(key), "part", idx, "_attrs");  rep_hex(key, pi->dwAttributes);
    kbuild(key, (int)sizeof(key), "part", idx, "_type");   rep_hex(key, pi->bPartType);
    kbuild(key, (int)sizeof(key), "part", idx, "_created_ft"); ft_ll(key, pi->ftCreated);
}

/* raw trial on an OpenPartition handle; caller guarantees level + mount state */
static void part_raw_trial(const char *dev_san, const char *pname_san,
                           FN_GETPARTINFO pPartInfo, HANDLE hPart,
                           ULONGLONG sectors)
{
    char key[208], msg[224];
    unsigned char *buf;
    DWORD got = 0;

    scpy(msg, (int)sizeof(msg), "store breadcrumb: READ ");
    lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
    lstrcpynA(msg + strlen(msg), "/", (int)(sizeof(msg) - strlen(msg)));
    lstrcpynA(msg + strlen(msg), pname_san, (int)(sizeof(msg) - strlen(msg)));
    log_msg(msg);

    kbuild(key, (int)sizeof(key), "raw_open_", -1, pname_san);
    rep_ok(key, 1);

    if (pPartInfo) {
        PARTINFO pi2;
        memset(&pi2, 0, sizeof(pi2));
        pi2.cbSize = sizeof(pi2);
        kbuild(key, (int)sizeof(key), "raw_getinfo_", -1, pname_san);
        rep_ok(key, pPartInfo(hPart, &pi2));
    }

    buf = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE);
    if (!buf) {
        kbuild(key, (int)sizeof(key), "raw_alloc_", -1, pname_san);
        rep_err(key, 0);
        return;
    }

    if (!ReadFile(hPart, buf, 512, &got, NULL) || got != 512) {
        kbuild(key, (int)sizeof(key), "raw_read512_", -1, pname_san);
        rep_err(key, GetLastError());
        VirtualFree(buf, 0, MEM_RELEASE);
        return;
    }
    kbuild(key, (int)sizeof(key), "raw_head_crc_", -1, pname_san);
    rep_hex(key, crc32_update(0, buf, 512));

    {
        DWORD total = 512;
        int s;
        for (s = 1; s < 16; s++) {
            DWORD g2 = 0;
            if (!ReadFile(hPart, buf + total, 512, &g2, NULL) || g2 != 512) break;
            total += 512;
        }
        if (total > 512) {
            kbuild(key, (int)sizeof(key), dev_san, -1, "_");
            kbuild(key + strlen(key), (int)sizeof(key) - (int)strlen(key),
                   pname_san, -1, "_head.bin");
            rep_ok("blob_written_part", rep_add_file(g_report_dir, key, buf, total));
        }
    }

    if (sectors > 1) {
        LARGE_INTEGER li;
        DWORD high;
        LONG low;
        li.QuadPart = (LONGLONG)(sectors - 1) * 512;
        low = (LONG)(DWORD)li.LowPart;
        high = (DWORD)li.HighPart;
        SetLastError(0);
        if (SetFilePointer(hPart, low, (PLONG)&high, FILE_BEGIN) != 0xFFFFFFFF
            || GetLastError() == 0) {
            got = 0;
            if (ReadFile(hPart, buf, 512, &got, NULL) && got == 512) {
                kbuild(key, (int)sizeof(key), "raw_tail_crc_", -1, pname_san);
                rep_hex(key, crc32_update(0, buf, 512));
                if (memcmp(buf, "EFI PART", 8) == 0) {
                    kbuild(key, (int)sizeof(key), "gpt_backup_at_", -1, pname_san);
                    rep_ok(key, 1);
                }
            } else {
                kbuild(key, (int)sizeof(key), "raw_tail_", -1, pname_san);
                rep_err(key, GetLastError());
            }
        } else {
            kbuild(key, (int)sizeof(key), "raw_tail_seek_", -1, pname_san);
            rep_err(key, GetLastError());
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ---------------- census ---------------- */

void step_store_census(void)
{
    static const char *const fn_names[] = {
        "IsStorageManagerRunning", "OpenStore", "FindFirstStore",
        "FindNextStore", "FindCloseStore", "FindFirstPartition",
        "FindNextPartition", "FindClosePartition", "OpenPartition",
        "GetPartitionInfo", NULL
    };
    HMODULE hApi;
    FN_ISSMRUNNING pIsRun;
    FN_OPENSTORE pOpenStore;
    FN_FINDFIRSTSTORE pFirstStore;
    FN_FINDNEXTSTORE pNextStore;
    FN_FINDCLOSESTORE pCloseStore;
    FN_FINDFIRSTPART pFirstPart;
    FN_FINDNEXTPART pNextPart;
    FN_FINDCLOSEPART pClosePart;
    FN_OPENPART pOpenPart;
    FN_GETPARTINFO pPartInfo;
    STOREINFO si;
    HANDLE hSearch;
    int n_stores = 0;
    const char *src;
    int i;
    char msg[224];

    load_cfg();
    if (g_store_level < 0) {
        rep_section("store_census");
        rep_s("skipped", "cfg nostore=1");
        log_msg("store: skipped (cfg nostore)");
        return;
    }

    scpy(msg, (int)sizeof(msg), "store: census begin level=");
    u32s((unsigned)g_store_level, msg + strlen(msg));
    log_msg(msg);

    hApi = LoadLibraryExW(L"storeapi.dll", NULL, 0);
    rep_section("store_census");
    rep_s("storeapi_dll", hApi ? "loaded" : "absent");
    rep_i("cfg_level", g_store_level);
    rep_i("cfg_autoguard", g_autoguard);
    for (i = 0; fn_names[i]; i++) {
        (void)sres(hApi, fn_names[i], &src);
        rep_s(fn_names[i], src);
    }

    log_msg("store breadcrumb: IsStorageManagerRunning");
    pIsRun = (FN_ISSMRUNNING)sres(hApi, "IsStorageManagerRunning", &src);
    if (pIsRun) rep_ok("storage_manager_running", pIsRun());
    pOpenStore = (FN_OPENSTORE)sres(hApi, "OpenStore", &src);
    pFirstStore = (FN_FINDFIRSTSTORE)sres(hApi, "FindFirstStore", &src);
    pNextStore = (FN_FINDNEXTSTORE)sres(hApi, "FindNextStore", &src);
    pCloseStore = (FN_FINDCLOSESTORE)sres(hApi, "FindCloseStore", &src);
    pFirstPart = (FN_FINDFIRSTPART)sres(hApi, "FindFirstPartition", &src);
    pNextPart = (FN_FINDNEXTPART)sres(hApi, "FindNextPartition", &src);
    pClosePart = (FN_FINDCLOSEPART)sres(hApi, "FindClosePartition", &src);
    pOpenPart = (FN_OPENPART)sres(hApi, "OpenPartition", &src);
    pPartInfo = (FN_GETPARTINFO)sres(hApi, "GetPartitionInfo", &src);

    if (!pFirstStore || !pNextStore || !pCloseStore) {
        rep_s("enumeration", "api_absent");
        return;
    }

    memset(&si, 0, sizeof(si));
    si.cbSize = sizeof(si);
    log_msg("store breadcrumb: FindFirstStore");
    rep_shadow(1);                    /* QK: from here, data is crash-safe in log */
    hSearch = pFirstStore(&si);
    if (hSearch == INVALID_HANDLE_VALUE) {
        rep_err("find_first_store", GetLastError());
        rep_shadow(0);
        return;
    }
    do {
        char dev[96], dev_san[96], pname_san[96], vol_san[96], key[96];
        HANDLE hStore = INVALID_HANDLE_VALUE;
        int n_parts = 0;

        if (n_stores >= 24) break;
        w2u8(si.szDeviceName, dev, (int)sizeof(dev));
        if (!dev[0]) break;
        n_stores++;
        san(dev);
        lstrcpynA(dev_san, dev, (int)sizeof(dev_san));

        scpy(msg, (int)sizeof(msg), "store breadcrumb: store record ");
        lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
        log_msg(msg);

        rep_section(dev_san);
        rep_ll("sectors", (LONGLONG)si.snNumSectors);
        rep_hex("bytes_per_sector", si.dwBytesPerSector);
        rep_ll("total_bytes", (LONGLONG)si.snNumSectors * (LONGLONG)si.dwBytesPerSector);
        rep_ll("free_sectors", (LONGLONG)si.snFreeSectors);
        rep_i("partition_count", (int)si.dwPartitionCount);
        rep_i("mount_count", (int)si.dwMountCount);
        rep_hex("attributes", si.dwAttributes);
        rep_hex("device_class", si.dwDeviceClass);
        rep_hex("device_type", si.dwDeviceType);
        rep_hex("device_flags", si.dwDeviceFlags);
        ft_ll("created_ft", si.ftCreated);
        ft_ll("modified_ft", si.ftLastModified);

        if (g_store_level < 1 || !pOpenStore) {
            if (!pOpenStore) rep_s("open_store", "api_absent");
            if (g_store_level < 1) rep_s("escalation", "level0_metadata_only");
            rep_i("parts_enum", 0);
            if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
            continue; /* level 0: metadata only */
        }

        if (g_skip_n && skip_hit(dev_san)) {
            rep_s("escalation", "skipped_by_cfg");
            rep_i("parts_enum", 0);
            if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
            continue;
        }
        if (g_autoguard) {
            const char *gr = auto_guard_reason(si.snNumSectors, si.dwBytesPerSector,
                                               si.dwDeviceType, si.dwDeviceFlags);
            if (gr) {
                rep_s("escalation", gr);
                rep_i("parts_enum", 0);
                if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
                continue;
            }
        }

        scpy(msg, (int)sizeof(msg), "store breadcrumb: OpenStore ");
        lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
        log_msg(msg);
        hStore = pOpenStore(si.szDeviceName);
        if (hStore == INVALID_HANDLE_VALUE) rep_err("open_store", GetLastError());
        else rep_s("open_store", "ok");

        if (hStore != INVALID_HANDLE_VALUE && pFirstPart && pNextPart) {
            PPARTINFO pi = (PPARTINFO)malloc(sizeof(PARTINFO));
            if (!pi) {
                rep_err("partinfo_alloc", 0);
            } else {
                HANDLE hp;
                pi->cbSize = sizeof(PARTINFO);
                scpy(msg, (int)sizeof(msg), "store breadcrumb: FindFirstPartition ");
                lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
                log_msg(msg);
                hp = pFirstPart(hStore, pi);
                while (hp != INVALID_HANDLE_VALUE) {
                    int mounted;

                    w2u8(pi->szPartitionName, pname_san, (int)sizeof(pname_san));
                    san(pname_san);
                    w2u8(pi->szVolumeName, vol_san, (int)sizeof(vol_san));
                    mounted = vol_san[0] != 0;
                    report_part(n_parts, pi, si.dwBytesPerSector);
                    n_parts++;

                    if (g_store_level >= 2 && pOpenPart && n_parts <= 8) {
                        HANDLE hPart;
                        scpy(msg, (int)sizeof(msg), "store breadcrumb: OpenPartition ");
                        lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
                        lstrcpynA(msg + strlen(msg), "/", (int)(sizeof(msg) - strlen(msg)));
                        lstrcpynA(msg + strlen(msg), pname_san, (int)(sizeof(msg) - strlen(msg)));
                        log_msg(msg);
                        hPart = pOpenPart(hStore, pi->szPartitionName);
                        if (hPart == INVALID_HANDLE_VALUE) {
                            kbuild(key, (int)sizeof(key), "raw_open_", -1, pname_san);
                            rep_err(key, GetLastError());
                        } else {
                            if (g_store_level >= 3 && (!mounted || g_store_level >= 4))
                                part_raw_trial(dev_san, pname_san, pPartInfo, hPart,
                                               pi->snNumSectors);
                            else
                                rep_s("raw_read_skipped", mounted ? "mounted (level<4)" : "level<3");
                            CloseHandle(hPart);
                        }
                    }
                    if (!pNextPart(hp, pi)) break;
                }
                if (hp != INVALID_HANDLE_VALUE && pClosePart) pClosePart(hp);
                free(pi);
            }
        }
        kbuild(key, (int)sizeof(key), "parts_", -1, "enum_count");
        rep_i(key, n_parts);
        if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
    } while (pNextStore(hSearch, &si));
    log_msg("store breadcrumb: FindCloseStore");
    pCloseStore(hSearch);
    rep_shadow(0);                    /* QK: risky region done; stop mirroring */

    rep_i("stores_enum", n_stores);
    log_msg("store: census end");
}
