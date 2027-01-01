/* forensics.c - QM log-forensics step. Plain read-only file APIs ONLY:
 * zero store/partition handles, zero IOCTLs - cannot repeat the QI/QK bug.
 *
 * WHY: community research (aoihu research-ihu-log-export.md, type-225 unit)
 * proved these head units keep their own capture system: an event ring
 * <vol>\ScreenShots_log with slots "<seq3>_<YYYYMMDDHHMMSS>_<trigger>",
 * containing HL.TXT / Exception.log crash reports (ARM registers + call
 * stacks), ERROR.LOG, IHUInfo.txt identity, SER_MSG.LOG (incl. watchdog [WDT]
 * table)... Our QI and QK reboots may have written their own crash artifacts
 * there - this step harvests that aftermath evidence on every opening
 * (it runs BEFORE the risky census). The aoihu unit also showed a ~1.6 GB
 * logging volume (HDD6); we have never listed ours.
 *
 * CONTRACT: bounded listing (entry/dir caps); whitelist auto-grab of crash-
 * relevant names; cfg grab=PATH[,PATH...] for explicit extras; per-file cap
 * 2 MiB (head copy, marked truncated), total budget 6 MiB; every copy scanned
 * for PII (ls_id_hit: "VIN") and BLOCKED fail-closed unless cfg grab_ids=1.
 * Metadata (path/size/mtime/magic/action) is always reported - copying is
 * opt-out, listing is free. Never touches map DB paths (M1.5 rule). */
#include "sp.h"
#include <string.h>
#include <stdlib.h>
#include "logsieve.h"

/* local string helpers (store.c owns the originals; trimmed CE coredll) */
static void scpy(char *d, int n, const char *s) { lstrcpynA(d, s, n); }
static void sapp(char *d, int n, const char *s)
{
    int l = (int)strlen(d);
    if (l < n - 1) lstrcpynA(d + l, s, n - l);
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

#define FG_LIST_CAP   250          /* entries per directory      */
#define FG_SUBDIR_CAP 12           /* recursed subdirs per dir   */
#define FG_TOTAL_ENTRIES 1200      /* global listing cap         */
#define FG_FILE_CAP   (4u * 1024u * 1024u)   /* QW: field QV truncated the RE
                                              * target flashlite4_arm.dll at
                                              * 2 MiB (real size 3,989,504) */
#define FG_TOTAL_CAP  (8u * 1024u * 1024u)   /* QW: 6->8 so the bigger grab
                                              * leaves room for the log set */
#define FG_MAX_FILES  12

static const char *kWant[] = {
    "HL.TXT", "EXCEPTION.LOG", "ERROR.LOG", "SER_MSG.LOG", "IHUINFO.TXT", 0
};

unsigned g_fg_bytes   = 0;                /* E2: bridge reads (task size)  */
static int g_fg_grabbed = 0, g_fg_blocked = 0, g_fg_listed = 0, g_fg_eidx = 0;
/* QP rev3 review: dedup keys on the REAL uppercase unit path, not the
 * display 'san' - ring_probe and the \HDD6 recursion build different san
 * strings for the same physical file, so san-keyed dedup missed them and
 * the same file could be copied twice (burning slots + byte budget). */
static char g_fg_seen[FG_MAX_FILES + 16][MAX_PATH * 2];
static int  g_fg_seen_n = 0;

/* one dedup record per physical path (CE paths are case-insensitive).
 * ASCII-only fold: low byte of the WCHAR, '?' for anything above 0xFF -
 * never w2u/UTF-8 here, multi-byte output would desync the key length. */
static int seen_path(const WCHAR *pathw)
{
    char k[MAX_PATH * 2];
    int i = 0;
    WCHAR w;
    while (i < (int)sizeof(k) - 1 && (w = pathw[i]) != 0) {
        char c = (w < 0x100) ? (char)w : '?';
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        k[i++] = c;
    }
    k[i] = 0;
    for (i = 0; i < g_fg_seen_n; i++)
        if (strcmp(g_fg_seen[i], k) == 0) return 1;
    if (g_fg_seen_n < (int)(sizeof(g_fg_seen) / sizeof(g_fg_seen[0])))
        lstrcpynA(g_fg_seen[g_fg_seen_n++], k, (int)sizeof(g_fg_seen[0]));
    return 0;
}

static void san_copy(char *d, int n, const char *s)
{
    int i;
    lstrcpynA(d, s, n);
    for (i = 0; d[i]; i++)
        if (d[i] == ':' || d[i] == '\\' || d[i] == '/' || d[i] == ' ') d[i] = '_';
}

static void upper_a(const WCHAR *w, char *d, int n)
{
    int i = 0;
    w2u(w, d, n);
    for (; d[i]; i++) if (d[i] >= 'a' && d[i] <= 'z') d[i] = (char)(d[i] - 32);
}

static int name_wanted(const WCHAR *name)
{
    char a[48];
    int k;
    upper_a(name, a, (int)sizeof(a));
    for (k = 0; kWant[k]; k++)
        if (strcmp(a, kWant[k]) == 0) return 1;
    return 0;
}

/* stat + maybe copy one candidate. forced: cfg grab= (PII gate still on
 * unless grab_ids=1; forced only bypasses the whitelist requirement).
 * consent (QX): the spec entry carried '!' - per-file operator consent to
 * copy despite the PII sieve hitting (flashlite4_arm.dll field case QW:
 * VIN-like pattern at 0x37FF7F inside an OEM binary). Export shape is
 * strict: blob goes out stick-only, the hit OFFSET is the ONLY content
 * fact echoed, and the magic field stays redacted (report hygiene holds -
 * the global grab_ids=1 keeps its broader raw-echo semantics untouched). */
static void try_grab(const WCHAR *pathw, const char *san, ULONGLONG size,
                     FILETIME ft, int forced, int consent)
{
    static int g_fg_attempt;   /* QN: unique key per RECORDED attempt, incl.
                                * failures (old gi=grabbed+blocked made every
                                * open failure overwrite g0_*) */
    int gi;
    char key[24], act[48], mag[16];
    HANDLE h;
    unsigned char *buf;
    DWORD rd = 0, want;
    int hit;

    (void)forced;
    /* QP rev3 review: dedup FIRST (real path, not display san) and consume
     * an index only when a record is actually written - duplicates used to
     * burn FG_MAX_FILES slots with no output. */
    if (seen_path(pathw)) return;
    gi = g_fg_attempt;
    if (gi >= FG_MAX_FILES) return;
    g_fg_attempt++;
    kbuild(key, (int)sizeof(key), "g", gi, "_path");   rep_s(key, san);
    kbuild(key, (int)sizeof(key), "g", gi, "_bytes");  rep_ll(key, (LONGLONG)size);
    kbuild(key, (int)sizeof(key), "g", gi, "_ft");
    rep_ll(key, ((LONGLONG)ft.hi << 32) | ft.lo /* E2 allowed-diff: kit ce.h FILETIME names */);

    if (size == 0 || size > 0xFFFFFFFFull) {
        kbuild(key, (int)sizeof(key), "g", gi, "_action"); rep_s(key, "skipped_size");
        return;
    }
    if (g_fg_bytes >= FG_TOTAL_CAP) {
        kbuild(key, (int)sizeof(key), "g", gi, "_action"); rep_s(key, "over_budget");
        return;
    }

    buf = (unsigned char *)malloc(FG_FILE_CAP);
    if (!buf) { rep_err("fg_alloc", 0); return; }
    want = (size > FG_FILE_CAP) ? FG_FILE_CAP : (DWORD)size;

    /* QO FIX (from QM+QN field evidence, both failed 0x57): the two suspects
     * common to both attempts were FILE_FLAG_SEQUENTIAL_SCAN and
     * FILE_SHARE_DELETE - an old/vendor FSD rejects parameters it does not
     * implement with exactly ERROR_INVALID_PARAMETER. Strip BOTH: this call
     * now mirrors the proven exporter/cfg signature (NORMAL attr, plain
     * READ|WRITE sharing). On failure also stat the path so ONE capture
     * tells us which layer (path vs open) rejects. */
    h = CreateFileW(pathw, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e1 = GetLastError(), e2, e2err;
        kbuild(key, (int)sizeof(key), "g", gi, "_action");
        rep_err(key, e1);
        e2 = GetFileAttributesW(pathw);
        e2err = GetLastError();   /* save NOW: rep_hex etc. clobber LastError */
        kbuild(key, (int)sizeof(key), "g", gi, "_stat");
        rep_hex(key, e2);            /* INVALID(0xFFFFFFFF)+err => path layer */
        if (e2 == INVALID_FILE_ATTRIBUTES) {
            /* QP rev3 review: was a FIXED key (overwrites across attempts)
             * AND read GetLastError() after rep_hex had already clobbered
             * it - both fixed: per-attempt key, saved errno. */
            kbuild(key, (int)sizeof(key), "g", gi, "_staterr");
            rep_err(key, e2err);
        }
        free(buf);
        return;
    }
    if (!ReadFile(h, buf, want, &rd, NULL)) rd = 0;
    CloseHandle(h);

    /* QM review: PII gate runs BEFORE any content echo - the magic field is
     * up to 12 bytes of file head and must never leak from a blocked file */
    hit = ls_id_hit((const char *)buf, (int)rd);
    if (hit >= 0 && !sp_cfg_grab_ids() && !consent) {
        kbuild(key, (int)sizeof(key), "g", gi, "_action");
        scpy(act, (int)sizeof(act), "blocked_pii@");
        { char nb[12]; u32s((unsigned)hit, nb); sapp(act, (int)sizeof(act), nb); }
        rep_s(key, act);
        kbuild(key, (int)sizeof(key), "g", gi, "_magic");
        rep_s(key, "redacted");
        g_fg_blocked++;
        free(buf);
        return;
    }

    ls_magic(buf, (int)rd, mag, (int)sizeof(mag));
    kbuild(key, (int)sizeof(key), "g", gi, "_magic");
    rep_s(key, (consent && !sp_cfg_grab_ids() && hit >= 0) ? "redacted" : mag);

    {   /* copy out: sys_<san>.bin (san = full path underscores) */
        char out[140], base[120];
        san_copy(base, (int)sizeof(base), san);
        scpy(out, (int)sizeof(out), "sys_");
        sapp(out, (int)sizeof(out), base);
        sapp(out, (int)sizeof(out), rd < want ? ".trunc.bin" : ".bin");
        if (rep_add_file(g_report_dir, out, buf, rd)) {
            kbuild(key, (int)sizeof(key), "g", gi, "_action");
            if (consent && !sp_cfg_grab_ids() && hit >= 0) {
                /* QX: consented despite sieve hit - offset is the ONLY
                 * content fact echoed; blob is sys_* stick-private */
                scpy(act, (int)sizeof(act), "copied_forced@");
                { char nb[12]; u32s((unsigned)hit, nb);
                  sapp(act, (int)sizeof(act), nb); }
                rep_s(key, act);
            } else
                rep_s(key, rd < want ? "copied_truncated" : (rd < (DWORD)size ? "copied_truncated" : "copied"));
            g_fg_grabbed++;
            g_fg_bytes += rd;
        } else {
            kbuild(key, (int)sizeof(key), "g", gi, "_action");
            rep_s(key, "copy_failed");
        }
    }
    free(buf);
}

/* one-line metadata record for a listed entry */
static void record_entry(const WCHAR *dirw, const WIN32_FIND_DATAW *fd)
{
    char key[24], val[220], nm[80];

    if (g_fg_listed >= FG_TOTAL_ENTRIES) return;
    upper_a(fd->cFileName, nm, (int)sizeof(nm));
    /* lowercase the display name again? keep upper for grep-friendliness */
    kbuild(key, (int)sizeof(key), "e", g_fg_eidx++, "");
    scpy(val, (int)sizeof(val), (fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? "D " : "F ");
    sapp(val, (int)sizeof(val), nm);
    if (!(fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        sapp(val, (int)sizeof(val), " ");
        { char nb[16]; u32s(fd->nFileSizeLow, nb); sapp(val, (int)sizeof(val), nb); }
    }
    rep_s(key, val);
    g_fg_listed++;
    (void)dirw;
}

/* true if any path component of p is "ScreenShots_log" (case-insensitive) */
static int path_in_ring(const WCHAR *p)
{
    static const WCHAR ring[] = L"screenshots_log";
    int r = 0;
    for (; *p; p++) {
        WCHAR c = *p;
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
        if (c == ring[r]) {
            r++;
            if (!ring[r]) {
                WCHAR nx = p[1];
                if (nx == 0 || nx == L'\\' || nx == L'/') return 1;
                r = 0;              /* prefix only (e.g. screenshots_logX) */
            }
        } else {
            r = 0;
            if (c == ring[0]) r = 1; /* restart on possible match start */
        }
    }
    return 0;
}

/* bounded directory listing with whitelist grabs; depth = recursion left.
 * ring_owned=1 (QP rev3 review): this is the generic top-level walk - it
 * must NOT grab inside ScreenShots_log, whose picks belong to ring_probe
 * (ls_slot_pick prioritizes _R slots); listing still happens. ring_probe's
 * own calls pass 0. Physical double-copies were the other half of the bug
 * and are now impossible via seen_path(). */
static void scan_dir(const WCHAR *dirw, const char *sanbase, int depth, int ring_owned)
{
    WCHAR pat[MAX_PATH * 2 + 8];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0, sub = 0;
    int dir_is_ring = ring_owned && path_in_ring(dirw);

    lstrcpynW(pat, dirw, MAX_PATH * 2);
    wcatW(pat, MAX_PATH * 2 + 8, L"\\*");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        int isdir;
        if (fd.cFileName[0] == L'.') continue;
        isdir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        record_entry(dirw, &fd);
        n++;
        if (isdir) {
            if (depth > 0 && sub < FG_SUBDIR_CAP) {
                WCHAR subw[MAX_PATH * 2];
                char subsan[140], nm[64];
                lstrcpynW(subw, dirw, MAX_PATH * 2);
                wcatW(subw, MAX_PATH * 2, L"\\");
                wcatW(subw, MAX_PATH * 2, fd.cFileName);
                w2u(fd.cFileName, nm, (int)sizeof(nm));
                scpy(subsan, (int)sizeof(subsan), sanbase);
                sapp(subsan, (int)sizeof(subsan), "/");
                sapp(subsan, (int)sizeof(subsan), nm);
                scan_dir(subw, subsan, depth - 1, ring_owned);
                sub++;
            }
        } else if (name_wanted(fd.cFileName)) {
            WCHAR pathw[MAX_PATH * 2];
            char san[140], nm[64];
            lstrcpynW(pathw, dirw, MAX_PATH * 2);
            wcatW(pathw, MAX_PATH * 2, L"\\");
            wcatW(pathw, MAX_PATH * 2, fd.cFileName);
            /* QP rev3 review: inside ScreenShots_log, grabbing is
             * ring_probe's job (ls_slot_pick prioritizes _R crash slots).
             * The recursion still LISTS everything (metadata survives a
             * blocked/over-budget ring) but no longer grabs un-prioritized
             * slots - that could consume the shared FG_MAX_FILES budget
             * before DumpFiles ran. ring_probe runs before this scan and
             * already recorded ring-root + its picked slots. */
            if (dir_is_ring) continue;
            w2u(fd.cFileName, nm, (int)sizeof(nm));
            scpy(san, (int)sizeof(san), sanbase);
            sapp(san, (int)sizeof(san), "/");
            sapp(san, (int)sizeof(san), nm);
            try_grab(pathw, san,
                     ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow,
                     fd.ftLastWriteTime, 0, 0);
        }
    } while (FindNextFileW(h, &fd) && n < FG_LIST_CAP && g_fg_listed < FG_TOTAL_ENTRIES);
    FindClose(h);
}

/* <vol>\ScreenShots_log: ring-root candidates + newest slots via ls_slot_pick */
static void ring_probe(const WCHAR *vroot, const char *tag)
{
    WCHAR dirw[MAX_PATH * 2];
    static char names[64][40];
    int out_idx[4];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0, picked, i;
    char key[32], m[160];

    lstrcpynW(dirw, vroot, MAX_PATH * 2);
    wcatW(dirw, MAX_PATH * 2, L"\\ScreenShots_log");
    if (GetFileAttributesW(dirw) == INVALID_FILE_ATTRIBUTES) return;

    scpy(m, (int)sizeof(m), "forensics: ring at ");
    sapp(m, (int)sizeof(m), tag);
    log_msg(m);
    kbuild(key, (int)sizeof(key), "ring_", -1, tag);
    rep_ok(key, 1);

    {   /* ring root itself may hold IHUInfo.txt-style files */
        char san[140];
        scpy(san, (int)sizeof(san), tag);
        sapp(san, (int)sizeof(san), "/ringroot");
        scan_dir(dirw, san, 0, 0);
    }

    wcatW(dirw, MAX_PATH * 2, L"\\*");
    h = FindFirstFileW(dirw, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.cFileName[0] == L'.') continue;
        if (n < 64) { w2u(fd.cFileName, names[n], 40); n++; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    picked = ls_slot_pick(names, n, out_idx, 2);
    for (i = 0; i < picked; i++) {
        WCHAR sw[MAX_PATH * 2], slotw[48];
        char san[140];
        int j;
        for (j = 0; names[out_idx[i]][j] && j < 40; j++)
            slotw[j] = (WCHAR)(unsigned char)names[out_idx[i]][j];
        slotw[j] = 0;
        lstrcpynW(sw, vroot, MAX_PATH * 2);
        wcatW(sw, MAX_PATH * 2, L"\\ScreenShots_log\\");
        wcatW(sw, MAX_PATH * 2, slotw);
        scpy(san, (int)sizeof(san), tag);
        sapp(san, (int)sizeof(san), "/");
        sapp(san, (int)sizeof(san), names[out_idx[i]]);
        scan_dir(sw, san, 0, 0);
    }
}

/* explicit cfg grab=PATH[,PATH...] (absolute stick-independent unit paths) */
static void cfg_grabs(void)
{
    const char *spec = sp_cfg_grab_spec();
    const char *s = spec;
    int g = 0;

    while (*s && g < FG_MAX_FILES) {
        char item[256];
        WCHAR pw[280];
        WIN32_FIND_DATAW wf;
        HANDLE fh;
        int j = 0, consent = 0;

        while (*s == ',') s++;
        while (*s && *s != ',' && j < 255) item[j++] = *s++;
        item[j] = 0;
        if (j == 0) { while (*s && *s != ',') s++; continue; }
        g++;
        if (item[0] == '!') {         /* QX per-file consent marker: copy even
                                       * if the PII sieve hits (offset-only
                                       * echo; see try_grab) */
            consent = 1;
            memmove(item, item + 1, strlen(item));
        }
        {   /* CHAR -> WCHAR (cfg is ANSI) */
            int k;
            for (k = 0; item[k] && k < 279; k++) pw[k] = (WCHAR)(unsigned char)item[k];
            pw[k] = 0;
        }
        fh = FindFirstFileW(pw, &wf);
        if (fh != INVALID_HANDLE_VALUE) {
            char san[280];
            FindClose(fh);
            scpy(san, (int)sizeof(san), "cfg:");
            {   /* short display tail: last path segment */
                const char *tail = item;
                const char *q;
                for (q = item; *q; q++) if (*q == '\\') tail = q + 1;
                sapp(san, (int)sizeof(san), tail);
            }
            try_grab(pw, san,
                     ((ULONGLONG)wf.nFileSizeHigh << 32) | wf.nFileSizeLow,
                     wf.ftLastWriteTime, 1, consent);
        } else {
            char key[24];
            kbuild(key, (int)sizeof(key), "cfggrab", g, "_missing");
            rep_err(key, GetLastError());
        }
    }
}

static void dump_settings(void)
{
    HKEY hk;
    DWORD i = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"System\\ErrorReporting\\DumpSettings",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) {
        rep_s("dumpsettings", "absent");
        return;
    }
    rep_s("dumpsettings", "present");
    for (; i < 16; i++) {
        WCHAR name[64];
        WCHAR sbuf[40];
        DWORD nlen = 64, type, tlen;
        char ka[72], va[96];

        nlen = 64; tlen = sizeof(sbuf);
        sbuf[0] = 0;
        if (RegEnumValueW(hk, i, name, &nlen, NULL, &type, (BYTE *)sbuf, &tlen)
            != ERROR_SUCCESS)
            break;
        w2u(name, ka, (int)sizeof(ka));
        if (type == REG_DWORD) {
            unsigned v = 0;
            memcpy(&v, sbuf, tlen >= 4 ? 4 : tlen);
            scpy(va, (int)sizeof(va), "0x");
            { char nb[12]; u32s(v, nb); sapp(va, (int)sizeof(va), nb); }
        } else if (type == REG_SZ) {
            sbuf[sizeof(sbuf) / sizeof(sbuf[0]) - 1] = 0;
            w2u(sbuf, va, (int)sizeof(va));
        } else {
            scpy(va, (int)sizeof(va), "type=");
            { char nb[12]; u32s(type, nb); sapp(va, (int)sizeof(va), nb); }
        }
        rep_s(ka, va);
    }
    RegCloseKey(hk);
}

void step_forensics(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h;
    static const WCHAR *kPrefixes[] = { L"HDD", L"SD" };

    sp_cfg_load();
    log_msg("forensics: log harvest start");
    rep_section("forensics");
    rep_shadow(1);                    /* survive a later census death */

    cfg_grabs();

    /* every HDD/SD volume: probe for its ScreenShots_log event ring */
    h = FindFirstFileW(L"\\*", &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            WCHAR root[MAX_PATH];
            char tag[24];
            int p = 0, i;
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            for (p = 0; p < 2; p++) {
                i = 0;
                while (kPrefixes[p][i] && fd.cFileName[i] == kPrefixes[p][i]) i++;
                if (!kPrefixes[p][i]) {
                    int bad = 0, digits = 0;
                    while (fd.cFileName[i]) {
                        if (fd.cFileName[i] < L'0' || fd.cFileName[i] > L'9') { bad = 1; break; }
                        digits++; i++;
                    }
                    if (!bad && digits > 0) break;
                }
            }
            if (p >= 2) continue;
            root[0] = L'\\';
            lstrcpynW(root + 1, fd.cFileName, MAX_PATH - 1);
            w2u(root, tag, (int)sizeof(tag));
            san_copy(tag, (int)sizeof(tag), tag);
            ring_probe(root, tag);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    /* never-walked candidates: suspected logging volume + crash-dump dirs.
     * QP rev3: ring_owned=1 - this generic walk lists rings but never
     * grabs there (ring_probe already took the prioritized picks). */
    scan_dir(L"\\HDD6", "HDD6", 1, 1);
    scan_dir(L"\\Windows\\DumpFiles", "DumpFiles", 0, 1);
    scan_dir(L"\\", "root", 0, 1);

    dump_settings();

    rep_i("listed_entries", g_fg_listed);
    rep_i("grabbed", g_fg_grabbed);
    rep_ll("grabbed_bytes", (LONGLONG)g_fg_bytes);
    rep_i("blocked_pii", g_fg_blocked);
    {
        char m[96], nb[12];
        scpy(m, (int)sizeof(m), "forensics: done grabbed=");
        u32s((unsigned)g_fg_grabbed, nb); sapp(m, (int)sizeof(m), nb);
        sapp(m, (int)sizeof(m), " blocked=");
        u32s((unsigned)g_fg_blocked, nb); sapp(m, (int)sizeof(m), nb);
        log_msg(m);
    }
    rep_shadow(0);
}
