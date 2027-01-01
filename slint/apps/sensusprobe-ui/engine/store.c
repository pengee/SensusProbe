/* store.c - QM: CE7 Store Manager census. METADATA by auto; RAW = explicit ioctl pass.
 *
 * QM ROOT-CAUSE REDESIGN (2026-12-26) - both reboots were OUR bug, verified in
 * the local WEC7 tree: fsdmgr dispatches GENERIC FILE APIs on store/partition
 * handles into store-manager verbs (private\winceos\COREOS\storage\fsdmgr\
 * storemain.cpp apfnSTGExternalAPIs):
 *      ReadFile                -> STG_DismountStore   (line 86!)
 *      WriteFile               -> STG_FormatStore     (line 87)
 *      FlushFileBuffers        -> MountPartition
 *      GetFileInformationByHandle -> CreatePartition
 * and the kernel only requires SYNCHRONIZE for DismountStore (line 125), which
 * every handle we opened had. So QI/QK's ReadFile(Part01) was a live DISMOUNT
 * REQUEST for the whole eMMC store (SD/SD2/SD3 under nav/DiPO) -> teardown
 * stall -> dependent-process/watchdog cascade reboot. The 0x00000000 "empty
 * read" was the dismount request's status, not sector data.
 *
 * BANNED BY CONSTRUCTION on ANY handle from OpenStore/OpenPartition:
 *   ReadFile, WriteFile, SetFilePointer(Ex), FlushFileBuffers,
 *   GetFileInformationByHandle - regardless of level, mount state, anything.
 * The ONLY sanctioned raw read is the CE-native marshaled path:
 *   DeviceIoControl(hStore, IOCTL_DISK_READ, SG_REQ)  - public\COMMON\oak\inc\
 *   diskio.h:63; fsdmgr explicitly marshals SG_REQ for untrusted callers
 *   (stgapi.cpp:669-688). That pass is opt-in via cfg rd=<STORENAME> and is
 *   NEVER part of the auto ladder. Full write-up:
 *   docs/analysis_store_dispatch_20261226.md (incident post-mortem +
 *   retractions of the QJ/QK "raw reads are walled" conclusions).
 *
 * LEVELS (cfg key: level=N; default 0):
 *   0  FindFirstStore/FindNextStore walk + report store metadata   (default)
 *   1  + OpenStore + FindFirstPartition/Next (partition metadata)
 *   2  + OpenPartition + GetPartitionInfo (handle, close; NO file APIs)
 * Auto ladder caps at 2. Levels 3/4 are retired: their behavior WAS the bug.
 * cfg rd=NAME (e.g. rd=DSK1_) adds one RAW-PASS to that store handle via
 * IOCTL_DISK_READ (head/MBR/GPT/hole/tail/user-area probe) when its store is
 * opened; risk-ordered field use: DSK1 (stick control) -> DSK2 -> DSK0.
 * cfg key "nostore=1" skips the census entirely (kill-switch if even the
 * metadata walk proves fatal).
 *
 * QL AUTO-LADDER (kills the per-level car trip): the app maintains its own
 * \UH*\SensusProbe-state.txt (logic + unit tests in spstate.c) and drives the
 * ladder itself: default = levels 0..2, one completed export advances one
 * level per tile opening, NO cfg file needed at all. A "pending" marker is
 * written to that file BEFORE every risky op; if the unit dies, the next boot
 * blames the pending store PLUS every store escalated within 5 s of the last
 * write (the QK incident signature - now fully explained by the dispatch
 * table above), strikes the names, and 2 strikes = permanent learned skip
 * (report: escalation skipped_learned). cfg level=N pins the level (blame/
 * learned stay active), auto=0 stops advancing, reset=1 wipes learned state.
 * The app NEVER writes the user's cfg file.
 * Hard caps: the ladder stops at level 2; the RAW-PASS (rd=) is NEVER
 * automatic - it requires an explicit cfg edit and follows the field order
 * stick -> hdd -> emmc with the stick control cross-checked PC-side.
 *
 * HARD READ-ONLY CONTRACT regardless of level/cfg: no Mount/Dismount/Format/
 * Create/Delete/Rename/SetPartitionAttributes anywhere - AND (QM) the banned
 * generic-file-API list in the header note above applies to every store/
 * partition handle; the only permitted raw call is DeviceIoControl with
 * IOCTL_DISK_READ (read-only access enforced in the store API impl).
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
#include "spstate.h"
#include "logsieve.h"

/* CE-native disk IOCTLs, defined locally (public\COMMON\oak\inc\diskio.h is
 * not on our include path; values re-verified against that header 2026-12-26).
 * IOCTL_DISK_READ: METHOD_BUFFERED + FILE_READ_ACCESS, marshaled for
 * untrusted callers by fsdmgr (stgapi.cpp:669-688). */
#define SP_CTL_CODE(dev, fn, method, acc) \
    (DWORD)(((DWORD)(dev) << 16) | ((DWORD)(acc) << 14) | ((DWORD)(fn) << 2) | (DWORD)(method))
#define SP_IOCTL_DISK_GETINFO  SP_CTL_CODE(7, 0x700, 0 /*METHOD_BUFFERED*/, 3 /*FILE_ANY*/)
#define SP_IOCTL_DISK_READ     SP_CTL_CODE(7, 0x702, 0, 1 /*FILE_READ_ACCESS*/)

typedef struct {
    PUCHAR sb_buf;
    DWORD  sb_len;
} SP_SG_BUF;

typedef struct {
    DWORD  sr_start;      /* starting sector (DWORD! 32-bit sector space) */
    DWORD  sr_num_sec;
    DWORD  sr_num_sg;
    DWORD  sr_status;
    void  *sr_callback;
    SP_SG_BUF sr_sglist[1];
} SP_SG_REQ;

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
static int g_level_pinned = 0;   /* cfg level= present -> no auto advance */
/* QS: cfg probe= follow-ups + raw-done flag for ladder fast-forward */
static DWORD g_probe_lba[8];
static int   g_probe_n;
static int   g_probe_tailscan;
static char  g_cfg_probe_desc[48]; /* what probe= resolved to: tailscan |
                                    * "lba n" | "UNKNOWN:<raw>" | "" absent  */
static int   g_nor;            /* cfg nor=1: QT NOR lanes (nor.c) - human gate */
static int   g_rd_done;
static int g_auto_enable = 1;    /* cfg auto=0 -> manual mode             */
static int g_cfg_reset = 0;      /* cfg reset=1                           */
static int g_auto_active = 0;    /* ladder is driving this run            */
static SPSTATE g_st;
static WCHAR g_state_path[64];
static int g_have_state = 0;     /* state volume resolved                 */
static int g_state_loaded = 0;   /* an existing file was parsed           */
static char g_blamed_j[128];     /* joined blame names from this boot     */
/* skip list: store names whose escalation (level>=1) must be bypassed
 * (cfg key: skip=NAME[,NAME...]; level-0 metadata always runs - proven safe) */
static char g_skip[8][24];
static int g_skip_n = 0;
static int g_autoguard = 1;   /* cfg autoguard=0 -> off; see header */
static char g_rd_name[SP_NAME];   /* cfg rd=NAME: normalized store for RAW-PASS */
static int  g_grab_ids = 0;       /* cfg grab_ids=1: allow PII-gated file copies */
static char g_grab_spec[256];     /* cfg grab=PATH[,PATH...]: explicit harvest targets */
/* M3 (capture lane): cfg cap= drives the picker machine in probe.c.
 * Default = picker shown; capture NEVER auto-starts (m3_ui_design amendment). */
static int g_cap_mode = 2;        /* 0 off 1 auto 2 picker (SPUI_CAP_*) */
static char g_cfg_cap_desc[24];   /* what cap= resolved to (fail-visible echo) */
/* DSK0 geometry from the LIVE census metadata (level-0 walk always sees it;
 * the capture lane needs it for cap32 geometry + the tail range). */
static int       g_dsk0_seen;
static LONGLONG  g_dsk0_sectors;
static DWORD     g_dsk0_bps;
/* capture SG lane: zero-filled sectors since sp_sg_open (reported fail-visible) */
static unsigned long g_sg_bad;
/* QZ C telemetry (all reset by sp_sg_open): first fully-failed LBA + the last
 * error that produced it, and which ladder tier answered. The community dump
 * (docs/analysis_thirdparty_emmc_dump_20261226.md sec 2c/3.1) says this device
 * HAS a ~8 MiB read-protect zone near the start AND that the 4-sector ceiling
 * was never measured on our unit - the QY run proved the zone exists here
 * (1017 zero-filled sectors, deterministic) and could say nothing else. */
static unsigned long long g_sg_first_bad;          /* ~0ull = no failure yet */
static unsigned long long g_sg_last_good;          /* last sector that answered, ANY call (~0ull = never) */
static DWORD          g_sg_first_err;
static unsigned long  g_sg_ok4, g_sg_ok1;          /* 4-sector / single hits  */
#define SG_PROBE_SECTORS_MAX  (1u << 21)           /* 1 GiB zero-filled = beyond
                                                    * trust (zone class ~8 MiB;
                                                    * wider than this aborts) */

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

/* compare sanitized store name ("DSK0_") against a normalized token ("DSK0") */
static int norm_eq(const char *dev_san)
{
    char n[SP_NAME];
    sp_norm_name(dev_san, n, (int)sizeof(n));
    return strncmp(n, g_rd_name, SP_NAME) == 0;
}

/* QM review M3: if the rd= target store is skipped by any gate, say so in
 * the report - a silently absent RAW-PASS must not look like a passed test.
 * (defined after scpy/sapp helpers below) */
static int g_rd_seen;      /* raw_pass ran on the rd= target this census   */
static int g_rd_flagged;   /* a skip path already reported for it          */

static int skip_hit(const char *dev_san)
{    int i;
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
            int k = 0, bl = (int)strlen(b);
            while (bl > 0 && b[bl-1] == '_') bl--;  /* QM review: skip=DSK0_ ok too */
            for (; k < bl; k++) {
                char cb = b[k];
                if (cb >= 'a' && cb <= 'z') cb = (char)(cb - 32);
                if (norm[k] != cb) break;
            }
            if (k == bl && norm[k] == 0) return 1;  /* both strings ended together */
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

/* QO field bug: a bare-CR cfg file made every line after the first one run
 * into one value, and a capitalized GRAB_IDS key missed the case-sensitive
 * compare. Keys are matched case-insensitively from now on. */
static int seqi(const char *a, const char *b)
{
    for (; *b; a++, b++) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
    }
    return (unsigned char)*a ? 1 : 0;
}

/* one line of value: stop at CR, LF or '=' (bare \r is a line ending) */
static void val_scan(char **p)
{
    char *v = *p;
    while (*v && *v != '=' && *v != '\n' && *v != '\r') v++;
    *p = v;
}

static void rd_skipped(const char *why)   /* QM review M3 - see decl above */
{
    char b[64];
    rep_s("rd_target_skipped_by", why);
    scpy(b, (int)sizeof(b), "cfg: rd target skipped by ");
    sapp(b, (int)sizeof(b), why);
    log_msg(b);
    g_rd_flagged = 1;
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
    rep_ll(key, ((LONGLONG)ft.hi << 32) | ft.lo /* E2 allowed-diff: kit ce.h FILETIME names */);
}

/* QR (QP field lesson: a MISSING cfg failed 100% silently and the RAW-PASS
 * trip was lost): loud-absent + stick-root evidence + report field. */
static char g_cfg_found[48];   /* path of the cfg that parsed; "" = absent */

static void stick_probe(int n)
{   /* list cfg/sensus-named entries at \UHn root (bounded): a near-miss
     * filename becomes VISIBLE in the next capture instead of a ghost run */
    WCHAR pat[64];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int k = 0;
    lstrcpynW(pat, L"\\UH", 4);
    {
        int i = n;
        WCHAR num[8];
        int j = 0;
        if (i >= 10) num[j++] = (WCHAR)(L'0' + i / 10);
        num[j++] = (WCHAR)(L'0' + i % 10);
        num[j] = 0;
        sappW(pat, (int)(sizeof(pat) / sizeof(WCHAR)), num);
    }
    sappW(pat, (int)(sizeof(pat) / sizeof(WCHAR)), L"\\*");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        char nmA[64], cmp[64];
        int i;
        if (++k > 60) break;
        w2u8(fd.cFileName, nmA, (int)sizeof(nmA));
        for (i = 0; cmp[i] = nmA[i]; i++)
            if (cmp[i] >= 'A' && cmp[i] <= 'Z') cmp[i] = (char)(cmp[i] + 32);
        if (strstr(cmp, "cfg") || strstr(cmp, "sensus")) {
            char m[96];
            scpy(m, (int)sizeof(m), "cfg: near-miss '\\UH");
            { char nb[8]; u32s((unsigned)n, nb); sapp(m, (int)sizeof(m), nb); }
            sapp(m, (int)sizeof(m), "\\");
            sapp(m, (int)sizeof(m), nmA);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                sapp(m, (int)sizeof(m), " (DIRECTORY - cfg must be a file at stick root)");
            log_msg(m);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/* cfg on any \UHn (simple key=value lines, '#' comments): level=N, nostore=1 */
static void load_cfg(void)
{
    static char buf[2048];   /* QM review M2: one whole-file parse, no chunks */
    WCHAR path[48];
    char msg[160];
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
        w2u8(wpath, g_cfg_found, (int)sizeof(g_cfg_found));
        /* QM review M2: read the file completely (bounded retry loop) and
         * parse ONCE. The old 127-byte chunk loop re-parsed each independent
         * chunk, corrupting any value straddling a boundary (long grab=).
         * GetFileSize: this is a filesystem handle (\UH* stick); the QM
         * generic-file-API ban covers OpenStore/OpenPartition handles only. */
        {
            DWORD total = GetFileSize(h, NULL), want;
            char *eq, *val;
            if (total == INVALID_FILE_SIZE) total = 0;
            want = (total > (DWORD)sizeof(buf) - 1) ? (DWORD)sizeof(buf) - 1 : total;
            if (total > (DWORD)sizeof(buf) - 1) log_msg("cfg: >2KB, tail ignored");
            while (rd < want) {
                DWORD got = 0;
                if (!ReadFile(h, buf + rd, want - rd, &got, NULL) || got == 0) break;
                rd += got;
            }
            buf[rd] = 0;
            /* QP rev2 encoding guards (fail-visible, from operator Q&A):
             * UTF-16 ("Unicode" in Notepad) would parse NOTHING silently;
             * a UTF-8 BOM would silently kill the FIRST key (= usually rd). */
            if (rd >= 2 && (unsigned char)buf[0] == 0xFF && (unsigned char)buf[1] == 0xFE) {
                log_msg("cfg: UTF-16LE file - save as ANSI or UTF-8, keys are ASCII; file ignored");
                scpy(g_cfg_found, (int)sizeof(g_cfg_found), "REJECTED-utf16le");
                CloseHandle(h);
                return;
            }
            if (rd >= 2 && (unsigned char)buf[0] == 0xFE && (unsigned char)buf[1] == 0xFF) {
                log_msg("cfg: UTF-16BE file - save as ANSI or UTF-8, keys are ASCII; file ignored");
                scpy(g_cfg_found, (int)sizeof(g_cfg_found), "REJECTED-utf16be");
                CloseHandle(h);
                return;
            }
            if (rd >= 3 && (unsigned char)buf[0] == 0xEF
                        && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF) {
                memmove(buf, buf + 3, rd - 3);
                buf[rd - 3] = 0;
                rd -= 3;
                log_msg("cfg: stripped UTF-8 BOM");
            }
            for (eq = buf; *eq; ) {
                while (*eq == ' ' || *eq == '\r' || *eq == '\n' || *eq == '\t') eq++;
                if (!*eq) break;
                if (*eq == '#') { while (*eq && *eq != '\n' && *eq != '\r') eq++; continue; }
                val = eq;
                val_scan(&val);              /* stops at '=', CR or LF */
                if (*val == '=') {
                    char *resume;
                    *val = 0;
                    /* QP ROOT FIX: the value ends at the END OF LINE. The
                     * QO/QN field bug: branches read val with strlen(), which
                     * ran to the END OF BUFFER, so "rd=DSK0_" swallowed the
                     * next line (g_rd_name became "DSK0_\r\nGRAB_IDS=1" -
                     * visible in both captures' rd_target field). Any key
                     * above rd= in the file could be swallowed the same way. */
                    val++;
                    resume = val;
                    while (*resume && *resume != '\n' && *resume != '\r')
                        resume++;
                    /* QU LOADER FIX: the QP root-fix wrote the end-of-line
                     * NUL OVER the delimiter itself, and continued with
                     * 'eq = resume' - landing on that fresh NUL - so every
                     * line AFTER the first was silently lost. Field case:
                     * 4-line cfg (rd/probe/nor/grab) the night of 2026-12-26:
                     * rd= (line 1) worked, the other three keys vanished and
                     * 'nor: disabled (cfg nor absent)' misattributed it to
                     * the operator. First multi-line cfg in the field since
                     * the QP rewrite, first time this path executed.
                     * Write the NUL, THEN step past it; the whitespace skip
                     * above eats the remaining CRLF. */
                    if (*resume) *resume++ = 0;
                    if (seqi(eq, "level") == 0) {
                        g_store_level = atoi(val);
                        g_level_pinned = 1;
                    }
                    else if (seqi(eq, "nostore") == 0 && atoi(val) != 0)
                        g_store_level = -1;
                    else if (seqi(eq, "autoguard") == 0)
                        g_autoguard = atoi(val) != 0;
                    else if (seqi(eq, "nor") == 0)
                        g_nor = atoi(val) != 0;   /* QT: consent gate for step_nor */
                    else if (seqi(eq, "cap") == 0) {
                        /* M3: capture lane gate. cap=auto = all rows, skip the
                         * picker wait; cap=off = probe-only (today's flow);
                         * anything else (incl. cap=pick) = picker. Trim like
                         * rd=/probe= - a trailing space must not swallow the
                         * intent (QU M1 class). Unknown values are echoed. */
                        char *cv = val;
                        int vl;
                        while (*cv == ' ' || *cv == '\t') cv++;
                        vl = (int)strlen(cv);
                        while (vl > 0 && (cv[vl-1] == ' ' || cv[vl-1] == '\t'))
                            cv[--vl] = 0;
                        if (seqi(cv, "auto") == 0) {
                            g_cap_mode = 1;
                            scpy(g_cfg_cap_desc, (int)sizeof(g_cfg_cap_desc), "auto");
                        } else if (seqi(cv, "off") == 0) {
                            g_cap_mode = 0;
                            scpy(g_cfg_cap_desc, (int)sizeof(g_cfg_cap_desc), "off");
                        } else {
                            g_cap_mode = 2;
                            if (seqi(cv, "pick") == 0)
                                scpy(g_cfg_cap_desc, (int)sizeof(g_cfg_cap_desc), "pick");
                            else {
                                scpy(g_cfg_cap_desc, (int)sizeof(g_cfg_cap_desc), "UNKNOWN:");
                                sapp(g_cfg_cap_desc, (int)sizeof(g_cfg_cap_desc), cv);
                                log_msg("cfg: cap= unknown value - picker default");
                            }
                        }
                    }
                    else if (seqi(eq, "grab_ids") == 0)
                        g_grab_ids = atoi(val) != 0;
                    else if (seqi(eq, "rd") == 0) {
                        int vl = (int)strlen(val);
                        while (vl > 0 && (unsigned char)val[vl-1] <= ' ') val[--vl] = 0;
                        sp_norm_name(val, g_rd_name, (int)sizeof(g_rd_name));
                        /* accept rd=DSK0 / DSK0_ / DSK0__: sanitized dev
                         * names compare WITHOUT the trailing '_'. (QN/QO
                         * history: bare-CR cfg files glued GRAB_IDS into
                         * this value - fixed above by val_scan; the strip
                         * loops also make injection past the line end
                         * impossible even with a malformed file) */
                        {
                            int rl = (int)strlen(g_rd_name);
                            while (rl > 0 && (unsigned char)g_rd_name[rl-1] <= ' ')
                                g_rd_name[--rl] = 0;
                            while (rl > 0 && g_rd_name[rl-1] == '_')
                                g_rd_name[--rl] = 0;
                        }
                    }
                    else if (seqi(eq, "grab") == 0) {
                        int vl;
                        while (*val == ' ' || *val == '\t') val++;
                        vl = (int)strlen(val);
                        while (vl > 0 && (unsigned char)val[vl-1] <= ' ')
                            val[--vl] = 0;
                        scpy(g_grab_spec, (int)sizeof(g_grab_spec), val);
                    }
                    else if (seqi(eq, "auto") == 0)
                        g_auto_enable = atoi(val) != 0;
                    else if (seqi(eq, "reset") == 0 && atoi(val) != 0)
                        g_cfg_reset = 1;
                    else if (seqi(eq, "skip") == 0) {
                        while (*val == ' ') val++;
                        while (*val && *val != '\r' && *val != '\n' && *val != '#'
                               && g_skip_n < 8) {
                            int j = 0;
                            while (*val && *val != ',' && *val != '\r' && *val != '\n'
                                   && *val != ' ' && *val != '\t' && j < 23)
                                g_skip[g_skip_n][j++] = *val++;
                            g_skip[g_skip_n][j] = 0;
                            if (j > 0) g_skip_n++;
                            while (*val == ',' || *val == ' ' || *val == '\t') val++;
                        }
                    }
                    else if (seqi(eq, "probe") == 0) {
                        /* QS: follow-ups after RAW-PASS. Value is either
                         * 'tailscan' (walk the MBR-derived OS tail in
                         * 8192-sector frame slots hunting third-party-style
                         * table headers) or up to 8 comma-separated LBAs
                         * (4 KiB blob + header decode each).
                         * QU review (M1): trailing space/tab defeated seqi
                         * and the intent vanished into the LBA parse with NO
                         * record - trim like rd= and ALWAYS report what we
                         * understood (cfg_probe key in store_census). */
                        char *pv = val;
                        int vl;
                        while (*pv == ' ' || *pv == '\t') pv++;
                        vl = (int)strlen(pv);
                        while (vl > 0 && (pv[vl-1] == ' ' || pv[vl-1] == '\t'))
                            pv[--vl] = 0;
                        if (seqi(pv, "tailscan") == 0) {
                            g_probe_tailscan = 1;
                            scpy(g_cfg_probe_desc, (int)sizeof(g_cfg_probe_desc),
                                 "tailscan");
                        } else {
                            char *pv0 = pv;    /* keep start: the LBA scan
                                                * advances pv to the end */
                            while (*pv && g_probe_n < 8) {
                                DWORD v = 0, dig = 0;
                                while (*pv >= '0' && *pv <= '9') {
                                    v = v * 10u + (DWORD)(*pv - '0'); dig++; pv++;
                                }
                                if (dig) g_probe_lba[g_probe_n++] = v;
                                while (*pv && *pv != ',') pv++;
                                if (*pv == ',') pv++;
                            }
                            if (g_probe_n)
                                { char b[32]; scpy(b, (int)sizeof(b), "lba ");
                                  u32s((unsigned)g_probe_n, b + strlen(b));
                                  scpy(g_cfg_probe_desc,
                                       (int)sizeof(g_cfg_probe_desc), b); }
                            else
                                { char b[48]; scpy(b, (int)sizeof(b), "UNKNOWN:");
                                  sapp(b, (int)sizeof(b), pv0);
                                  scpy(g_cfg_probe_desc,
                                       (int)sizeof(g_cfg_probe_desc), b); }
                        }
                        { char b[72]; scpy(b, (int)sizeof(b), "cfg: probe=");
                          sapp(b, (int)sizeof(b),
                               g_cfg_probe_desc[0] ? g_cfg_probe_desc : "''");
                          log_msg(b); }
                    }
                    eq = resume;   /* next line after this key=value */
                } else if (!*val) break;
                else { eq = val + 1; continue; } /* junk line without '=': skip */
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
        if (g_cfg_cap_desc[0]) {
            char b[48]; scpy(b, (int)sizeof(b), "cfg: cap=");
            sapp(b, (int)sizeof(b), g_cfg_cap_desc); log_msg(b);
        }
        if (g_rd_name[0]) {
            char b[48]; scpy(b, (int)sizeof(b), "cfg: rd=RAW-PASS ");
            sapp(b, (int)sizeof(b), g_rd_name); log_msg(b);
        }
        return; /* first cfg found wins */
    }
    /* QR: never silently absent. Loud log + stick-root near-miss evidence
     * (typo'd names/dirs show up in the capture log). */
    log_msg("cfg: NOT FOUND on any UH0..15 (expected SensusProbe-cfg.txt at stick root) - running defaults");
    for (n = 0; n < 16; n++)
        stick_probe(n);
}

/* ---------------- public cfg (forensics.c shares the one stick cfg) ------- */

void sp_cfg_load(void)
{
    static int done = 0;
    if (!done) { done = 1; load_cfg(); }
}
int sp_cfg_grab_ids(void) { return g_grab_ids; }
const char *sp_cfg_grab_spec(void) { return g_grab_spec; }
int sp_cfg_nor(void) { return g_nor; }
int sp_cfg_cap(void) { return g_cap_mode; }

/* M3 capture lane: DSK0 geometry as seen by the LIVE census (level-0
 * metadata always runs). Returns 0 = never seen / 32-bit sector overflow
 * (SG_REQ semantics) - the capture lane then refuses, fail-visible. */
int sp_dsk0_geometry(unsigned long *sectors32, unsigned long *bps)
{
    if (!g_dsk0_seen || g_dsk0_sectors <= 0 || g_dsk0_sectors > 0xFFFFFFFFll)
        return 0;
    if (sectors32) *sectors32 = (unsigned long)g_dsk0_sectors;
    if (bps) *bps = g_dsk0_bps ? g_dsk0_bps : 512;
    return 1;
}

/* ---------------- auto-ladder state file (QL) ----------------
 * Our own file on the stick (cfg is human-owned and NEVER written here).
 * Small text, rewritten whole + flushed at every marker - it is the crash
 * boundary record, so nothing is buffered. */

static void state_save(void)
{
    char txt[768];
    HANDLE h;
    DWORD wr;
    if (!g_have_state) return;
    sp_serialize(&g_st, txt, (int)sizeof(txt));
    h = CreateFileW(g_state_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, txt, (DWORD)strlen(txt), &wr, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
}

static void state_find_read(void)
{
    WCHAR path[64];
    int n, pass;

    for (pass = 0; pass < 2; pass++) {
        /* pass 0: existing state anywhere (read+parse). pass 1: first volume
         * that takes us at all -> becomes the state volume (file created on
         * first save). */
        for (n = 0; n < 16; n++) {
            WCHAR num[8];
            int j = 0, i = n;
            HANDLE h;
            if (i >= 10) num[j++] = (WCHAR)(L'0' + i / 10);
            num[j++] = (WCHAR)(L'0' + i % 10);
            num[j] = 0;
            lstrcpynW(path, L"\\UH", 4);
            sappW(path, (int)(sizeof(path) / sizeof(WCHAR)), num);
            sappW(path, (int)(sizeof(path) / sizeof(WCHAR)), L"\\SensusProbe-state.txt");
            h = CreateFileW(path, pass == 0 ? GENERIC_READ : GENERIC_WRITE,
                            FILE_SHARE_READ, NULL,
                            pass == 0 ? OPEN_EXISTING : OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) continue;
            if (pass == 0) {
                char txt[1024];
                DWORD rd = 0;
                ReadFile(h, txt, (DWORD)(sizeof(txt) - 1), &rd, NULL);
                txt[rd] = 0;
                CloseHandle(h);
                lstrcpynW(g_state_path, path, 64);
                g_have_state = 1;
                sp_reset(&g_st);
                g_state_loaded = sp_parse(&g_st, txt);
                log_msg(g_state_loaded ? "autoladder: state loaded"
                                       : "autoladder: state unreadable");
                return;
            }
            CloseHandle(h);
            lstrcpynW(g_state_path, path, 64);
            g_have_state = 1;
            sp_reset(&g_st);
            log_msg("autoladder: state volume new");
            return;
        }
    }
    log_msg("autoladder: no state volume");
}

/* ---- QU review (H): NOR lane pending isolation (nor.c calls these) ----
 * The nor step is consented risk (cfg nor=1). Before it runs, the ladder
 * pending marker moves to the store-less "NorStep" and is flushed to the
 * stick: a kernel-level death inside vendor NOR code then leaves EVIDENCE on
 * the stick and, on next boot, sp_apply_death counts the death WITHOUT
 * ring-blaming the innocent census stores (learned-skipping DSK0 would
 * silence the rd= goal path until reset=1). On clean exit, pending returns
 * to "export" so a later export-phase death keeps its normal semantics. */
void sp_state_nor_begin(void)
{
    if (!g_have_state) { log_msg("nor: no state volume - pending marker skipped");
                         return; }
    sp_note_nor_start(&g_st, GetTickCount());
    state_save();
}

void sp_state_nor_end(void)
{
    if (!g_have_state || strcmp(g_st.pending_op, "NorStep") != 0) return;
    sp_note_census_done(&g_st, GetTickCount());
    state_save();
}

/* ---- M3: capture-lane pending isolation (capture.c calls these) ----
 * Same doctrine as the NorStep exemption above: a picker START (or cfg
 * cap=auto) is CONSENTED capture - a kernel-level death inside it counts as
 * a death but must not learned-skip innocent census stores. spstate.c is
 * frozen (its exemption table knows only "NorStep"), so the store-less
 * marker is set here WITH the escalation ring cleared: apply_death then
 * sees no pending store and an empty ring => deaths++ / blamed=(none).
 * The ring is provably stale at capture time (census finished minutes
 * earlier behind the picker) - clearing only hardens that for cap=auto. */
void sp_state_cap_begin(void)
{
    if (!g_have_state) { log_msg("capture: no state volume - pending marker skipped");
                         return; }
    sp_note_pending(&g_st, "Cap32", "", "", GetTickCount());
    g_st.esc_n = 0;
    state_save();
}

void sp_state_cap_end(void)
{
    if (!g_have_state || strcmp(g_st.pending_op, "Cap32") != 0) return;
    sp_note_census_done(&g_st, GetTickCount());
    state_save();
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

/* QM: sanctioned CE-native raw read on a STORE handle. One SG entry,
 * METHOD_BUFFERED marshaling done by fsdmgr. Returns 1 on success.
 * NEVER use ReadFile/SetFilePointer on store or partition handles - see file
 * header; that dispatch bug rebooted the unit twice (QI/QK). */
static int sg_read(HANDLE hStore, DWORD start_sec, DWORD nsec,
                   unsigned char *buf, DWORD *err_out)
{
    SP_SG_REQ rq;
    DWORD got = 0;
    BOOL ok;

    memset(&rq, 0, sizeof(rq));
    rq.sr_start   = start_sec;
    rq.sr_num_sec = nsec;
    rq.sr_num_sg  = 1;
    rq.sr_callback = NULL;
    rq.sr_sglist[0].sb_buf = buf;
    rq.sr_sglist[0].sb_len = nsec * 512u;
    ok = DeviceIoControl(hStore, SP_IOCTL_DISK_READ, &rq, (DWORD)sizeof(rq),
                         buf, nsec * 512u, &got, NULL);
    *err_out = GetLastError();
    return ok ? 1 : 0;
}

/* QS (third-party cross-intel, ihu-emmc-dump): a community dumper that read
 * the WHOLE 6560 MiB DSK0 on a 3.2 measured that the eMMC driver path
 * accepts only 4 sectors (2 KiB) per IOCTL_DISK_READ - alignment did not
 * raise the ceiling (their dump.c comment). QM proved 16 sectors work on
 * DSK1_ (USB driver), so the ceiling is per-store. Ladder, mirroring their
 * field-proven read_chunk(): whole request once -> 4-sector chunks ->
 * single sectors (with retries) -> zero-fill + count. Blob layout is
 * unchanged; a partially unreadable blob still ships, bad count reported. */
static int sg_read_ladder(HANDLE hStore, DWORD start_sec, DWORD nsec,
                          unsigned char *buf, DWORD *bad_out, DWORD *err_out)
{
    DWORD sec;
    int tried, ok = 0;

    *bad_out = 0;
    for (tried = 0; tried < 2 && !ok; tried++)     /* fast path first: QM
                                                    * proved 16-sector reads
                                                    * work on some drivers */
        ok = sg_read(hStore, start_sec, nsec, buf, err_out);
    if (ok) return 1;

    /* capped/rejecting driver: per-sector (our blobs are <=16 sectors, so
     * the intermediate 4-sector stage would save at most a dozen IOCTLs) */
    for (sec = 0; sec < nsec; sec++) {
        int t, ok1 = 0;
        for (t = 0; t < 3 && !ok1; t++)
            ok1 = sg_read(hStore, start_sec + sec, 1, buf + sec * 512u, err_out);
        if (ok1) continue;
        memset(buf + sec * 512u, 0, 512);
        (*bad_out)++;
    }
    return *bad_out < nsec;
}

/* ---------------- M3 capture SG lane (capture.c) ----------------------------
 * Same SG_REQ pump raw_pass proved, opened on demand for ONE capture run and
 * held across files. The QM ban still rules: NO ReadFile/SetFilePointer on
 * this handle - IOCTL_DISK_READ only (see file header). Ladder mirrors the
 * field-proven full-dump reader (docs/analysis_thirdparty_emmc_dump): whole
 * request -> 4-sector chunks (the measured DSK0 ceiling) -> single sectors
 * with retries -> zero-fill + count.
 * QZ policy change (field-driven, capture sensusprobe-QY): the 3.2 eMMC
 * carries a vendor read-protect zone near LBA 0 - the third-party full dump
 * (§2c) zero-filled ~16386 sectors there and SHIPPED, while our QY run died
 * at the first fully-unreadable 256 KiB window (1017 sectors, deterministic
 * across two runs: 505 + 512, zone start LBA % 512 == 7). So an all-bad
 * window is NO LONGER fatal by itself: we probe one sector just past the
 * window and the last-known-good LBA; if EITHER answers, the device is alive,
 * the window is a protected region -> zero-fill, count, continue. A run only
 * aborts when the device answers NEITHER probe (genuinely dead - it can still
 * never masquerade as data) or the zero-filled total passes 1 GiB. */
HANDLE sp_sg_open(const char *norm)
{
    static const char *const fns[] = { "FindFirstStore", "FindNextStore",
                                       "FindCloseStore", "OpenStore" };
    HMODULE hApi;
    FN_FINDFIRSTSTORE pFirst;
    FN_FINDNEXTSTORE  pNext;
    FN_FINDCLOSESTORE pClose;
    FN_OPENSTORE      pOpen;
    const char *src;
    STOREINFO si;
    HANDLE hSearch, hStore = INVALID_HANDLE_VALUE;
    char want[SP_NAME];

    g_sg_bad = 0;
    g_sg_first_bad = ~0ull;
    g_sg_last_good = ~0ull;
    g_sg_first_err = 0;
    g_sg_ok4 = 0; g_sg_ok1 = 0;
    sp_norm_name(norm ? norm : "DSK0", want, (int)sizeof(want));
    if (g_have_state && sp_learned_hit(&g_st, want)) {
        /* a store the crash-ladder learned-skipped stays closed even for a
         * consented capture - fail visible, the picker reports the refusal */
        log_msg("capture: store learned-skipped by ladder - SG lane refused");
        return INVALID_HANDLE_VALUE;
    }
    hApi = LoadLibraryExW(L"storeapi.dll", NULL, 0);
    pFirst = (FN_FINDFIRSTSTORE)sres(hApi, fns[0], &src);
    pNext  = (FN_FINDNEXTSTORE)sres(hApi, fns[1], &src);
    pClose = (FN_FINDCLOSESTORE)sres(hApi, fns[2], &src);
    pOpen  = (FN_OPENSTORE)sres(hApi, fns[3], &src);
    if (!pFirst || !pNext || !pClose || !pOpen) return INVALID_HANDLE_VALUE;

    memset(&si, 0, sizeof(si));
    si.cbSize = sizeof(si);
    hSearch = pFirst(&si);
    if (hSearch == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    do {
        char dev[96], dev_san[96], nz[SP_NAME];
        w2u8(si.szDeviceName, dev, (int)sizeof(dev));
        if (!dev[0]) break;
        san(dev);
        lstrcpynA(dev_san, dev, (int)sizeof(dev_san));
        sp_norm_name(dev_san, nz, (int)sizeof(nz));
        if (strcmp(nz, want) == 0) {
            SetLastError(0);
            hStore = pOpen(si.szDeviceName);
            break;
        }
    } while (pNext(hSearch, &si));
    pClose(hSearch);
    return hStore;
}

void sp_sg_close(HANDLE h)
{
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

int sp_sg_read_range(void *ctx, int src, unsigned long long abs_byte,
                     void *dst, unsigned long n)
{
    HANDLE h = (HANDLE)ctx;
    unsigned char *buf = (unsigned char *)dst;
    unsigned long long sec, left;
    unsigned long bad_here = 0;
    DWORD err = 0;

    (void)src;                       /* CAP32_SRC_EMMC lane; dispatch in capture.c */
    if (!h || h == INVALID_HANDLE_VALUE || !dst) return 0;
    if ((n % 512u) != 0 || (abs_byte % 512u) != 0) return 0;
    sec  = abs_byte / 512u;
    left = n / 512u;
    if (sec + left > 0xFFFFFFFFull) return 0;         /* SG_REQ: 32-bit sector space */
    if (!left) return 1;

    {   int t, ok = 0;
        /* whole-request attempt ONLY for blob-class sizes (<=16 sectors - the
         * proven raw_pass shape). A 256 KiB METHOD_BUFFERED SG request has
         * never been field-proven on DSK0; the measured driver ceiling is
         * 4 sectors, so chunked calls go straight to that stage. */
        if (left <= 16)
            for (t = 0; t < 2 && !ok; t++)
                ok = sg_read(h, (DWORD)sec, (DWORD)left, buf, &err);
        if (ok) { g_sg_ok4++; return 1; }
    }
    {   unsigned char probe[512];                  /* liveness probes use the
                                                    * lane-wide g_sg_last_good */
        while (left) {
            DWORD take = left > 4 ? 4 : (DWORD)left;
            int t, ok = 0;
            unsigned long win_bad = 0;
            for (t = 0; t < 2 && !ok; t++)
                ok = sg_read(h, (DWORD)sec, take, buf, &err);
            if (ok) {
                g_sg_ok4++;
                g_sg_last_good = sec;
            } else {
                DWORD s;
                for (s = 0; s < take; s++) {
                    int k, ok1 = 0;
                    for (k = 0; k < 3 && !ok1; k++)
                        ok1 = sg_read(h, (DWORD)(sec + s), 1, buf + (size_t)s * 512u, &err);
                    if (ok1) {
                        g_sg_ok1++;
                        g_sg_last_good = sec + s;
                    } else {
                        memset(buf + (size_t)s * 512u, 0, 512);
                        if (g_sg_first_bad == ~0ull) {
                            g_sg_first_bad = sec + s;   /* telemetry: WHERE it started */
                            g_sg_first_err = err;
                        }
                        win_bad++;
                    }
                }
                bad_here += win_bad;
                if (win_bad == take) {
                    /* Whole window unreadable. QZ: that is this device's KNOWN
                     * read-protect signature, not proof of death - probe past
                     * the window, then the last known-good LBA. Neither
                     * answering IS death (or a handle the driver stopped
                     * serving) -> abort: a dead device still can never
                     * masquerade as data. */
                    int alive = 0;
                    SetLastError(0);
                    if (sg_read(h, (DWORD)(sec + take), 1, probe, &err)) alive = 1;
                    else if (g_sg_last_good != ~0ull
                             && sg_read(h, (DWORD)g_sg_last_good, 1, probe, &err)) alive = 1;
                    if (!alive) { g_sg_bad += bad_here; return 0; }
                    /* alive: protected region -> zero-filled window ships, continue */
                }
                if (g_sg_bad + bad_here > SG_PROBE_SECTORS_MAX) {
                    g_sg_bad += bad_here;          /* bounded: >1 GiB zero-fill */
                    return 0;
                }
            }
            sec  += take;
            buf  += (size_t)take * 512u;
            left -= take;
        }
    }
    g_sg_bad += bad_here;
    return 1;                            /* holes are zero-filled, counted and
                                          * reported; the blob still ships */
}

unsigned long sp_sg_bad_count(void) { return g_sg_bad; }

/* QZ C: one-call telemetry dump for the capture lane log line. */
void sp_sg_stats(unsigned long long *first_bad, DWORD *first_err,
                 unsigned long *ok4, unsigned long *ok1)
{
    if (first_bad) *first_bad = g_sg_first_bad;
    if (first_err) *first_err = g_sg_first_err;
    if (ok4) *ok4 = g_sg_ok4;
    if (ok1) *ok1 = g_sg_ok1;
}

static unsigned ld32le(const unsigned char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8)
         | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

/* One RAW-PASS on the cfg rd= store: head 16 sectors (+MBR/GPT/hole decode),
 * tail 8 sectors, and the 3.0 user-area probe LBA. Evidence blobs go to the
 * capture folder; the stick pass doubles as the positive control (its MBR +
 * FAT boot sectors are cross-checkable PC-side). */
static void raw_pass(const char *dev_san, HANDLE hStore, ULONGLONG total_sectors)
{
    char key[96], msg[200];
    unsigned char *b8, *b4;
    DWORD err = 0;
    int i;

    scpy(msg, (int)sizeof(msg), "store breadcrumb: RAW-PASS(IOCTL_DISK_READ) ");
    sapp(msg, (int)sizeof(msg), dev_san);
    sp_note_pending(&g_st, "RawPass", dev_san, "", GetTickCount());
    state_save();
    log_msg(msg);

    b8 = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE);
    b4 = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
    if (!b8 || !b4) { rep_err("rawpass_alloc", 0); if (b8) VirtualFree(b8, 0, MEM_RELEASE); if (b4) VirtualFree(b4, 0, MEM_RELEASE); return; }

    /* ---- head 16 sectors ---- */
    {
        DWORD bad = 0;
    if (sg_read_ladder(hStore, 0, 16, b8, &bad, &err)) {
        kbuild(key, (int)sizeof(key), "ce_head_bad_", -1, dev_san);
        rep_i(key, (int)bad);       /* QS: zero-filled unreadables (their
                                     * full dump hit 16386 near the start) */
        kbuild(key, (int)sizeof(key), "ce_head_crc_", -1, dev_san);
        rep_hex(key, crc32_update(0, b8, 8192));
        kbuild(key, (int)sizeof(key), "ce_mbr_sig_", -1, dev_san);
        rep_hex(key, (unsigned)b8[510] | ((unsigned)b8[511] << 8));
        kbuild(key, (int)sizeof(key), "ce_gpt_lba1_", -1, dev_san);
        rep_ok(key, memcmp(b8 + 512, "EFI PART", 8) == 0);
        {
            LSMAP mp;
            int i;
            ls_map(b8, (total_sectors > 0xFFFFFFFFull) ? 0xFFFFFFFFu
                                                       : (unsigned)total_sectors, &mp);
            kbuild(key, (int)sizeof(key), "ce_mbr_holes_", -1, dev_san);
            rep_i(key, mp.n_holes);
            for (i = 0; i < mp.n_holes; i++) {
                kbuild(key, (int)sizeof(key), "ce_hole", i, "_start");
                rep_ll(key, (LONGLONG)mp.hole_start[i]);
                kbuild(key, (int)sizeof(key), "ce_hole", i, "_sectors");
                rep_ll(key, (LONGLONG)mp.hole_sectors[i]);
            }
        }
        kbuild(key, (int)sizeof(key), dev_san, -1, "_head16.bin");
        rep_ok("head_blob_written", rep_add_file(g_report_dir, key, b8, 8192));
    } else {
        kbuild(key, (int)sizeof(key), "ce_head_read_", -1, dev_san);
        rep_err(key, err);
    }
    }

    /* ---- tail 8 sectors (sector-space is DWORD; skip if store > 2 TiB) ---- */
    if (total_sectors > 16 && total_sectors < 0x100000000ull) {
        DWORD bad = 0;
        if (sg_read_ladder(hStore, (DWORD)(total_sectors - 8), 8, b4, &bad, &err)) {
            kbuild(key, (int)sizeof(key), "ce_tail_bad_", -1, dev_san);
            rep_i(key, (int)bad);
            kbuild(key, (int)sizeof(key), "ce_tail_crc_", -1, dev_san);
            rep_hex(key, crc32_update(0, b4, 4096));
            if (memcmp(b4, "EFI PART", 8) == 0) {
                kbuild(key, (int)sizeof(key), "ce_gpt_backup_tail_", -1, dev_san);
                rep_ok(key, 1);
            }
            /* QN: export the tail too - for DSK0 this is the HPA / backup-GPT
             * evidence and a crc alone cannot be inspected PC-side */
            kbuild(key, (int)sizeof(key), dev_san, -1, "_tail8.bin");
            rep_ok("tail_blob_written", rep_add_file(g_report_dir, key, b4, 4096));
        } else {
            kbuild(key, (int)sizeof(key), "ce_tail_read_", -1, dev_san);
            rep_err(key, err);
        }
    }

    /* ---- user-area probe LBA 11763712 (SensusCapture-RE 3.0 constant;
     * ihu-emmc-dump's NAND_MAP puts this LBA exactly 52 frame slots (8192
     * sectors/slot) into RAMIMAGE2 -> on 3.2 expect a frame header, NOT a
     * 3.0 blob; decoded on-device as the cross-check of their constants) -- */
    if (total_sectors > 11763712ull + 8) {
        DWORD bad = 0;
        if (sg_read_ladder(hStore, 11763712, 8, b4, &bad, &err)) {
            kbuild(key, (int)sizeof(key), "ce_probe30_bad_", -1, dev_san);
            rep_i(key, (int)bad);
            kbuild(key, (int)sizeof(key), "ce_probe30_crc_", -1, dev_san);
            rep_hex(key, crc32_update(0, b4, 4096));
            if (bad < 8) {   /* header sector actually readable */
                unsigned c32 = 0, usize = 0, fsize = 0;
                memcpy(&c32, b4, 4); memcpy(&usize, b4 + 4, 4);
                memcpy(&fsize, b4 + 8, 4);
                kbuild(key, (int)sizeof(key), "ce_probe30_fsize_", -1, dev_san);
                rep_hex(key, fsize);
                kbuild(key, (int)sizeof(key), "ce_probe30_usize_", -1, dev_san);
                rep_hex(key, usize);
                kbuild(key, (int)sizeof(key), "ce_probe30_sum32_", -1, dev_san);
                rep_hex(key, c32);   /* PC-side: verify vs full-slot sum32 */
                /* plausibility only: their frame_at() also sum32-checks the
                 * whole 4 MiB slot, impossible from an 8-sector blob */
                kbuild(key, (int)sizeof(key), "ce_probe30_framehdr_", -1, dev_san);
                rep_ok(key, fsize > 12 && fsize <= 0x400000u
                                 && usize > 0 && usize <= 64u * 1024u * 1024u);
            }
            kbuild(key, (int)sizeof(key), dev_san, -1, "_probe30.bin");
            rep_ok("probe30_blob_written", rep_add_file(g_report_dir, key, b4, 4096));
        } else {
            kbuild(key, (int)sizeof(key), "ce_probe30_read_", -1, dev_san);
            rep_err(key, err);
        }
    }

    /* ---- QS: cfg probe= individual LBAs (4 KiB blob + frame decode) ---- */
    for (i = 0; i < g_probe_n && total_sectors <= 0xFFFFFFFFull; i++) {
        DWORD lba = g_probe_lba[i], bad = 0;
        if (lba + 8 > (DWORD)total_sectors) continue;
        if (sg_read_ladder(hStore, lba, 8, b4, &bad, &err)) {
            kbuild(key, (int)sizeof(key), "ce_prb", i, "_bad");
            rep_i(key, (int)bad);
            kbuild(key, (int)sizeof(key), "ce_prb", i, "_crc");
            rep_hex(key, crc32_update(0, b4, 4096));
            kbuild(key, (int)sizeof(key), "ce_prb", i, "_fsize");
            rep_hex(key, ld32le(b4 + 8));
            kbuild(key, (int)sizeof(key), "ce_prb", i, "_usize");
            rep_hex(key, ld32le(b4 + 4));
            kbuild(key, (int)sizeof(key), "ce_prb", i, "_hdr");
            rep_ok(key, ld32le(b4 + 8) > 12 && ld32le(b4 + 8) <= 0x400000u
                            && ld32le(b4 + 4) > 0
                            && ld32le(b4 + 4) <= 64u * 1024u * 1024u);
            kbuild(key, (int)sizeof(key), dev_san, i, "_prb.bin");
            rep_ok("prb_blob_written", rep_add_file(g_report_dir, key, b4, 4096));
        } else {
            kbuild(key, (int)sizeof(key), "ce_prb", i, "_read");
            rep_err(key, err);
        }
    }

    /* ---- QS: tailscan - third-party frame-table hunt on OUR unit ----
     * From the MBR's last partition end, walk the unpartitioned tail in
     * frame-slot steps (0x400000 B = 8192 sectors) and flag slots whose
     * first sector has a plausible {sum32,usize,fsize} header (full sum32
     * needs the whole 4 MiB slot - plausibility only, runs of adjacent
     * plausible slots are the real signal). DSK0: ~328 single-sector reads. */
    if (g_probe_tailscan && b8[510] == 0x55 && b8[511] == 0xAA
        && total_sectors <= 0xFFFFFFFFull) {
        DWORD total32 = (DWORD)total_sectors, tail = 0, pos, tested = 0;
        int runs = 0, prev = 0;
        for (i = 0; i < 4; i++) {
            int e = 446 + 16 * i;
            DWORD st32 = ld32le(b8 + e + 8), cnt32 = ld32le(b8 + e + 12);
            if (st32 && st32 + cnt32 > tail) tail = st32 + cnt32;
        }
        for (pos = tail; pos < total32 && tested < 512; pos += 8192) {
            DWORD bad = 0;
            int plaus = 0;
            tested++;
            if (sg_read_ladder(hStore, pos, 1, b4, &bad, &err) && !bad) {
                unsigned fs = ld32le(b4 + 8), us = ld32le(b4 + 4);
                plaus = (fs > 12 && fs <= 0x400000u && us > 0
                         && us <= 64u * 1024u * 1024u);
            }
            if (plaus && !prev && runs < 16) {
                kbuild(key, (int)sizeof(key), "ce_scan", runs, "_start");
                rep_ll(key, (LONGLONG)pos);
                kbuild(key, (int)sizeof(key), "ce_scan", runs, "_fsize");
                rep_hex(key, ld32le(b4 + 8));
                kbuild(key, (int)sizeof(key), "ce_scan", runs, "_usize");
                rep_hex(key, ld32le(b4 + 4));
            }
            if (plaus && !prev) runs++;
            prev = plaus;
        }
        kbuild(key, (int)sizeof(key), "ce_scan_tested_", -1, dev_san);
        rep_i(key, (int)tested);
        kbuild(key, (int)sizeof(key), "ce_scan_runs_", -1, dev_san);
        rep_i(key, runs);
        {
            char m[96];
            scpy(m, (int)sizeof(m), "rawpass: tailscan tested=");
            u32s(tested, m + strlen(m));
            sapp(m, (int)sizeof(m), " runs=");
            u32s((unsigned)runs, m + strlen(m));
            log_msg(m);
        }
    }
    VirtualFree(b8, 0, MEM_RELEASE);
    VirtualFree(b4, 0, MEM_RELEASE);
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

    sp_cfg_load();        /* QM review: single idempotent parse shared with forensics */
    state_find_read();

    if (g_cfg_reset) {
        if (g_have_state && g_state_loaded) DeleteFileW(g_state_path);
        sp_reset(&g_st);
        log_msg("autoladder: state reset");
    }

    /* unclean end? pending still set from a previous boot -> blame + strikes */
    if (g_st.valid && g_st.pending_op[0]) {
        char blamed[SP_MAX][SP_NAME];
        char pop[SP_NAME];
        int nb, i;
        lstrcpynA(pop, g_st.pending_op, (int)sizeof(pop)); /* apply clears it */
        nb = sp_apply_death(&g_st, blamed);
        scpy(g_blamed_j, (int)sizeof(g_blamed_j), "");
        for (i = 0; i < nb; i++) {
            if (i) sapp(g_blamed_j, (int)sizeof(g_blamed_j), ",");
            sapp(g_blamed_j, (int)sizeof(g_blamed_j), blamed[i]);
        }
        scpy(msg, (int)sizeof(msg), "autoladder: unclean end pending=");
        sapp(msg, (int)sizeof(msg), pop);          /* QU: NorStep deaths are  */
        sapp(msg, (int)sizeof(msg), "; blamed=");  /* consented - name the op */
        sapp(msg, (int)sizeof(msg), g_blamed_j[0] ? g_blamed_j : "(none)");
        log_msg(msg);
        state_save();
    }

    /* level: pinned cfg wins; else the ladder's stored rung (cap 2 - QM
     * retired levels 3/4: raw access only via explicit cfg rd=) */
    if (!g_level_pinned && g_auto_enable) {
        g_auto_active = 1;
        if (g_st.valid) g_store_level = g_st.level;
        if (g_store_level < 0) g_store_level = 0;
        if (g_store_level > 2) g_store_level = 2;   /* QM: metadata-only cap; raw needs rd= */
    }
    if (g_rd_name[0] && g_store_level < 1) {
        /* cfg rd=NAME is itself an explicit escalation order: without it a
         * fresh ladder (L0) would silently never reach the RAW-PASS */
        g_store_level = 1;
        log_msg("cfg: rd= implies level 1 (RAW-PASS escalation)");
    }

    if (g_store_level < 0) {
        rep_section("store_census");
        rep_s("skipped", "cfg nostore=1");
        rep_s("cfg_found", g_cfg_found[0] ? g_cfg_found : "ABSENT");
        rep_s("cfg_probe", g_cfg_probe_desc[0] ? g_cfg_probe_desc : "none");
        log_msg("store: skipped (cfg nostore)");
        return;
    }

    scpy(msg, (int)sizeof(msg), "store: census begin level=");
    u32s((unsigned)g_store_level, msg + strlen(msg));
    log_msg(msg);

    hApi = LoadLibraryExW(L"storeapi.dll", NULL, 0);
    rep_section("store_census");
    rep_s("storeapi_dll", hApi ? "loaded" : "absent");
    rep_s("cfg_found", g_cfg_found[0] ? g_cfg_found : "ABSENT");
    rep_s("cfg_probe", g_cfg_probe_desc[0] ? g_cfg_probe_desc : "none");
    rep_i("cfg_level", g_store_level);
    rep_i("cfg_autoguard", g_autoguard);
    rep_s("rd_target", g_rd_name[0] ? g_rd_name : "none");
    rep_s("ladder_mode", g_level_pinned ? "pinned"
                  : (g_auto_enable ? (g_auto_active ? "auto" : "manual") : "manual"));
    rep_i("state_valid", g_st.valid);
    rep_i("state_deaths", g_st.deaths);
    rep_i("state_complete", g_st.complete);
    if (g_st.learned_n) {
        char lj[128];
        int i;
        scpy(lj, (int)sizeof(lj), "");
        for (i = 0; i < g_st.learned_n; i++) {
            if (i) sapp(lj, (int)sizeof(lj), ",");
            sapp(lj, (int)sizeof(lj), g_st.learned[i]);
        }
        rep_s("learned_skip", lj);
    }
    if (g_blamed_j[0]) rep_s("blamed_last_boot", g_blamed_j);

    /* tile UI: what rung are we on and what does the state remember */
    {
        char st[256];
        char nb[12];
        scpy(st, (int)sizeof(st), "store census: level ");
        u32s((unsigned)g_store_level, nb);
        sapp(st, (int)sizeof(st), nb);
        sapp(st, (int)sizeof(st), g_level_pinned ? " (pinned)"
                       : (g_auto_enable ? " (auto)" : " (manual)"));
        if (g_st.deaths) {
            sapp(st, (int)sizeof(st), "\ndeaths seen: ");
            u32s((unsigned)g_st.deaths, nb);
            sapp(st, (int)sizeof(st), nb);
        }
        if (g_st.learned_n) {
            int k;
            sapp(st, (int)sizeof(st), "\nskipping (learned): ");
            for (k = 0; k < g_st.learned_n; k++) {
                if (k) sapp(st, (int)sizeof(st), " ");
                sapp(st, (int)sizeof(st), g_st.learned[k]);
            }
        }
        ui_status(st);
    }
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
    sp_note_pending(&g_st, "StoreEnum", "", "", GetTickCount());
    state_save();
    log_msg("store breadcrumb: FindFirstStore");
    rep_shadow(1);                    /* QK: from here, data is crash-safe in log */
    hSearch = pFirstStore(&si);
    if (hSearch == INVALID_HANDLE_VALUE) {
        rep_err("find_first_store", GetLastError());
        rep_shadow(0);
        return;
    }
    do {
        char dev[96], dev_san[96], pname_san[96], vol_san[96], key[96], norm[SP_NAME];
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

        {   /* tile UI: last line before a death = where it died */
            char st[96], nb[12];
            scpy(st, (int)sizeof(st), "store ");
            u32s((unsigned)n_stores, nb);
            sapp(st, (int)sizeof(st), nb);
            sapp(st, (int)sizeof(st), ": ");
            sapp(st, (int)sizeof(st), dev_san);
            if (g_store_level >= 1) sapp(st, (int)sizeof(st), " - escalating");
            ui_status(st);
        }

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

        /* M3: DSK0 geometry for the capture lane, from this level-0 metadata
         * pass (no extra calls - the picker must never add risk to the scan). */
        {
            char nz[SP_NAME];
            sp_norm_name(dev_san, nz, (int)sizeof(nz));
            if (strcmp(nz, "DSK0") == 0) {
                g_dsk0_seen = 1;
                g_dsk0_sectors = (LONGLONG)si.snNumSectors;
                g_dsk0_bps = si.dwBytesPerSector;
            }
        }

        if (g_store_level < 1 || !pOpenStore) {
            if (!pOpenStore) rep_s("open_store", "api_absent");
            if (g_store_level < 1) rep_s("escalation", "level0_metadata_only");
            if (g_rd_name[0] && norm_eq(dev_san)) rd_skipped("level0");
            rep_i("parts_enum", 0);
            if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
            continue; /* level 0: metadata only */
        }

        if (g_skip_n && skip_hit(dev_san)) {
            rep_s("escalation", "skipped_by_cfg");
            if (g_rd_name[0] && norm_eq(dev_san)) rd_skipped("cfg_skip");
            rep_i("parts_enum", 0);
            if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
            continue;
        }
        if (g_autoguard) {
            const char *gr = auto_guard_reason(si.snNumSectors, si.dwBytesPerSector,
                                               si.dwDeviceType, si.dwDeviceFlags);
            if (gr) {
                rep_s("escalation", gr);
                if (g_rd_name[0] && norm_eq(dev_san)) rd_skipped("autoguard");
                rep_i("parts_enum", 0);
                if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
                continue;
            }
        }

        /* QL: learned skip (crash-blamed stores) + pending marker BEFORE the
         * first risky call on this store */
        sp_norm_name(dev_san, norm, (int)sizeof(norm));
        if (sp_learned_hit(&g_st, norm)) {
            rep_s("escalation", "skipped_learned");
            if (g_rd_name[0] && norm_eq(dev_san)) rd_skipped("learned");
            rep_i("parts_enum", 0);
            if (hStore != INVALID_HANDLE_VALUE) CloseHandle(hStore);
            continue;
        }
        sp_note_pending(&g_st, "OpenStore", norm, "", GetTickCount());
        state_save();

        scpy(msg, (int)sizeof(msg), "store breadcrumb: OpenStore ");
        lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
        log_msg(msg);
        hStore = pOpenStore(si.szDeviceName);
        if (hStore == INVALID_HANDLE_VALUE) {
            rep_err("open_store", GetLastError());
            if (g_rd_name[0] && norm_eq(dev_san)) rd_skipped("open_failed");
        }
        else rep_s("open_store", "ok");

        /* QM: explicit RAW-PASS (cfg rd=NAME) - only sanctioned raw read path */
        if (hStore != INVALID_HANDLE_VALUE && g_rd_name[0] && norm_eq(dev_san)) {
            raw_pass(dev_san, hStore, si.snNumSectors);
            rep_s("raw_pass_done", "ioctl_disk_read");
            g_rd_done = 1;    /* QS: ladder fast-forward evidence (finish()) */
            g_rd_seen = 1;
        }

        if (hStore != INVALID_HANDLE_VALUE && pFirstPart && pNextPart) {
            PPARTINFO pi = (PPARTINFO)malloc(sizeof(PARTINFO));
            if (!pi) {
                rep_err("partinfo_alloc", 0);
            } else {
                HANDLE hp;
                pi->cbSize = sizeof(PARTINFO);
                sp_note_pending(&g_st, "PartEnum", norm, "", GetTickCount());
                state_save();
                scpy(msg, (int)sizeof(msg), "store breadcrumb: FindFirstPartition ");
                lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
                log_msg(msg);
                hp = pFirstPart(hStore, pi);
                while (hp != INVALID_HANDLE_VALUE) {
                    w2u8(pi->szPartitionName, pname_san, (int)sizeof(pname_san));
                    san(pname_san);
                    w2u8(pi->szVolumeName, vol_san, (int)sizeof(vol_san));
                    report_part(n_parts, pi, si.dwBytesPerSector);
                    n_parts++;

                    if (g_store_level >= 2 && pOpenPart && n_parts <= 8) {
                        /* metadata only: GetPartitionInfo dispatches to
                         * STG_GetPartitionInfo (READ_CONTROL, safe). NO file
                         * APIs on this handle - banned (see header). */
                        HANDLE hPart;
                        sp_note_pending(&g_st, "OpenPartition", norm, pname_san,
                                        GetTickCount());
                        state_save();
                        scpy(msg, (int)sizeof(msg), "store breadcrumb: OpenPartition ");
                        lstrcpynA(msg + strlen(msg), dev_san, (int)(sizeof(msg) - strlen(msg)));
                        lstrcpynA(msg + strlen(msg), "/", (int)(sizeof(msg) - strlen(msg)));
                        lstrcpynA(msg + strlen(msg), pname_san, (int)(sizeof(msg) - strlen(msg)));
                        log_msg(msg);
                        hPart = pOpenPart(hStore, pi->szPartitionName);
                        if (hPart == INVALID_HANDLE_VALUE) {
                            kbuild(key, (int)sizeof(key), "partopen_", -1, pname_san);
                            rep_err(key, GetLastError());
                        } else {
                            if (pPartInfo) {
                                PARTINFO pi2;
                                memset(&pi2, 0, sizeof(pi2));
                                pi2.cbSize = sizeof(pi2);
                                kbuild(key, (int)sizeof(key), "partinfo_", -1, pname_san);
                                rep_ok(key, pPartInfo(hPart, &pi2));
                            }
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
        /* QL: store survived its escalation -> ring it (async blame window) */
        sp_note_escal_done(&g_st, dev_san, GetTickCount());
        state_save();
    } while (pNextStore(hSearch, &si));
    log_msg("store breadcrumb: FindCloseStore");
    pCloseStore(hSearch);
    rep_shadow(0);                    /* QK: risky region done; stop mirroring */
    sp_note_census_done(&g_st, GetTickCount());
    state_save();

    if (g_rd_name[0] && !g_rd_seen && !g_rd_flagged)
        rep_s("rd_target_skipped_by", "target_not_in_enum");
    rep_i("stores_enum", n_stores);
    log_msg("store: census end");
}

/* one-line ladder digest for the tile result block (probe.c appends it) */
void store_ladder_summary(char *out, int n)
{
    char nb[12];
    out[0] = 0;
    if (!g_st.valid && !g_auto_active) return;
    scpy(out, n, "ladder: L");
    u32s((unsigned)g_store_level, nb);
    sapp(out, n, nb);
    sapp(out, n, g_level_pinned ? " pinned" : (g_auto_enable ? " auto" : " manual"));
    if (g_st.deaths) {
        sapp(out, n, ", deaths ");
        u32s((unsigned)g_st.deaths, nb);
        sapp(out, n, nb);
    }
    if (g_st.learned_n) {
        int k;
        sapp(out, n, ", learned skip");
        for (k = 0; k < g_st.learned_n; k++) {
            sapp(out, n, " ");
            sapp(out, n, g_st.learned[k]);
        }
    }
    if (g_st.complete) sapp(out, n, " - LADDER COMPLETE");
    else if (g_auto_active && g_store_level >= 2) sapp(out, n, " - at metadata cap (raw needs cfg rd=)");
    else if (g_auto_active && g_rd_done) sapp(out, n, " - rd= done: ladder fast-forwards to cap on export");
    else if (g_auto_active) { sapp(out, n, " - next open: L"); u32s((unsigned)(g_store_level + 1), nb); sapp(out, n, nb); }
    if (g_rd_name[0]) { sapp(out, n, " | rd="); sapp(out, n, g_rd_name); }
    if (g_probe_tailscan) sapp(out, n, " | probe=tailscan");
    else if (g_probe_n) { sapp(out, n, " | probe="); u32s((unsigned)g_probe_n, nb); sapp(out, n, nb); }
}

/* probe.c calls this after export: ok export at an auto level advances the
 * ladder one rung (cap 2) and clears false-positive strikes; either way the
 * session marker goes away so a clean-but-not-exported end is not blamed */
void store_state_finish(int ok)
{
    if (!g_have_state) return;
    if (ok && g_auto_active) {
        /* QS: a session whose RAW-PASS survived to export has proven more of
         * the stack than any remaining ladder rung can teach (direct sector
         * I/O on store handles beats metadata opens in risk) - the ladder is
         * done; cfg rd= remains the human's escalation gate. */
        if (g_rd_done) g_st.level = 2;
        else if (g_st.level < 2) g_st.level++;   /* QM cap 2: raw never automatic */
        else g_st.complete = 1;
        g_st.strike_n = 0;
    }
    g_st.valid = 1;
    g_st.pending_op[0] = g_st.pending_store[0] = g_st.pending_part[0] = 0;
    g_st.esc_n = 0;
    state_save();
}
