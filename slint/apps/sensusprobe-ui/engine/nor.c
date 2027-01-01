/* nor.c - QT: NOR flash harvest lanes, cfg nor=1 (human consent gate, like rd=).
 *
 * Three lanes, ALL read-only by construction:
 *  A  raw DRF devices  DRF1: (=backup-area raw) and DRF2: (=NOR raw).
 *     Pattern per sasdallas NORDumper (Sensus@f0abdad, 2026-12-26, community-
 *     proven on real units): CreateFileW + SetFilePointer(FILE_END) sizing +
 *     paged ReadFile. Our own flash-step census proved WHY sizing must be
 *     FILE_END: every disk-class geometry ioctl on DRF handles answers
 *     0x28000002 (unsupported). These are device-manager handles, NOT
 *     OpenStore/OpenPartition handles - the QI/QK ReadFile ban applies to
 *     store handles only (docs/analysis_store_dispatch_20261226.md); the
 *     CreateFile+ReadFile class was proven harmless in the QI census (empty/
 *     denied reads, no crash). DRF2: showed ERROR_SHARING_VIOLATION (0x37)
 *     on our unit at census time - an exclusive holder exists; whether a
 *     run opens it is trip data. Fail-open per lane: one lane failing never
 *     stops the others.
 *  B  Melco BackupData key-walk via NStorageLib.dll (the subsystem that
 *     OWNS the NOR device): proxy -> area managers 0..63 -> key slots ->
 *     OpenKey/GetKeySize/Seek/Read per key. Method + mangled names from the
 *     same community dumper (its author documented the GetProcAddressW
 *     Unicode-only trap). We resolve ONLY the read-side entry points below.
 *  C  FMD1:/FTD1: open-record only. fmd.h (C:\WINCE700 public\COMMON\oak\inc)
 *     shows FMD is a driver-internal FAL interface - no app-side read surface
 *     is defined, so open-ok/err + close is the entire probe.
 *
 * PERMANENT BANS (field doctrine, same ritual as mmc CMD6 0x00040000):
 *   - NBackupData virtuals Write / Fill / ClearKey / DeleteKey / Restore /
 *     Flush and their mangled names: NEVER resolved via GetProcAddressW,
 *     NEVER called. The 12-name allowlist below is the complete surface.
 *   - DRF_Write / IOCTL_FMD_LOCK_BLOCKS / IOCTL_FMD_UNLOCK_BLOCKS /
 *     IOCTL_FMD_SET_* / any SET|WRITE|ERASE|LOCK family: forbidden in code.
 *   - Lane A seeks never past NOR_CAP and no byte is ever written back.
 *
 * PII: NOR blobs are stick-private (same class as raw eMMC blobs); the 64-byte
 * head hex echoes into the inventory ONLY through the VIN sieve (ls_id_hit ->
 * "redacted"), mirroring the forensics magic gate.
 *
 * QU review (operator, 2026-12-27) applied:
 *  S1  seek-fail branch must advance off (frozen off = infinite zero-fill
 *      past the allocation once cap stalls at NOR_CAP) + alloc-stall break +
 *      16-consecutive-failure breaker so a dead device exits fast with bad=.
 *  H   step wrapped in rep_shadow + store-less pending "NorStep" (ring-blame
 *      exempt in spstate): a death here is CONSENTED risk (nor=1) and must
 *      not learned-skip innocent census stores - that chain would silence
 *      the rd=DSK0 goal path until reset=1.
 *  M2  report keys use BK_KEYNUM (areaIdx*100000+slot): the old
 *      areaIdx*256+(slot&0xFF) aliased slot 256+m of area n onto area n+1.
 *  M3  NOR_BUDGET session cap shared by all blob lanes (house doctrine:
 *      forensics 6 MiB/12 files; g_files[64] budget math). */
#include "sp.h"
#include "logsieve.h"
#include <stdlib.h>
#include <string.h>

#define NOR_CAP      (32u * 1024u * 1024u)   /* per-device raw ceiling guard  */
#define NOR_BUDGET   (64u * 1024u * 1024u)   /* session blob budget, ALL lanes*/
#define NOR_PAGE     4096u
#define BK_MAX_AREAS 64
#define BK_SLOTS_CAP 4096                     /* absurd-slot-count guard      */
#define BK_KEY_CAP   (4u * 1024u * 1024u)    /* per-key dump cap             */
#define BK_BLOB_MAX  40                       /* + 2 raw + ~12 forensics + 6  */
                                              /*   cfggrab stays under 64     */
#define BK_FAIL_STREAK 16                     /* consecutive seek/read fails   */

/* collision-free per-key report number (M2): slots may reach BK_SLOTS_CAP   */
#define BK_KEYNUM(a, s)  ((a) * 100000 + (int)(s))

static unsigned long g_nor_left = NOR_BUDGET;  /* decremented per blob byte   */
static int g_nor_bk_overflag;                  /* report over-budget once     */

/* house helpers (per-file statics, same contract as store.c/forensics.c:
 * lstrcpyn here = sp_lcpA = truncating copy, cch = remaining capacity) */
static void scpy(char *d, int n, const char *s) { lstrcpynA(d, s, n); }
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
static void wn2u8(const WCHAR *w, char *d, int n)   /* ASCII-safe path echo */
{
    int i, j = 0;
    for (i = 0; w[i] && j < n - 1; i++)
        d[j++] = (w[i] < 128) ? (char)w[i] : '_';
    d[j] = 0;
}

/* ---------------- lane A: raw DRF device dump ---------------- */

static void dump_raw_device(LPCWSTR dev, const char *tag, const char *blob)
{
    HANDLE h;
    unsigned char *buf = NULL, *grown;
    size_t cap = 1u << 20, len = 0;
    DWORD got, off = 0, total, bad = 0, firsterr = 0, firsterr_off = 0;
    unsigned long crc = 0;
    int streak = 0;
    char key[40], msg[72];

    /* QW: SetLastError(0) before every open - capture 230054's
     * ce_nor_fmd1_open_error = 0x00000000: a driver that fails without
     * setting LastError must read as 'error 0 (unspecified)', never as some
     * earlier call's stale code. */
    SetLastError(0);
    h = CreateFileW(dev, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);   /* e.g. ce_nor_drf1 */
        sp_cat(key, (int)sizeof(key), "_open_error");
        rep_err(key, GetLastError());
        return;
    }    kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
    sp_cat(key, (int)sizeof(key), "_open");
    rep_s(key, "ok");

    SetLastError(0);
    total = SetFilePointer(h, 0, NULL, FILE_END);
    if (total == INVALID_SET_FILE_POINTER && GetLastError() != 0) {
        total = 0;                            /* unknown size -> dump-to-EOF */
        kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
        sp_cat(key, (int)sizeof(key), "_size");
        rep_s(key, "unknown");
    } else {
        kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
        sp_cat(key, (int)sizeof(key), "_size");
        rep_ll(key, (LONGLONG)total);
    }
    SetFilePointer(h, 0, NULL, FILE_BEGIN);

    buf = (unsigned char *)malloc(cap);
    if (!buf) { rep_err("ce_nor_alloc", 0); CloseHandle(h); return; }

    for (;;) {
        if (total && off >= total) break;
        if (off >= NOR_CAP) {                 /* runaway-device guard */
            kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
            sp_cat(key, (int)sizeof(key), "_capped");
            rep_ok(key, 1);
            break;
        }
        if (g_nor_left < NOR_PAGE) {          /* M3: session blob budget spent */
            kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
            sp_cat(key, (int)sizeof(key), "_over_budget_at");
            rep_ll(key, (LONGLONG)off);
            break;
        }
        if (len + NOR_PAGE > cap) {
            size_t ncap = cap * 2;
            if (ncap > NOR_CAP) ncap = NOR_CAP;
            if (ncap <= cap) {                /* S1: allocation stalled - the
                                               * realloc(NOR_CAP) no-op must
                                               * never be re-entered writing */
                kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
                sp_cat(key, (int)sizeof(key), "_alloc_stalled_at");
                rep_ll(key, (LONGLONG)len);
                break;
            }
            grown = (unsigned char *)realloc(buf, ncap);
            if (!grown) {                     /* keep what we have */
                kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
                sp_cat(key, (int)sizeof(key), "_realloc_failed_at");
                rep_ll(key, (LONGLONG)len);
                break;
            }
            buf = grown; cap = ncap;
        }
        if (SetFilePointer(h, (LONG)off, NULL, FILE_BEGIN)
            == INVALID_SET_FILE_POINTER && GetLastError() != 0) {
            /* S1 (showstopper): QT left off frozen here - the same failing
             * seek retried forever, appending 4 KiB each pass, scribbling
             * past the allocation once cap stalled at NOR_CAP. A persistent
             * seek rejection consumes its page exactly like a read failure. */
            if (!firsterr) { firsterr = GetLastError(); firsterr_off = off; }
            memset(buf + len, 0, NOR_PAGE); len += NOR_PAGE; bad++;
            off += NOR_PAGE; g_nor_left -= NOR_PAGE; streak++;
            if (streak >= BK_FAIL_STREAK) goto stalled;
            continue;
        }
        got = 0;
        if (!ReadFile(h, buf + len, NOR_PAGE, &got, NULL)) {
            if (!firsterr) { firsterr = GetLastError(); firsterr_off = off; }
            if (!total) break;                /* EOF-as-error on unknown size */
            memset(buf + len, 0, NOR_PAGE); len += NOR_PAGE; bad++;
            off += NOR_PAGE; g_nor_left -= NOR_PAGE; streak++;
            if (streak >= BK_FAIL_STREAK) goto stalled;
            continue;
        }
        streak = 0;
        if (got == 0) break;                  /* clean EOF */
        len += got;
        off += got;
        g_nor_left -= (got < g_nor_left) ? got : g_nor_left;
        if ((off & 0x3FFFFFu) == 0) {
            scpy(msg, (int)sizeof(msg), "nor: ");
            catA(msg, (int)sizeof(msg), tag);
            { char nb[12]; u32s(off / 0x100000u, nb); catA(msg, (int)sizeof(msg), " +");
              catA(msg, (int)sizeof(msg), nb); catA(msg, (int)sizeof(msg), "MiB"); }
            log_msg(msg);
        }
    }
    goto dump_done;
stalled:
    {   /* S1: dead device yields bad=/firsterr quickly, not 8k zero pages */
        kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
        sp_cat(key, (int)sizeof(key), "_stalled_at");
        rep_ll(key, (LONGLONG)off);
    }
dump_done:
    CloseHandle(h);

    crc = crc32_update(0, buf, len);
    kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
    sp_cat(key, (int)sizeof(key), "_bytes");   rep_ll(key, (LONGLONG)len);
    kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
    sp_cat(key, (int)sizeof(key), "_bad");     rep_i(key, (int)bad);
    kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
    sp_cat(key, (int)sizeof(key), "_crc");     rep_hex(key, crc);
    if (firsterr) {
        kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
        sp_cat(key, (int)sizeof(key), "_firsterr"); rep_hex(key, firsterr);
        kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
        sp_cat(key, (int)sizeof(key), "_firsterr_off");
        rep_ll(key, (LONGLONG)firsterr_off);
    }
    {   /* 64-byte head echo - through the VIN sieve (PII gate) */
        Buf hb; buf_init(&hb);
        if (ls_id_hit((const char *)buf, (int)(len < 4096 ? len : 4096)) >= 0)
            rep_s((kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag),
                   sp_cat(key, (int)sizeof(key), "_head"), key), "redacted");
        else {
            buf_hex(&hb, buf, (int)(len < 64 ? len : 64));
            rep_s((kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag),
                   sp_cat(key, (int)sizeof(key), "_head"), key), hb.p ? hb.p : "");
        }
        buf_free(&hb);
    }
    kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
    sp_cat(key, (int)sizeof(key), "_blob_written");
    rep_ok(key, rep_add_file(g_report_dir, blob, buf, (unsigned long)len));
    free(buf);
}

/* ---------------- lane B: BackupData key-walk (read-side only) ----------------
 * Mangled names verbatim from the community dumper; GetProcAddress is W-only on
 * WinCE. Object sizes: NBackupData is vtable class, real size >= 0x28; the
 * community's 0x40 zero-filled buffer + exported dtor is the proven pattern
 * (headers warn: NEVER construct via C++ - we only ever go through exports).  */
#define BK_SZ_OBJ 0x40
typedef void *(*pfn_instance)(void);
typedef void *(*pfn_getareamgr)(void *proxy, unsigned char idx);
typedef unsigned long (*pfn_getmaxkey)(void *mgr);
typedef unsigned char (*pfn_getareaid)(void *mgr);
typedef int (*pfn_getkeyinfo)(void *mgr, unsigned long idx, char *outName);
typedef void *(*pfn_ctor)(void *self);
typedef void (*pfn_dtor)(void *self);
typedef int (*pfn_openkey)(void *self, const char *name);
typedef int (*pfn_getsize)(void *self, unsigned long *out);
typedef int (*pfn_seek)(void *self, unsigned long pos);
typedef int (*pfn_read)(void *self, void *buf, unsigned long len);
typedef int (*pfn_closekey)(void *self);

/* COMPLETE allowlist. Anything not listed here (Write/Fill/ClearKey/DeleteKey/
 * Restore/Flush and every SET form) is permanently banned - see file header. */
#define BKSYM_INSTANCE    L"?Instance@NBackupHandlerProxy@@SAPAV1@XZ"
#define BK_GETAREAMGR     L"?GetAreaManager@NBackupHandlerProxyBase@@QAAPAVNBackupAreaMng@@E@Z"
#define BK_GETMAXKEY      L"?GetMaxKeyNum@NBackupAreaMng@@QAAKXZ"
#define BK_GETAREAID      L"?GetAreaId@NBackupAreaMng@@QAAEXZ"
#define BK_GETKEYINFO     L"?GetKeyInfo@NBackupAreaMng@@UAAHKPAD@Z"   /* (mgr,idx,char*) */
#define BK_CTOR           L"??0NBackupData@@QAA@XZ"
#define BK_DTOR           L"??1NBackupData@@UAA@XZ"
#define BK_OPENKEY        L"?OpenKey@NBackupData@@UAAHPBD@Z"
#define BK_GETSIZE        L"?GetKeySize@NBackupData@@UAAHPAK@Z"
#define BK_SEEK           L"?Seek@NBackupData@@UAAHK@Z"
#define BK_READ           L"?Read@NBackupData@@UAAHPAXK@Z"
#define BK_CLOSEKEY       L"?CloseKey@NBackupData@@UAAHXZ"

static pfn_instance   bk_Instance;
static pfn_getareamgr bk_GetAreaMgr;
static pfn_getmaxkey  bk_GetMaxKey;
static pfn_getareaid  bk_GetAreaId;
static pfn_getkeyinfo bk_GetKeyInfo;
static pfn_ctor       bk_Ctor;
static pfn_dtor       bk_Dtor;
static pfn_openkey    bk_OpenKey;
static pfn_getsize    bk_GetSize;
static pfn_seek       bk_Seek;
static pfn_read       bk_Read;
static pfn_closekey   bk_CloseKey;

#define BK_RESOLVE(var, sym, type)                                          \
    if (!((var) = (type)GetProcAddress(hBk, (sym)))) {                      \
        char wk[32]; rep_s((kbuild(wk, (int)sizeof(wk),                 \
                     "ce_nor_bk_sym", g_bk_symmiss_n++, NULL),         \
                     wk), "missing");                                     \
        b = 0;                                                              \
    }
static int g_bk_symmiss_n;

/* key name -> blob-safe tail: keep [A-Za-z0-9._-], max 24 chars */
static void bk_san(const char *name, char *out, int n)
{
    int i, j = 0;
    for (i = 0; name[i] && j < n - 5; i++) {
        char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
              || (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '_'))
            c = '_';
        out[j++] = c;
    }
    out[j] = 0;                             /* QW FIELD FIX (capture 230054):
                                             * the QT/QU version never wrote
                                             * this NUL - sp_cat appended
                                             * ".bin" at a STALE strlen from
                                             * stack garbage: the first three
                                             * keys (cold stack -> invalid
                                             * path chars) got blob_written=
                                             * fail, the other 37 exported
                                             * under old-stack-tail names.
                                             * C1 append-contract violation,
                                             * same family as the QP class. */
    sp_cat(out, n, j ? ".bin" : "empty.bin");
}

static void bk_dump_key(int areaIdx, unsigned char areaId, unsigned long slot,
                        const char *name, int *dumped, int *failed,
                        unsigned long *bytes_out)
{
    unsigned long obj[BK_SZ_OBJ / 4];
    unsigned long sz = 0;
    unsigned char *buf;
    char fname[96], key[40], logl[96];
    char nm[80];                              /* scrubbed name (rep AND log) */
    int r, i;

    if (*dumped >= BK_BLOB_MAX) return;
    memset(obj, 0, sizeof(obj));
    bk_Ctor(obj);
    r = bk_OpenKey(obj, name);
    if (r != 1) {
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_openfail");
        rep_i(key, r);
        bk_Dtor(obj);
        (*failed)++;
        return;
    }
    bk_GetSize(obj, &sz);
    if (sz == 0 || sz > BK_KEY_CAP) {
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_skipsize");
        rep_ll(key, (LONGLONG)sz);
        bk_CloseKey(obj); bk_Dtor(obj);
        return;
    }
    if (sz > g_nor_left) {                    /* M3: budget spent -> stop keys */
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_skipbudget");
        rep_ll(key, (LONGLONG)sz);
        if (!g_nor_bk_overflag) {
            g_nor_bk_overflag = 1;
            rep_s("ce_nor_bk_over_budget", "keys_stopped");
        }
        bk_CloseKey(obj); bk_Dtor(obj);
        return;
    }
    /* scrub the name ONCE: control chars -> '_', whole name redacted if it
     * itself carries a VIN-like token (ls_id_hit works on any byte blob).
     * QU review (low): the log line uses this scrubbed form too - the stick
     * log must not echo raw names either. */
    lstrcpynA(nm, name, (int)sizeof(nm) - 1);
    for (i = 0; nm[i]; i++) if ((unsigned char)nm[i] < 32) nm[i] = '_';
    if (ls_id_hit(name, (int)strlen(name)) >= 0) nm[0] = 0;

    buf = (unsigned char *)malloc(sz);
    if (!buf) { bk_CloseKey(obj); bk_Dtor(obj); (*failed)++; return; }
    bk_Seek(obj, 0);
    if (bk_Read(obj, buf, sz) == 1) {
        char san[32];
        san[0] = 0; bk_san(name, san, (int)sizeof(san));
        scpy(fname, (int)sizeof(fname), "nor_bak_a");
        { char nb[8]; nb[1] = 0; u32s((unsigned)areaId, nb);
          if (areaId < 10 && nb[1] == 0)     /* zero-pad to 2 digits; ids are */
            { memmove(nb + 1, nb, 4); nb[0] = '0'; }  /* small - buffer allows 3 */
          catA(fname, (int)sizeof(fname), nb); }
        catA(fname, (int)sizeof(fname), "_");
        catA(fname, (int)sizeof(fname), san);

        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_size");  rep_ll(key, (LONGLONG)sz);
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_crc");   rep_hex(key, crc32_update(0, buf, sz));
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_name");
        rep_s(key, nm[0] ? nm : "redacted");
        if (ls_id_hit((const char *)buf, (int)sz) < 0) {
            Buf hb; buf_init(&hb);
            buf_hex(&hb, buf, (int)(sz < 48 ? sz : 48));
            kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
                   "_head");
            rep_s(key, hb.p ? hb.p : "");
            buf_free(&hb);
        } else {
            kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
                   "_head");
            rep_s(key, "redacted");
        }
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_blob_written");
        rep_ok(key, rep_add_file(g_report_dir, fname, buf, sz));
        (*dumped)++;
        *bytes_out += sz;
        g_nor_left -= sz;
        scpy(logl, (int)sizeof(logl), "nor: bk area ");
        { char nb[8]; u32s(areaId, nb); catA(logl, (int)sizeof(logl), nb); }
        catA(logl, (int)sizeof(logl), " key '");
        catA(logl, (int)sizeof(logl), nm[0] ? nm : "redacted");
        catA(logl, (int)sizeof(logl), "' ok");
        log_msg(logl);
    } else {
        kbuild(key, (int)sizeof(key), "ce_nor_k", BK_KEYNUM(areaIdx, slot),
               "_readfail");
        rep_i(key, 1);
        (*failed)++;
    }
    free(buf);
    bk_CloseKey(obj);
    bk_Dtor(obj);
}

static void lane_backupdata(void)
{
    static const WCHAR *cands[] = { L"NStorageLib.dll",
                                    L"\\Windows\\NStorageLib.dll",
                                    L"\\SD2\\APL\\NStorageLib.dll" };
    HMODULE hBk = NULL;
    void *proxy;
    int a, dumped = 0, failed = 0, b = 1;
    unsigned long bytes = 0;
    char key[40];

    {   int c;
        for (c = 0; c < 3 && !hBk; c++) {
            SetLastError(0);
            hBk = LoadLibraryExW(cands[c], NULL, 0);
            kbuild(key, (int)sizeof(key), "ce_nor_bk_lib", c, NULL);
            if (hBk) rep_s(key, "ok");
            else rep_err(key, GetLastError());
        }
    }
    if (!hBk) { rep_s("ce_nor_bk", "lib_not_loadable"); return; }
    {   /* QW: field capture 230054 proved this DLL IS resolvable (lib0=ok via
         * bare name) while \Windows\NStorageLib.dll said ERROR_FILE_NOT_FOUND
         * - echo WHERE it actually came from; next cfg grab= targets that
         * directory (GetModuleFileNameW works on a handle we own). */
        WCHAR mw[260];
        char  ma[264];
        mw[0] = 0;
        if (GetModuleFileNameW(hBk, mw, (int)(sizeof(mw) / sizeof(mw[0]))) > 0) {
            wn2u8(mw, ma, (int)sizeof(ma));
            rep_s("ce_nor_bk_lib_path", ma);
        } else rep_s("ce_nor_bk_lib_path", "unknown");
    }

    g_bk_symmiss_n = 0;
    BK_RESOLVE(bk_Instance,    BKSYM_INSTANCE,  pfn_instance)
    BK_RESOLVE(bk_GetAreaMgr,  BK_GETAREAMGR,   pfn_getareamgr)
    BK_RESOLVE(bk_GetMaxKey,   BK_GETMAXKEY,    pfn_getmaxkey)
    BK_RESOLVE(bk_GetAreaId,   BK_GETAREAID,    pfn_getareaid)
    BK_RESOLVE(bk_GetKeyInfo,  BK_GETKEYINFO,   pfn_getkeyinfo)
    BK_RESOLVE(bk_Ctor,        BK_CTOR,         pfn_ctor)
    BK_RESOLVE(bk_Dtor,        BK_DTOR,         pfn_dtor)
    BK_RESOLVE(bk_OpenKey,     BK_OPENKEY,      pfn_openkey)
    BK_RESOLVE(bk_GetSize,     BK_GETSIZE,      pfn_getsize)
    BK_RESOLVE(bk_Seek,        BK_SEEK,         pfn_seek)
    BK_RESOLVE(bk_Read,        BK_READ,         pfn_read)
    BK_RESOLVE(bk_CloseKey,    BK_CLOSEKEY,     pfn_closekey)
    if (!b || g_bk_symmiss_n) { rep_i("ce_nor_bk_symbols_missing", g_bk_symmiss_n);
                                FreeLibrary(hBk); return; }
    rep_ok("ce_nor_bk_symbols", 1);

    proxy = bk_Instance();
    kbuild(key, (int)sizeof(key), "ce_nor_bk_proxy", -1, NULL);
    rep_ok(key, proxy != NULL);
    if (!proxy) { FreeLibrary(hBk); return; }

    for (a = 0; a < BK_MAX_AREAS; a++) {
        void *mgr;
        unsigned long maxKey, i;
        unsigned char areaId;
        /* RC: the wide CANCEL on the running view also stops the walk - at
         * area boundaries only (never mid-store), and the stats below still
         * report the partial walk honestly. */
        if (InterlockedCompareExchange(&g_cap_abort, 0, 0)) {
            log_msg("nor: walk aborted by CANCEL (partial walk reported)");
            break;
        }
        mgr = bk_GetAreaMgr(proxy, (unsigned char)a);
        if (!mgr) break;                      /* NULL past last configured area */
        areaId = bk_GetAreaId(mgr);
        maxKey = bk_GetMaxKey(mgr);
        kbuild(key, (int)sizeof(key), "ce_nor_area", a, "_id");
        rep_i(key, areaId);
        kbuild(key, (int)sizeof(key), "ce_nor_area", a, "_slots");
        rep_i(key, (int)(maxKey > BK_SLOTS_CAP ? BK_SLOTS_CAP : maxKey));
        if (maxKey > BK_SLOTS_CAP) continue;
        for (i = 0; i < maxKey && dumped < BK_BLOB_MAX; i++) {
            char nm[128];                     /* header: name buffer >= 64B */
            memset(nm, 0, sizeof(nm));
            if (bk_GetKeyInfo(mgr, i, nm) == 1 && nm[0])
                bk_dump_key(a, areaId, i, nm, &dumped, &failed, &bytes);
        }
    }
    rep_i("ce_nor_bk_areas", a);
    rep_i("ce_nor_bk_dumped", dumped);
    rep_i("ce_nor_bk_failed", failed);
    rep_ll("ce_nor_bk_bytes", (LONGLONG)bytes);
    FreeLibrary(hBk);                         /* QU review (low): tidy; the
                                               * next step must not inherit a
                                               * vendor mapping by accident */
}

/* ---------------- lane C: FMD/FTD open-record (no ioctls ever) ---------------- */

static void open_record(LPCWSTR dev, const char *tag)
{
    HANDLE h;
    char key[32];
    SetLastError(0);                        /* QW: honest error echo (FMD 0x0) */
    h = CreateFileW(dev, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    kbuild(key, (int)sizeof(key), "ce_nor_", -1, tag);
    sp_cat(key, (int)sizeof(key), "_open");
    if (h == INVALID_HANDLE_VALUE) rep_err(key, GetLastError());
    else rep_s(key, "ok");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* ---------------- step ---------------- */

/* Consented run of the lanes. TWO consent doors share it (QZ): cfg nor=1
 * (census-time, inventory carries the nor.* section) and a checked KEYS row
 * at picker START (probe.c harvests on demand right before finalizing, so a
 * bare stick is enough for the full field flow). Either door covers the same
 * three lanes; the NorStep pending marker treats a death here as consented
 * risk in BOTH cases. */
void step_nor_run(void)
{
    log_msg("nor: lanes start (consent gate open)");
    /* QU review (H): this is the riskiest code in the build (first in-process
     * vendor-DLL calls). Shadow the sections so a kernel-level death keeps
     * the run's data, and move the ladder's pending marker to the store-less
     * "NorStep": a death here is CONSENTED - it must count as a death but
     * must never ring-blame innocent census stores into learned skip, which
     * would silence the rd= goal path until reset=1. */
    sp_state_nor_begin();
    rep_shadow(1);
    rep_section("nor");

    dump_raw_device(L"DRF1:", "drf1", "nor_drf1.bin");   /* backup-area raw   */
    dump_raw_device(L"DRF2:", "drf2", "nor_drf2.bin");   /* NOR raw (shared?) */
    lane_backupdata();
    open_record(L"FMD1:", "fmd1");
    open_record(L"FTD1:", "ftd1");

    rep_shadow(0);
    sp_state_nor_end();
    log_msg("nor: lanes done");
}

void step_nor(void)
{
    if (!sp_cfg_nor()) { log_msg("nor: disabled (cfg nor absent)"); return; }
    step_nor_run();
}
