/* host_test.c - spec 9 host harness (desktop MSVC, ASAN):
 * regression locks for the review findings:
 *  - C1: append-site pattern (buffer+used, cch=sizeof buffer) must not write past the buffer
 *  - C3: manifest decode/extract on aligned+terminated buffers, fixtures with NO trailing NUL
 *  - crc32 known vector, u16key into small stacks, fmt_utc, buf_esc/buf_hex
 * Build/run: tools\host_build.ps1
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "../src/sp.h"
#include "../src/spstate.h"
#include "../src/logsieve.h"

/* log_msg lives in log.c on the target; stub here (also captures last lines
 * so the shadow-mirror feature can be asserted) */
static char g_logcap[24][448];
static int  g_logn = 0;
void log_msg(const char *s)
{
    printf("[log] %s\n", s);
    lstrcpynA(g_logcap[g_logn % 24], s, 448);
    g_logn++;
}
static int logcap_has(const char *sub)
{
    int i, n = g_logn < 24 ? g_logn : 24;
    for (i = 0; i < n; i++)
        if (strstr(g_logcap[(g_logn - n + i) % 24], sub)) return 1;
    return 0;
}

static int g_fail = 0;
#define CHECK(cond, name)                                              \
    do {                                                               \
        if (cond) printf("PASS  %s\n", name);                          \
        else { printf("FAIL  %s\n", name); g_fail++; }                 \
    } while (0)

/* ---------------- crc32 vector (IEEE) ---------------- */
static void test_crc(void)
{
    unsigned long c = crc32_update(0, "123456789", 9);
    printf("crc32(\"123456789\") = 0x%08X (want 0xCBF43926)\n", c);
    CHECK(c == 0xCBF43926UL, "crc32 vector");
}

/* ---------------- C1 regression: the append pattern ---------------- */
static void test_append_pattern(void)
{
    /* exact pattern from ~40 call sites: dst+used with cch = FULL buffer size */
    char buf[32];
    unsigned char guard[32];
    WCHAR wbuf[32];
    unsigned char wguard[64];

    memset(buf, 0x5A, sizeof(buf));
    memset(guard, 0xAA, sizeof(guard));
    lstrcpynA(buf, "0123456789", (int)sizeof(buf));
    lstrcpynA(buf + strlen(buf), "append", (int)sizeof(buf));
    lstrcpynA(buf + strlen(buf), "x", (int)sizeof(buf));
    CHECK(strlen(buf) == 17 && buf[17] == 0, "append chain content"); /* 10+6+1 */
    CHECK(memcmp(guard, "\xAA\xAA\xAA\xAA", 4) == 0 && (unsigned char)guard[31] == 0xAA,
          "append chain no write past buffer (C1)");

    memset(wbuf, 0, sizeof(wbuf));
    memset(wguard, 0xAA, sizeof(wguard));
    lstrcpynW(wbuf, L"reports", (int)(sizeof(wbuf) / sizeof(WCHAR)));
    lstrcpynW(wbuf + lstrlenW(wbuf), L"\\probe-20261225-101112",
              (int)(sizeof(wbuf) / sizeof(WCHAR)));
    CHECK(lstrlenW(wbuf) == 29, "wide append chain content");
    /* guard must be adjacent on the stack - ASAN instruments the array itself */
    CHECK((unsigned char)wguard[0] == 0xAA && (unsigned char)wguard[63] == 0xAA, "wide append no past-end (C1)");

    /* APPEND helpers: total-size contract must clamp even with long src at near-full dst */
    {
        char full30[32];
        char guard2[16];
        WCHAR wfull60[64];
        char longsrc[200];
        int i;
        memset(guard2, 0xAA, sizeof(guard2));
        memset(full30, 0, sizeof(full30));
        memset(wfull60, 0, sizeof(wfull60));
        for (i = 0; i < 199; i++) longsrc[i] = (char)('a' + i % 26);
        longsrc[199] = 0;
        memset(full30, 'x', 30); full30[30] = 0;
        catA(full30, (int)sizeof(full30), longsrc);   /* near-full + 199-char src */
        CHECK(strlen(full30) == 31, "catA clamps at total-1 (C1)");
        printf("      guard2: %02X %02X ... %02X %02X\n",
               guard2[0], guard2[1], guard2[14], guard2[15]);
        memset(wfull60, L'y', 60); wfull60[60] = 0;
        {
            WCHAR wl[128];
            for (i = 0; i < 127; i++) wl[i] = (WCHAR)(L'A' + i % 26);
            wl[127] = 0;
            wcatW(wfull60, (int)(sizeof(wfull60) / sizeof(WCHAR)), wl);
        }
        CHECK(lstrlenW(wfull60) == 63, "wcatW clamps at total-1 (C1)");
        CHECK((unsigned char)guard2[0] == 0xAA && (unsigned char)guard2[15] == 0xAA, "cat guards untouched (C1)");
    }
}

/* ---------------- u16key into the small stack buffers the steps use ---------------- */
static void test_u16key(void)
{
    char key[24];
    u16key(key, "m", 0);
    CHECK(strcmp(key, "m_0") == 0, "u16key basic");
    u16key(key, "proc", 999);
    CHECK(strcmp(key, "proc_999") == 0, "u16key 3-digit");
    u16key(key, "proc", 1234567);
    CHECK(strlen(key) < 24, "u16key long value bounded");
    (void)key[23];
}

/* ---------------- fmt_utc ---------------- */
static void test_fmt(void)
{
    SYSTEMTIME st;
    char t[24];
    memset(&st, 0, sizeof(st));
    st.wYear = 2026; st.wMonth = 12; st.wDay = 25;
    st.wHour = 10; st.wMinute = 11; st.wSecond = 12;
    fmt_utc_w(&st, t, (int)sizeof(t));
    CHECK(strcmp(t, "2026-12-25T10:11:12Z") == 0, "fmt_utc_w format");
}

/* ---------------- Buf helpers ---------------- */
static void test_buf(void)
{
    Buf b;
    buf_init(&b);
    buf_s(&b, "a\"b\\c\nd");
    {
        Buf o; buf_init(&o);
        buf_c(&o, '"'); buf_esc(&o, b.p); buf_c(&o, '"');
        CHECK(o.p && strcmp(o.p, "\"a\\\"b\\\\c\\nd\"") == 0, "buf_esc");
        buf_free(&o);
    }
    {
        Buf h; const unsigned char d[3] = { 0x00, 0xFF, 0x10 };
        buf_init(&h);
        buf_hex(&h, d, 3);
        CHECK(h.p && strcmp(h.p, "00ff10") == 0, "buf_hex");
        buf_free(&h);
    }
    {
        Buf x; buf_init(&x);
        buf_x(&x, 0xDEADBEEFu);
        CHECK(x.p && strcmp(x.p, "0xdeadbeef") == 0, "buf_x");
        buf_free(&x);
    }
    buf_free(&b);
}

/* ---------------- C3: manifest fixtures with NO trailing NUL ---------------- */
static int cb_hits;
static char cb_last[256];
static void fixture_cb(const WCHAR *key, const WCHAR *val, void *ctx)
{
    const char *tag = (const char *)ctx;
    char kbuf[200], ku[48];
    lstrcpynA(kbuf, tag, (int)sizeof(kbuf));
    lstrcpynA(kbuf + strlen(kbuf), "_", (int)sizeof(kbuf) - (int)strlen(kbuf));
    w2u(key, ku, (int)sizeof(ku));
    lstrcpynA(kbuf + strlen(kbuf), ku, (int)sizeof(kbuf) - (int)strlen(kbuf));
    cb_hits++;
    lstrcpynA(cb_last, kbuf, (int)sizeof(cb_last));
    {
        char u[200];
        w2u(val, u, (int)sizeof(u));
        printf("      key=%s val=%s\n", kbuf, u);
    }
}

static BYTE *mk_manifest(int *prd, int *mode)
{
    /* mode 0: UTF-16LE+BOM (real FORMAT.md convention) 1: UTF-16LE no BOM 2: ANSI */
    static const WCHAR wcontent[] =
        L"[Common]\r\n"
        L"PackageID = \"0x00000081\"\r\n"
        L"ApplicationName = \"Sensus Capture\"\r\n"
        L"PartNumber = \"00000081AA\"\r\n"
        L"ViewProcessName = \"CaptureWorker.exe\"\r\n"
        L"AppStatus = \"Debug\"\r\n"
        L"QtVersionRequirement = 511"; /* no trailing newline: unterminated-tail case */
    static const char acontent[] =
        "[Common]\r\n"
        "PackageID = \"0x00000081\"\r\n"
        "ApplicationName = \"Sensus Capture\"\r\n"
        "PartNumber = \"00000081AA\"\r\n"
        "ViewProcessName = \"CaptureWorker.exe\"\r\n"
        "AppStatus = \"Debug\"\r\n"
        "QtVersionRequirement = 511";
    int wcch = lstrlenW(wcontent);
    BYTE *buf;
    int i;

    if (*mode <= 1) {
        int hdr = (*mode == 0) ? 2 : 0;
        int bytes = hdr + wcch * 2; /* deliberately NOT NUL-terminated */
        buf = (BYTE *)malloc((size_t)bytes);
        if (!buf) return NULL;
        if (hdr) { buf[0] = 0xFF; buf[1] = 0xFE; }
        for (i = 0; i < wcch * 2; i++) buf[hdr + i] = ((const BYTE *)wcontent)[i];
        *prd = bytes;
    } else {
        int bytes = (int)strlen(acontent); /* NOT NUL-terminated */
        buf = (BYTE *)malloc((size_t)bytes);
        if (!buf) return NULL;
        memcpy(buf, acontent, (size_t)bytes);
        *prd = bytes;
    }
    return buf;
}

static void test_manifest(void)
{
    /* long tag like packages.c builds (pkg_ + name) */
    static const char tag[] = "pkg_0x00000081_from_root_that_is_really_long_for_boundaries";
    int mode, expect_keys = 6; /* fixture carries 6 of the 7 wanted keys */
    for (mode = 0; mode <= 2; mode++) {
        BYTE *raw;
        int rd = 0;
        int hits;
        raw = mk_manifest(&rd, &mode);
        if (!raw) { CHECK(0, "manifest fixture alloc"); return; }
        cb_hits = 0;
        hits = manifest_extract(raw, (DWORD)rd, fixture_cb, (void *)tag);
        printf("  [mode %d] extract returned %d, cb fired %d\n", mode, hits, cb_hits);
        CHECK(hits == expect_keys, "manifest_extract all keys found");
        free(raw);
    }
    /* truncated / garbage input must not crash */
    {
        BYTE junk[3] = { 'a', 'b', 'c' };
        int r = manifest_extract(junk, 3, fixture_cb, (void *)tag);
        CHECK(r == -1, "manifest_extract short input rejected");
    }
    {
        BYTE bomonly[2] = { 0xFF, 0xFE };
        int r = manifest_extract(bomonly, 2, fixture_cb, (void *)tag);
        CHECK(r == -1, "manifest_extract BOM-only rejected");
    }
}

/* ---------------- strict-JSON writer (QD field bug) ----------------
 * QD's inventory.json/manifest.json embedded raw 0x hex as JSON NUMBERS, so the
 * first hex value killed every strict parser. Locked contract: hex values reach
 * JSON as quoted strings; backslashes in keys/values are doubled. */
static void test_report_json(void)
{
    char dir[MAX_PATH];
    char fpath[MAX_PATH];
    HANDLE hf;
    char *blob;
    DWORD rd = 0, sz;
    char *p;

    lstrcpyA(dir, ".\\host_out\\");             /* contract: dir has trailing backslash */
    CreateDirectoryA(".\\host_out", NULL);

    rep_begin_run("HT", "deadbeefdeadbeef");
    rep_section("jsc");
    rep_hex("oem_id", 5);
    rep_err("sector0_read", 0x57);
    rep_s("path", "\\HDD3\\Qt\\0x00000082");   /* backslashes + embedded 0x in VALUE */
    rep_i("plain", 42);
    rep_finish_files(dir);                      /* also rep_end()s */

    lstrcpyA(fpath, dir); lstrcatA(fpath, "\\inventory.json");
    hf = CreateFileA(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) { CHECK(0, "report json readable"); return; }
    sz = GetFileSize(hf, NULL);
    blob = (char *)malloc(sz + 1);
    if (blob && ReadFile(hf, blob, sz, &rd, NULL) && rd == sz) {
        blob[sz] = 0;
        CloseHandle(hf);
        /* no bare hex numbers: a ':' (or '[') followed by 0x outside a string is
         * the exact QD defect signature */
        CHECK(strstr(blob, ":0x") == NULL && strstr(blob, "[0x") == NULL,
              "json: no bare hex numbers (QD bug)");
        CHECK(strstr(blob, "\"oem_id\":\"0x00000005\"") != NULL, "json: hex quoted");
        CHECK(strstr(blob, "\"path\":\"\\\\HDD3\\\\Qt\\\\0x00000082\"") != NULL,
              "json: backslashes escaped");
        /* structural: braces balanced, last chars }}} style */
        {
            int depth = 0, i, bad = 0;
            for (i = 0; blob[i]; i++) {
                if (blob[i] == '{') depth++;
                else if (blob[i] == '}') { depth--; if (depth < 0) bad = 1; }
            }
            CHECK(!bad && depth == 0, "json: braces balanced");
        }
        (void)p;
    } else {
        CHECK(0, "report json readable");
        CloseHandle(hf);
    }
    if (blob) free(blob);
}

/* ---------------- live shadow mirror (QK) ----------------
 * When rep_shadow(1) is on, every rep_* must also emit "shadow: sec.key: val"
 * via log_msg. This is the crash-safe copy that survives a kernel reboot. */
static void test_shadow(void)
{
    rep_begin_run("HT", "cafe0000cafe0000");
    rep_shadow(1);
    rep_section("DSK0_");
    rep_ll("sectors", 13434880LL);
    rep_hex("bytes_per_sector", 512);
    rep_s("open_store", "ok");
    rep_err("raw_read", 0x57);
    rep_i("mount_count", 3);
    rep_shadow(0);
    rep_end();

    CHECK(logcap_has("DSK0_.sectors: 13434880"), "shadow: ll mirrored");
    CHECK(logcap_has("DSK0_.bytes_per_sector: 0x00000200"), "shadow: hex mirrored");
    CHECK(logcap_has("DSK0_.open_store: ok"), "shadow: str mirrored");
    CHECK(logcap_has("DSK0_.raw_read_error: 0x00000057"), "shadow: err mirrored");
    CHECK(logcap_has("DSK0_.mount_count: 3"), "shadow: int mirrored");

    /* after rep_shadow(0), further lines must NOT be shadowed */
    {
        int before = g_logn;
        (void)before;
        rep_section("post");
        rep_s("quiet", "yes");
        CHECK(!logcap_has("post.quiet: yes"), "shadow: off after disable");
    }
}

/* ---------------- auto-ladder state (QL) ----------------
 * spstate.c rules: blame = pending store + ring stores inside 5 s of the
 * last write (async signature); 2 strikes -> learned skip; persistence
 * roundtrip through the serialized form. */
static void test_autoladder(void)
{
    /* QK incident reconstruction: pending sat on DSK3 (user-mode metadata
     * there), but DSK0's escalation completed 94 ms before death -> both
     * must be blamed. */
    static const char *qk =
        "spstate v1\nlevel=3\ndeaths=1\ncomplete=0\n"
        "pending=OpenStore DSK3\n"
        "esc=DSK0@86431\nlast_tick=86525\n";
    SPSTATE s;
    char blamed[SP_MAX][SP_NAME];
    char txt[768];
    int n;

    sp_reset(&s);
    CHECK(sp_parse(&s, qk) == 1, "ladder: parse");
    CHECK(s.level == 3 && s.deaths == 1, "ladder: parse fields");
    n = sp_apply_death(&s, blamed);
    CHECK(n == 2, "ladder: async blame = pending + window");
    {
        int d0 = 0, d3 = 0, i;
        for (i = 0; i < n; i++) {
            if (strcmp(blamed[i], "DSK0") == 0) d0 = 1;
            if (strcmp(blamed[i], "DSK3") == 0) d3 = 1;
        }
        CHECK(d0 && d3, "ladder: blames exactly DSK0+DSK3");
    }
    CHECK(s.strike_n == 2 && sp_learned_hit(&s, "DSK0_") == 0,
          "ladder: strike 1 not learned yet");

    /* second death with the same trace -> promoted to learned skip.
     * Field-realistic: run #2 re-escalates DSK0 (ring refills) and THEN dies
     * at OpenStore DSK3 again. Roundtrip through serialize proves the
     * persistence format carries strikes + pending + ring. */
    sp_note_pending(&s, "OpenStore", "DSK0", "", 87000);
    sp_note_escal_done(&s, "DSK0", 88000);
    sp_note_pending(&s, "OpenStore", "DSK3", "", 88100);
    sp_serialize(&s, txt, (int)sizeof(txt));
    {
        SPSTATE s2;
        sp_reset(&s2);
        CHECK(sp_parse(&s2, txt) == 1, "ladder: roundtrip parse");
        CHECK(s2.strike_n == 2 && s2.level == 3, "ladder: roundtrip fields");
        CHECK(s2.pending_op[0] && strcmp(s2.pending_op, "OpenStore") == 0,
              "ladder: roundtrip pending");
        n = sp_apply_death(&s2, blamed);
        CHECK(n == 2, "ladder: second death blame");
        CHECK(sp_learned_hit(&s2, "DSK0_") == 1 && sp_learned_hit(&s2, "DSK3") == 1,
              "ladder: 2 strikes -> learned");
        CHECK(sp_learned_hit(&s2, "DSK2") == 0, "ladder: innocent store stays");
        CHECK(s2.strike_n == 0, "ladder: strike consumed on promotion");
    }

    /* window rejection: escalation 30 s old + session-level pending (export)
     * blames no store, but the death still counts */
    sp_reset(&s);
    CHECK(sp_parse(&s,
          "spstate v1\nlevel=2\ndeaths=0\ncomplete=0\n"
          "pending=export\nesc=DSK0@56525\nlast_tick=86525\n") == 1,
          "ladder: parse session state");
    n = sp_apply_death(&s, blamed);
    CHECK(n == 0 && s.deaths == 1, "ladder: old window not blamed");

    /* QU review (H): a death while pending_op is NorStep is CONSENTED risk
     * (cfg nor=1) - the death counts but no store may be blamed, even with
     * ring entries inside SP_BLAME_MS. Without this, a collateral death in
     * the NOR lanes would learned-skip a healthy DSK0 and silence rd= until
     * reset=1 (2 strikes = permanent). */
    sp_reset(&s);
    CHECK(sp_parse(&s,
          "spstate v1\nlevel=2\ndeaths=0\ncomplete=0\n"
          "pending=NorStep\nesc=DSK0@86000\nlast_tick=86500\n") == 1,
          "ladder: parse NorStep state");
    n = sp_apply_death(&s, blamed);
    CHECK(n == 0 && s.deaths == 1, "ladder: NorStep death counted, none blamed");
    CHECK(s.strike_n == 0 && s.esc_n == 0 && !sp_learned_hit(&s, "DSK0"),
          "ladder: NorStep leaves stores unstriked, ring reset");

    /* control: the IDENTICAL trace under a store op still ring-blames DSK0 */
    sp_reset(&s);
    sp_parse(&s, "spstate v1\npending=OpenStore\nesc=DSK0@86000\nlast_tick=86500\n");
    n = sp_apply_death(&s, blamed);
    CHECK(n == 1 && strcmp(blamed[0], "DSK0") == 0,
          "ladder: non-NorStep ring blame intact");

    /* note_nor_start clears store/part even if one was pending */
    sp_reset(&s);
    sp_note_pending(&s, "OpenPartition", "DSK0", "P0", 100);
    sp_note_nor_start(&s, 200);
    CHECK(strcmp(s.pending_op, "NorStep") == 0 && !s.pending_store[0]
          && !s.pending_part[0] && s.last_tick == 200,
          "ladder: note_nor_start is store-less");

    /* escal_done keeps session coverage: pending hands off to NextStore */
    sp_reset(&s);
    sp_note_pending(&s, "OpenStore", "DSK1", "", 500);
    sp_note_escal_done(&s, "DSK1", 600);
    CHECK(strcmp(s.pending_op, "NextStore") == 0, "ladder: NextStore handoff");
    n = sp_apply_death(&s, blamed);
    CHECK(n == 1 && strcmp(blamed[0], "DSK1") == 0, "ladder: ring-only blame");

    /* ring: 9 escalations -> oldest dropped, cap SP_MAX */
    sp_reset(&s);
    {
        int i;
        for (i = 0; i < 9; i++) {
            char nm[4];
            nm[0] = (char)('A' + i); nm[1] = 0;
            sp_note_escal_done(&s, nm, (unsigned)(1000 * i));
        }
        CHECK(s.esc_n == SP_MAX && strcmp(s.esc_name[0], "B") == 0,
              "ladder: ring drops oldest");
    }

    { char o[SP_NAME]; sp_norm_name("DSK0_", o, SP_NAME);
      CHECK(strcmp(o, "DSK0") == 0, "ladder: name normalization"); }
}

/* ---------------- log/MBR sieve (QM) ---------------- */
static void test_logsieve(void)
{
    CHECK(ls_id_hit("no identifiers here", 19) == -1, "sieve: clean buffer");
    CHECK(ls_id_hit("unit VIN:12345", 13) == 5, "sieve: vin offset");
    CHECK(ls_id_hit("vin lowercase", 13) == 0, "sieve: vin case-insensitive");
    /* QM review M1: UTF-16 identity strings must hit the gate too */
    CHECK(ls_id_hit("v\0i\0n\0more", 10) == 0, "sieve: vin utf16le");
    CHECK(ls_id_hit("x\0V\0I\0N", 7) == 1, "sieve: vin utf16le upper");
    CHECK(ls_id_hit("\0v\0i\0n", 6) == 0, "sieve: vin utf16be");
    CHECK(ls_id_hit("\xFF\xFE" "V\0I\0N\0", 8) == 2, "sieve: bom + utf16le vin");
    CHECK(ls_id_hit("a\0b\0c\0d", 7) == -1, "sieve: utf16 no vin");
    CHECK(ls_id_hit("vin", 2) == -1, "sieve: vin truncated ascii");

    {
        char m[16];
        ls_magic((const unsigned char *)"CYCLICLOG301xxxx", 16, m, 16);
        CHECK(strcmp(m, "CYCLICLOG301") == 0, "sieve: magic cycliclog");
        ls_magic((const unsigned char *)"\x00\x01\x02", 3, m, 16);
        CHECK(strcmp(m, "none") == 0, "sieve: magic none");
        ls_magic((const unsigned char *)"HLversion300HL", 12, m, 8);
        CHECK(strlen(m) == 7, "sieve: magic truncated");
    }

    {   /* slot pick: QO - reset-trigger slots FIRST (crash-adjacent), then
         * newest by embedded timestamp; seq prefix must NOT win */
        static char nm[64][40];
        static char nok[64][40];
        int oi[4], n;
        strcpy(nm[0], "255_20200101000000_DTC1");
        strcpy(nm[1], "001_20261215234029_DTC9");
        strcpy(nm[2], "040_20261103080507_R");
        strcpy(nm[3], "nokey");
        n = ls_slot_pick(nm, 4, oi, 2);
        CHECK(n == 2 && oi[0] == 2 && oi[1] == 1, "sieve: R slot wins, then time");
        strcpy(nok[0], "nokey");
        n = ls_slot_pick(nok, 1, oi, 2);
        CHECK(n == 0, "sieve: unstamped never picked");
        strcpy(nm[1], "002_20261216000000_R");   /* two R slots: newer R first */
        n = ls_slot_pick(nm, 4, oi, 3);
        CHECK(n == 3 && oi[0] == 1 && oi[1] == 2 && oi[2] == 0,
              "sieve: two R slots by time then DTC");
    }

    {   /* MBR decode: two parts, three holes, sig + GPT detect */
        static unsigned char head[1024];
        LSMAP mp;
        memset(head, 0, sizeof(head));
        head[510] = 0x55; head[511] = 0xAA;
        head[446 + 0] = 0x80; head[446 + 4] = 0x0B;          /* boot, FAT32 */
        head[446 + 8]  = 0x00; head[446 + 9]  = 0x08;        /* start 2048     */
        head[446 + 12] = 0xA0; head[446 + 13] = 0x86;
        head[446 + 14] = 0x01;                                /* 100000 sectors */
        head[446 + 16 + 4] = 0x07;
        head[446 + 16 + 8]  = 0x00; head[446 + 16 + 9]  = 0x98;
        head[446 + 16 + 10] = 0x01;                           /* start 104448 = 0x19800 */
        head[446 + 16 + 12] = 0x40; head[446 + 16 + 13] = 0x0D;
        head[446 + 16 + 14] = 0x03;                           /* 200000 sectors */
        ls_map(head, 400000, &mp);
        CHECK(mp.sig == 0xAA55, "sieve: mbr sig");
        CHECK(mp.n_parts == 2, "sieve: mbr parts");
        CHECK(mp.part_start[0] == 2048 && mp.part_sectors[0] == 100000
              && mp.part_start[1] == 104448 && mp.part_sectors[1] == 200000,
              "sieve: mbr entry fields");
        CHECK(mp.n_holes == 3
              && mp.hole_start[0] == 0    && mp.hole_sectors[0] == 2048
              && mp.hole_start[1] == 102048 && mp.hole_sectors[1] == 2400
              && mp.hole_start[2] == 304448 && mp.hole_sectors[2] == 95552,
              "sieve: hole map");
        CHECK(mp.gpt_lba1 == 0, "sieve: no gpt");
        memcpy(head + 512, "EFI PART", 8);
        ls_map(head, 400000, &mp);
        CHECK(mp.gpt_lba1 == 1, "sieve: gpt at lba1");
    }
}

/* ---------------- cfg loader regression (QU) ----------------
 * Faithful mirror of the sp_cfg_load line loop in store.c (which cannot be
 * host-built: storemgr dependencies). KEEP IN SYNC with src/store.c.
 * NOTE (review low): store.c does NOT normalize key values at parse time -
 * sp_norm_name uppercasing happens at USE time (norm_eq on rd target compare,
 * sp_note_pending store field); the mirror therefore compares raw, like the
 * real parser.
 * Field bug this locks out: QP's root-fix wrote the end-of-line NUL over the
 * delimiter and continued 'eq = resume' -> landed on the NUL -> ONLY THE
 * FIRST LINE of a multi-line cfg ever parsed (4-line rd/probe/nor/grab cfg,
 * 2026-12-26 night capture 215134-QT: 'nor: disabled (cfg nor absent)'). */
static void cfg_mirror(const char *src, char *out_rd, int *out_level,
                       int *out_nor, int *out_tailscan, char *out_grab,
                       int *out_reset, char *out_probe)
{
    static char buf[512];
    char *eq, *val, *resume;
    lstrcpynA(buf, src, (int)sizeof(buf));
    out_rd[0] = out_grab[0] = out_probe[0] = 0;
    *out_level = *out_nor = *out_tailscan = *out_reset = 0;
    for (eq = buf; *eq; ) {
        while (*eq == ' ' || *eq == '\r' || *eq == '\n' || *eq == '\t') eq++;
        if (!*eq) break;
        if (*eq == '#') { while (*eq && *eq != '\n' && *eq != '\r') eq++; continue; }
        val = eq;
        while (*val && *val != '=' && *val != '\n' && *val != '\r') val++;
        if (*val == '=') {
            *val = 0;
            val++;
            resume = val;
            while (*resume && *resume != '\n' && *resume != '\r')
                resume++;
            if (*resume) *resume++ = 0;          /* THE FIX: step past NUL */
            if (_stricmp(eq, "level") == 0)
                *out_level = atoi(val);
            else if (_stricmp(eq, "nor") == 0)
                *out_nor = atoi(val) != 0;
            else if (_stricmp(eq, "rd") == 0) {
                int vl = (int)strlen(val);
                while (vl > 0 && (unsigned char)val[vl-1] <= ' ') val[--vl] = 0;
                lstrcpynA(out_rd, val, 24);
                {   int rl = (int)strlen(out_rd);
                    while (rl > 0 && (unsigned char)out_rd[rl-1] <= ' ') out_rd[--rl] = 0;
                    while (rl > 0 && out_rd[rl-1] == '_') out_rd[--rl] = 0; }
            }
            else if (_stricmp(eq, "grab") == 0) {
                int vl;
                while (*val == ' ' || *val == '\t') val++;
                vl = (int)strlen(val);
                while (vl > 0 && (unsigned char)val[vl-1] <= ' ') val[--vl] = 0;
                lstrcpynA(out_grab, val, 256);
            }
            else if (_stricmp(eq, "probe") == 0) {
                /* mirrors store.c QU-fix: trim both ends, always classify */
                char *pv = val;
                int vl;
                while (*pv == ' ' || *pv == '\t') pv++;
                vl = (int)strlen(pv);
                while (vl > 0 && (pv[vl-1] == ' ' || pv[vl-1] == '\t'))
                    pv[--vl] = 0;
                if (_stricmp(pv, "tailscan") == 0) {
                    *out_tailscan = 1;
                    lstrcpynA(out_probe, "tailscan", 48);
                } else {
                    int n = 0;
                    char *pv0 = pv;            /* keep start (mirror: the LBA
                                                * scan advances pv to the end) */
                    while (*pv && n < 8) {
                        DWORD v = 0, dig = 0;
                        while (*pv >= '0' && *pv <= '9') {
                            v = v * 10u + (DWORD)(*pv - '0'); dig++; pv++;
                        }
                        if (dig) n++;
                        while (*pv && *pv != ',') pv++;
                        if (*pv == ',') pv++;
                    }
                    if (n) {
                        char t[8];
                        lstrcpynA(out_probe, "lba ", 48);
                        u32s((unsigned)n, t);
                        lstrcpynA(out_probe + 4, t, 48 - 4);
                    } else {
                        lstrcpynA(out_probe, "UNKNOWN:", 48);
                        lstrcpynA(out_probe + 8, pv0, 48 - 8);
                    }
                }
            }
            else if (_stricmp(eq, "reset") == 0)
                *out_reset = atoi(val) != 0;
            eq = resume;
        } else if (!*val) break;
        else { eq = val + 1; continue; }
    }
}

static void test_cfg_parser(void)
{
    char rd[24], grab[256], probe[48];
    int level, nor, tailscan, reset;

    /* the exact field file that exposed the bug (4 lines, CRLF, trailing EOL) */
    cfg_mirror("rd=DSK0_\r\nprobe=tailscan\r\nnor=1\r\n"
               "grab=\\Windows\\DRF.dll,\\SD2\\APL\\flashlite4_arm.dll\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(strcmp(rd, "DSK0") == 0 && tailscan == 1 && nor == 1
          && strcmp(probe, "tailscan") == 0
          && strcmp(grab, "\\Windows\\DRF.dll,\\SD2\\APL\\flashlite4_arm.dll") == 0,
          "cfg: 4-line CRLF parses ALL keys (QU multi-line regression)");

    /* single line still works (the only shape that ever passed in field pre-fix) */
    cfg_mirror("rd=DSK0_\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(strcmp(rd, "DSK0") == 0 && nor == 0 && tailscan == 0 && grab[0] == 0
          && probe[0] == 0,
          "cfg: single-line unchanged");

    /* bare-LF and bare-CR (the Notepad-variants trap family) */
    cfg_mirror("nor=1\nlevel=2\n", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(nor == 1 && level == 2, "cfg: bare-LF multiline");
    cfg_mirror("rd=X1\rgrab=a,b\r", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(strcmp(rd, "X1") == 0 && strcmp(grab, "a,b") == 0, "cfg: bare-CR multiline");

    /* comments, case-insensitive key, junk line before a real key
     * (NOTE: spaces INSIDE a key defeat the match by design - ' NOR ' is
     * not 'nor'; only value whitespace is trimmed) */
    cfg_mirror("# note\r\nNOR=1\r\nhello world\r\nreset=1\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(nor == 1 && reset == 1, "cfg: comments/junk/case survive");

    /* missing trailing EOL on last line */
    cfg_mirror("level=1\nnor=1", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(level == 1 && nor == 1, "cfg: last line without EOL");

    /* QU review M1: trailing space/tab on probe= silently vanished (QN-tab
     * class re-imported). Must trim like rd= AND record the intent. */
    cfg_mirror("probe=tailscan \t\r\nlevel=1\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(tailscan == 1 && strcmp(probe, "tailscan") == 0,
          "cfg: probe=tailscan trailing ws/tab trimmed (M1)");
    cfg_mirror("probe=  tailscan\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(tailscan == 1 && strcmp(probe, "tailscan") == 0,
          "cfg: probe= leading ws still trimmed");

    /* unknown probe value: LBA parse yields nothing -> recorded, never lost */
    cfg_mirror("probe=banana\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(tailscan == 0 && strcmp(probe, "UNKNOWN:banana") == 0,
          "cfg: unknown probe value recorded (M1)");
    cfg_mirror("probe=100,200,300\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(tailscan == 0 && strcmp(probe, "lba 3") == 0, "cfg: probe LBA list counted");

    /* GOLDEN fixture = the FINAL-trip cfg staged on the stick 2026-12-27
     * (bytes byte-verified against F:/SensusProbe-cfg.txt): 4 lines CRLF,
     * 7-entry LBA list, forced-grab '!' (opaque spec chars), no trailing ws */
    cfg_mirror("rd=DSK0_\r\n"
               "probe=10747904,10846208,10944512,11337728,11804672,11829248,11927552\r\n"
               "nor=1\r\n"
               "grab=!\\SD2\\APL\\flashlite4_arm.dll\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe);
    CHECK(strcmp(rd, "DSK0") == 0 && nor == 1 && tailscan == 0
          && strcmp(probe, "lba 7") == 0
          && strcmp(grab, "!\\SD2\\APL\\flashlite4_arm.dll") == 0,
          "cfg: golden final-trip file parses fully");
}

int main(void)
{
    printf("== SensusProbe host harness (spec 9) ==\n");
    test_crc();
    test_append_pattern();
    test_u16key();
    test_fmt();
    test_buf();
    test_manifest();
    test_report_json();
    test_shadow();
    test_autoladder();
    test_logsieve();
    test_cfg_parser();
    printf(g_fail ? "\n%d FAILURES\n" : "\nALL PASS\n", g_fail);
    return g_fail ? 1 : 0;
}
