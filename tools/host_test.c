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
#include "../src/cap32.h"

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
                       int *out_reset, char *out_probe, int *out_cap)
{
    static char buf[512];
    char *eq, *val, *resume;
    lstrcpynA(buf, src, (int)sizeof(buf));
    out_rd[0] = out_grab[0] = out_probe[0] = 0;
    *out_level = *out_nor = *out_tailscan = *out_reset = 0;
    *out_cap = 2;                                  /* default: picker (M3) */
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
            else if (_stricmp(eq, "cap") == 0) {
                /* M3 mirror of store.c: trim both ends, auto/off, else picker */
                char *cv = val;
                int vl;
                while (*cv == ' ' || *cv == '\t') cv++;
                vl = (int)strlen(cv);
                while (vl > 0 && (cv[vl-1] == ' ' || cv[vl-1] == '\t')) cv[--vl] = 0;
                if (_stricmp(cv, "auto") == 0)      *out_cap = 1;
                else if (_stricmp(cv, "off") == 0)  *out_cap = 0;
                else                                *out_cap = 2;
            }
            eq = resume;
        } else if (!*val) break;
        else { eq = val + 1; continue; }
    }
}

static void test_cfg_parser(void)
{
    char rd[24], grab[256], probe[48];
    int level, nor, tailscan, reset, cap;

    /* the exact field file that exposed the bug (4 lines, CRLF, trailing EOL) */
    cfg_mirror("rd=DSK0_\r\nprobe=tailscan\r\nnor=1\r\n"
               "grab=\\Windows\\DRF.dll,\\SD2\\APL\\flashlite4_arm.dll\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(strcmp(rd, "DSK0") == 0 && tailscan == 1 && nor == 1
          && strcmp(probe, "tailscan") == 0
          && strcmp(grab, "\\Windows\\DRF.dll,\\SD2\\APL\\flashlite4_arm.dll") == 0,
          "cfg: 4-line CRLF parses ALL keys (QU multi-line regression)");

    /* single line still works (the only shape that ever passed in field pre-fix) */
    cfg_mirror("rd=DSK0_\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(strcmp(rd, "DSK0") == 0 && nor == 0 && tailscan == 0 && grab[0] == 0
          && probe[0] == 0,
          "cfg: single-line unchanged");

    /* bare-LF and bare-CR (the Notepad-variants trap family) */
    cfg_mirror("nor=1\nlevel=2\n", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(nor == 1 && level == 2, "cfg: bare-LF multiline");
    cfg_mirror("rd=X1\rgrab=a,b\r", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(strcmp(rd, "X1") == 0 && strcmp(grab, "a,b") == 0, "cfg: bare-CR multiline");

    /* comments, case-insensitive key, junk line before a real key
     * (NOTE: spaces INSIDE a key defeat the match by design - ' NOR ' is
     * not 'nor'; only value whitespace is trimmed) */
    cfg_mirror("# note\r\nNOR=1\r\nhello world\r\nreset=1\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(nor == 1 && reset == 1, "cfg: comments/junk/case survive");

    /* missing trailing EOL on last line */
    cfg_mirror("level=1\nnor=1", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(level == 1 && nor == 1, "cfg: last line without EOL");

    /* QU review M1: trailing space/tab on probe= silently vanished (QN-tab
     * class re-imported). Must trim like rd= AND record the intent. */
    cfg_mirror("probe=tailscan \t\r\nlevel=1\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(tailscan == 1 && strcmp(probe, "tailscan") == 0,
          "cfg: probe=tailscan trailing ws/tab trimmed (M1)");
    cfg_mirror("probe=  tailscan\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(tailscan == 1 && strcmp(probe, "tailscan") == 0,
          "cfg: probe= leading ws still trimmed");

    /* unknown probe value: LBA parse yields nothing -> recorded, never lost */
    cfg_mirror("probe=banana\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(tailscan == 0 && strcmp(probe, "UNKNOWN:banana") == 0,
          "cfg: unknown probe value recorded (M1)");
    cfg_mirror("probe=100,200,300\r\n", rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(tailscan == 0 && strcmp(probe, "lba 3") == 0, "cfg: probe LBA list counted");

    /* GOLDEN fixture = the FINAL-trip cfg staged on the stick 2026-12-27
     * (bytes byte-verified against F:/SensusProbe-cfg.txt): 4 lines CRLF,
     * 7-entry LBA list, forced-grab '!' (opaque spec chars), no trailing ws */
    cfg_mirror("rd=DSK0_\r\n"
               "probe=10747904,10846208,10944512,11337728,11804672,11829248,11927552\r\n"
               "nor=1\r\n"
               "grab=!\\SD2\\APL\\flashlite4_arm.dll\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(strcmp(rd, "DSK0") == 0 && nor == 1 && tailscan == 0
          && strcmp(probe, "lba 7") == 0
          && strcmp(grab, "!\\SD2\\APL\\flashlite4_arm.dll") == 0,
          "cfg: golden final-trip file parses fully");

    /* ---------------- M3: cap= capture-lane gate (mirrors store.c) ---------- */
    cfg_mirror("cap=auto\r\nrd=DSK0_\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(cap == 1 && strcmp(rd, "DSK0") == 0, "cfg: cap=auto + multiline intact");
    cfg_mirror("cap=off\nnor=1",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(cap == 0 && nor == 1, "cfg: cap=off = probe-only (hide picker)");
    cfg_mirror("cap=pick\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(cap == 2, "cfg: cap=pick explicit");
    cfg_mirror("cap=banana\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(cap == 2, "cfg: cap unknown value -> picker default");
    cfg_mirror("cap=auto \t\r\nlevel=1\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(cap == 1 && level == 1, "cfg: cap trailing ws trimmed (M1 class)");
    cfg_mirror("nor=1\r\n",
               rd, &level, &nor, &tailscan, grab, &reset, probe, &cap);
    CHECK(cap == 2, "cfg: cap absent -> picker default (capture never auto-starts)");
}

/* ---------------- M3 picker model (sp.h PURE functions - the REAL device
 * hit/toggle/plan/range math, not a mirror: probe.c + main.cpp compile the
 * same static inline code from src/sp.h) -------------------------------- */
static void test_ui_model(void)
{
    const int TT = 318;                      /* fake tile.top() (IHU_NEW) */
    int row = -9, hit;
    unsigned long long sb = 0, nb = 0;

    /* ---- tap grid: rows (QZ: all SPUI_ROWS visible, no scroll window) ---- */
    CHECK(SPUI_VISIBLE >= SPUI_ROWS, "ui: every row visible - scroll is retired (QY dead-arrow finding)");
    CHECK(SPUI_BTN_Y + SPUI_BTN_H <= 587, "ui: buttons fit the SMALLER tile variant (587px)");
    /* RA touch-edge locks: keep the control row inside the touch-proven band
     * (field: nothing above y~822 screen ever missed; 840+ under-reports).
     * Button top on BOTH tile variants must start at or below the old QY
     * success line: oldHmi 334+BTN_Y <= 822, newHmi 318+BTN_Y <= 822. */
    CHECK(334 + SPUI_BTN_Y <= 822, "ui: RA button band starts within proven touch zone (oldHmi)");
    CHECK(SPUI_ROW_H >= 40 && SPUI_BTN_H >= 72, "ui: glove-sized rows (>=40) and grown button (>=72)");
    hit = spui_hit(400, TT + SPUI_LIST_TOP + 20, 0, TT, 0, &row);
    CHECK(hit == SPUI_H_ROW && row == 0, "ui: tap first row -> row 0");
    hit = spui_hit(400, TT + SPUI_LIST_TOP + (SPUI_ROWS - 1) * SPUI_ROW_H + 20, 0, TT, 0, &row);
    CHECK(hit == SPUI_H_ROW && row == SPUI_ROWS - 1, "ui: tap last row -> row 4");
    hit = spui_hit(400, TT + SPUI_LIST_TOP - 1, 0, TT, 0, &row);
    CHECK(hit == SPUI_H_NONE && row == -1, "ui: tap above list -> NONE");
    hit = spui_hit(400, TT + SPUI_LIST_TOP + SPUI_VISIBLE * SPUI_ROW_H, 0, TT, 0, &row);
    CHECK(hit == SPUI_H_NONE, "ui: tap below list -> NONE");
    hit = spui_hit(10, TT + SPUI_LIST_TOP + 20, 0, TT, 0, &row);
    CHECK(hit == SPUI_H_NONE, "ui: tap left margin -> NONE");
    hit = spui_hit(760, TT + SPUI_LIST_TOP + 20, 0, TT, 0, &row);
    CHECK(hit == SPUI_H_NONE, "ui: tap right margin -> NONE");

    /* ---- tap grid: scroll clamp (retired to constant 0, math kept pure) ---- */
    CHECK(spui_scroll_clamp(0, SPUI_ROWS) == 0
          && spui_scroll_clamp(1, SPUI_ROWS) == 0
          && spui_scroll_clamp(9, SPUI_ROWS) == 0
          && spui_scroll_clamp(-3, SPUI_ROWS) == 0,
          "ui: scroll clamps to 0 (all rows visible)");
    hit = spui_hit(400, TT + SPUI_LIST_TOP + 20, 5, TT, 0, &row);   /* param ignored */
    CHECK(hit == SPUI_H_ROW && row == 0, "ui: scroll param cannot shift rows anymore");

    /* ---- tap grid: ONE control per screen (RC) ----
     * picker (running=0): whole band START; running (running=1): whole band
     * CANCEL. Old two-button split retired; arrows' x<192 band stays dead. */
    CHECK(spui_hit(60,  TT + SPUI_BTN_Y + 30, 0, TT, 0, &row) == SPUI_H_NONE, "ui: old-UP zone still dead (picker)");
    CHECK(spui_hit(140, TT + SPUI_BTN_Y + 30, 0, TT, 1, &row) == SPUI_H_NONE, "ui: old-DOWN zone still dead (running)");
    CHECK(spui_hit(200, TT + SPUI_BTN_Y + 30, 0, TT, 0, &row) == SPUI_H_START, "ui: picker band left -> START");
    CHECK(spui_hit(400, TT + SPUI_BTN_Y + 30, 0, TT, 0, &row) == SPUI_H_START, "ui: picker band centre -> START");
    CHECK(spui_hit(480, TT + SPUI_BTN_Y + 30, 0, TT, 0, &row) == SPUI_H_START, "ui: old inter-button gap is START on picker");
    CHECK(spui_hit(740, TT + SPUI_BTN_Y + 30, 0, TT, 0, &row) == SPUI_H_START, "ui: picker band right -> START");
    CHECK(spui_hit(200, TT + SPUI_BTN_Y + 30, 0, TT, 1, &row) == SPUI_H_CANCEL, "ui: running band left -> CANCEL");
    CHECK(spui_hit(480, TT + SPUI_BTN_Y + 30, 0, TT, 1, &row) == SPUI_H_CANCEL, "ui: running band centre -> CANCEL");
    CHECK(spui_hit(740, TT + SPUI_BTN_Y + 30, 0, TT, 1, &row) == SPUI_H_CANCEL, "ui: running band right -> CANCEL");
    CHECK(spui_hit(300, TT + SPUI_BTN_Y - 2, 0, TT, 1, &row) == SPUI_H_NONE, "ui: above band -> NONE");
    CHECK(spui_hit(300, TT + SPUI_BTN_Y + SPUI_BTN_H, 0, TT, 0, &row) == SPUI_H_NONE, "ui: below band -> NONE");

    /* ---- RA progress math ---- */
    CHECK(spui_permille(0, 100) == 0 && spui_permille(1, 2) == 500
          && spui_permille(100, 100) == 1000 && spui_permille(200, 100) == 1000
          && spui_permille(5, 0) == 0, "ui: permille math");
    CHECK(spui_eta_minutes(0, 100, 50) == -1 && spui_eta_minutes(100, 100, 50) == -1
          && spui_eta_minutes(500, 1000, 600) == 10
          && spui_eta_minutes(1, 1000, 60) == 999, "ui: ETA math (unknown/exact/capped)");

    /* ---- row toggle semantics ---- */
    {
        int all = SP_ROW_B(0) | SP_ROW_B(1) | SP_ROW_B(2) | SP_ROW_B(3) | SP_ROW_B(4);
        CHECK(spui_toggle(all, SP_ROW_TAIL) == (all & ~SP_ROW_B(SP_ROW_TAIL)), "ui: toggle unchecks tail");
        CHECK(spui_toggle(spui_toggle(all, SP_ROW_TAIL), SP_ROW_TAIL) == all, "ui: toggle round-trips");
        CHECK(spui_toggle(all, -1) == all && spui_toggle(all, 5) == all, "ui: toggle out-of-range no-op");
        /* subsumption (amendment): tail is a byte-subset of the eMMC row */
        CHECK(spui_subsume(all) == (all & ~SP_ROW_B(SP_ROW_TAIL)), "ui: subsume drops tail when eMMC checked");
        CHECK(spui_subsume(SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_TAIL)) == SP_ROW_B(SP_ROW_EMMC),
              "ui: subsume eMMC+tail -> eMMC only");
        CHECK(spui_subsume(SP_ROW_B(SP_ROW_TAIL)) == SP_ROW_B(SP_ROW_TAIL),
              "ui: subsume leaves standalone tail");
        CHECK(spui_subsume(SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_TAIL))
                  == (SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_TAIL)),
              "ui: subsume leaves NOR+tail (tail standalone alongside NOR)");
    }

    /* ---- plan + INTEGRITY RULE: capture.txt only ever from a complete
     * cap32_run over NOR/eMMC rows (cap32_run returns 1 iff every file
     * re-verified - see test_cap32_run abort cases); tail-only NEVER emits. ---- */
    CHECK(spui_plan(SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_EMMC)) == SPUI_PLAN_CAP32, "ui: plan NOR+eMMC -> cap32");
    CHECK(spui_plan(SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_TAIL)) == SPUI_PLAN_CAP32,
          "ui: plan all raw -> cap32 (tail subsumed)");
    CHECK(spui_plan(SP_ROW_B(SP_ROW_TAIL)) == SPUI_PLAN_TAIL, "ui: plan tail-only -> custom range");
    CHECK(spui_plan(SP_ROW_B(SP_ROW_KEYS) | SP_ROW_B(SP_ROW_FORE)) == SPUI_PLAN_NONE, "ui: plan export-rows only -> NONE");
    CHECK(spui_plan(0) == SPUI_PLAN_NONE, "ui: plan nothing -> NONE");
    CHECK(spui_emits_catalog(SP_ROW_B(SP_ROW_NOR)) == 1, "integrity: NOR set emits capture.txt");
    CHECK(spui_emits_catalog(SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_TAIL)) == 1,
          "integrity: eMMC(+tail subsumed) emits capture.txt");
    CHECK(spui_emits_catalog(SP_ROW_B(SP_ROW_TAIL)) == 0, "integrity: tail-only NEVER emits capture.txt");
    CHECK(spui_emits_catalog(SP_ROW_B(SP_ROW_KEYS)) == 0, "integrity: keys-only NEVER emits capture.txt");

    /* ---- custom tail range + 256 KiB chunk boundaries ---- */
    CHECK(spui_tail_range(13434880, 512, &sb, &nb)
          && sb == 10747904ull * 512ull && nb == 1312ull * 0x100000ull,
          "tail: 3.2 range 10747904..13434880 = 1312 MiB");
    CHECK(spui_chunk_count(nb, SPUI_CHUNK) == 5248, "tail: 1312 MiB = 5248 exact 256KiB chunks");
    CHECK(spui_tail_range(10747904, 512, &sb, &nb) == 0, "tail: device ending AT region start refuses");
    CHECK(spui_tail_range(10747905, 512, &sb, &nb) && sb == 10747904ull * 512ull && nb == 512ull,
          "tail: 1-sector tail");
    CHECK(spui_chunk_count(512, SPUI_CHUNK) == 1
          && spui_chunk_count(SPUI_CHUNK, SPUI_CHUNK) == 1
          && spui_chunk_count(SPUI_CHUNK + 1, SPUI_CHUNK) == 2,
          "tail: chunk count rounds up");
    CHECK(spui_chunk_count(1312ull * 0x100000ull - 1, SPUI_CHUNK) == 5248,
          "tail: last chunk partially used");

    /* ---- free-space gate (spec D: cumulative total + 2 MiB). Real START
     * order: subsume first (TAIL never coexists with EMMC), then trim. ---- */
    {
        unsigned long long rb[SPUI_ROWS];
        int dropped = -1, kept;
        rb[SP_ROW_NOR] = 8ull * 0x100000ull;
        rb[SP_ROW_EMMC] = 6560ull * 0x100000ull;
        rb[SP_ROW_TAIL] = 1312ull * 0x100000ull;
        rb[SP_ROW_KEYS] = 0; rb[SP_ROW_FORE] = 0;
        kept = spui_space_trim(rb, spui_subsume(7 | SP_ROW_B(SP_ROW_KEYS)),
                               10ull * 0x100000ull, &dropped);
        CHECK(kept == (SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_KEYS))
              && dropped == SP_ROW_B(SP_ROW_EMMC),
              "space: 10MiB free keeps NOR, unchecks eMMC visibly, keeps keys");
        kept = spui_space_trim(rb, spui_subsume(7 | SP_ROW_B(SP_ROW_FORE)),
                               7000ull * 0x100000ull, &dropped);
        CHECK(kept == (SP_ROW_B(SP_ROW_NOR) | SP_ROW_B(SP_ROW_EMMC) | SP_ROW_B(SP_ROW_FORE))
              && dropped == 0,
              "space: 7GiB free keeps NOR+eMMC (tail was subsumed, not counted)");
        kept = spui_space_trim(rb, SP_ROW_B(SP_ROW_TAIL), 1314ull * 0x100000ull, &dropped);
        CHECK(kept == SP_ROW_B(SP_ROW_TAIL) && dropped == 0,
              "space: standalone tail fits 1314MiB free (1312+2 margin exactly)");
        kept = spui_space_trim(rb, SP_ROW_B(SP_ROW_TAIL), 1313ull * 0x100000ull, &dropped);
        CHECK(kept == 0 && dropped == SP_ROW_B(SP_ROW_TAIL),
              "space: 2MiB margin enforced (1313MiB free refuses 1312MiB tail)");
        kept = spui_space_trim(rb, 7, 1ull * 0x100000ull, &dropped);
        CHECK(kept == 0 && dropped == 7, "space: tiny stick unchecks every raw row");
    }

    /* ---- ST_* machine with fake scan results ---- */
    CHECK(spui_state_next(1, SPUI_EV_SCAN_DONE, SPUI_CAP_OFF, 31) == 2,
          "state: cap=off scan -> report/export -> done (today's flow)");
    CHECK(spui_state_next(1, SPUI_EV_SCAN_DONE, SPUI_CAP_AUTO, 31) == SP_ST_CAPTURE,
          "state: cap=auto scan -> straight to capture");
    CHECK(spui_state_next(1, SPUI_EV_SCAN_DONE, SPUI_CAP_PICK, 31) == SP_ST_TARGETS,
          "state: picker shown after scan (capture NEVER auto-starts)");
    CHECK(spui_state_next(SP_ST_TARGETS, SPUI_EV_START, SPUI_CAP_PICK, 0) == SP_ST_TARGETS,
          "state: START with nothing selected stays on picker");
    CHECK(spui_state_next(SP_ST_TARGETS, SPUI_EV_START, SPUI_CAP_PICK, SP_ROW_B(SP_ROW_KEYS)) == SP_ST_CAPTURE,
          "state: START keys-only -> capture lane (export pass, no raw)");
    CHECK(spui_state_next(SP_ST_TARGETS, SPUI_EV_START, SPUI_CAP_PICK, SP_ROW_B(SP_ROW_NOR)) == SP_ST_CAPTURE,
          "state: START NOR -> capture");
    CHECK(spui_state_next(SP_ST_TARGETS, SPUI_EV_CANCEL, SPUI_CAP_PICK, 31) == 3,
          "state: picker CANCEL path cancels cleanly");
    CHECK(spui_state_next(SP_ST_CAPTURE, SPUI_EV_CANCEL, SPUI_CAP_PICK, 31) == 3,
          "state: cancel during capture -> cancelled");
    CHECK(spui_state_next(SP_ST_CAPTURE, SPUI_EV_CAP_DONE, SPUI_CAP_PICK, 31) == 2,
          "state: capture done -> done");
    CHECK(spui_state_next(1, SPUI_EV_CANCEL, SPUI_CAP_PICK, 31) == 3,
          "state: cancel during scan -> cancelled");
    CHECK(spui_state_next(SP_ST_TARGETS, SPUI_EV_SCAN_DONE, SPUI_CAP_PICK, 31) == SP_ST_TARGETS,
          "state: invalid transition is a no-op");
}

/* ---------------- cap32: M3 capture format core (spec docs/m3_format_parity) ----------------
 * Runs the REAL publish state machine against .\host_out\cap32 (same Win32
 * file-API subset the CE7 target uses): golden catalog, geometry, closed-set
 * grammar, fresh-only session retry, abort-first-failure, sidecar gate. */
static char      g_cap_root[MAX_PATH];             /* ".\host_out\cap32" */
static SYSTEMTIME g_cap_st;
static WCHAR     g_cap_wroot[MAX_PATH];
static Cap32Job  g_job;

/* deterministic synthetic source; fault injection: fail on reader call #k of `src`.
 * QZ: position pattern is byte-FOLDED (x + x>>8 + x>>16 + x>>24). The old
 * (x*131) had period 256, so every whole-MiB-aligned window produced byte-
 * identical content - which is exactly why the LBA-0 part bug stayed invisible. */
static void cap_pat(unsigned char *d, unsigned long long off, unsigned long n, int src)
{
    unsigned long i;
    for (i = 0; i < n; i++) {
        unsigned long long x = off + i;
        d[i] = (unsigned char)(x + (x >> 8) + (x >> 16) + (x >> 24) + (unsigned)src * 7u + 3u);
    }
}
static unsigned g_rd_fault_src = 0xFFFFFFFF;
static int g_rd_fault_after = -1, g_rd_calls;
static int cap_reader(void *ctx, int src, unsigned long long off, void *dst, unsigned long n)
{
    (void)ctx;
    g_rd_calls++;
    if ((unsigned)src == g_rd_fault_src && g_rd_calls >= g_rd_fault_after) return 0;
    cap_pat((unsigned char *)dst, off, n, src);
    return 1;
}
/* QZ locks: re-read published files host-side. cap_pat is position-folding,
 * so distinct content per device range is directly provable. */
/* RA session-progress recorder: monotonic session bytes, constant total,
 * done<=step_total always. Violations flip g_fp_viol for later CHECKs. */
static long long g_fp_last_sess = -1;
static unsigned long long g_fp_sess_total0 = 0;
static int g_fp_calls, g_fp_viol;
static void fp_record(void *ctx, unsigned long long done, unsigned long long stot,
                      unsigned long long sd, unsigned long long sst)
{
    (void)ctx;
    g_fp_calls++;
    if (done > stot) g_fp_viol++;
    if (g_fp_last_sess >= 0 && sd < (unsigned long long)g_fp_last_sess) g_fp_viol++;
    if (g_fp_sess_total0 && sst != g_fp_sess_total0) g_fp_viol++;
    if (!g_fp_sess_total0) g_fp_sess_total0 = sst;
    g_fp_last_sess = (long long)sd;
}

static int host_crc(const char *dirA, const char *leaf,
                    unsigned long *crc_out, unsigned long long *sz_out)
{
    char path[3 * MAX_PATH];
    static BYTE rb[65536];
    HANDLE h;
    DWORD rd;
    unsigned long crc = 0;
    unsigned long long sz = 0;
    lstrcpynA(path, dirA, (int)sizeof(path));
    catA(path, (int)sizeof(path), "\\");
    catA(path, (int)sizeof(path), leaf);
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    while (ReadFile(h, rb, (DWORD)sizeof(rb), &rd, NULL) && rd) {
        crc = crc32_update(crc, rb, rd);
        sz += rd;
    }
    CloseHandle(h);
    if (crc_out) *crc_out = crc;
    if (sz_out) *sz_out = sz;
    return 1;
}
static int host_head(const char *dirA, const char *leaf, void *dst, unsigned long n)
{
    char path[3 * MAX_PATH];
    HANDLE h;
    DWORD rd = 0;
    int ok;
    lstrcpynA(path, dirA, (int)sizeof(path));
    catA(path, (int)sizeof(path), "\\");
    catA(path, (int)sizeof(path), leaf);
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = ReadFile(h, dst, n, &rd, NULL) && rd == n;
    CloseHandle(h);
    return ok;
}

static int g_vol_calls, g_vol_kill_after = -1;
static int cap_vol_ok(void *ctx) { (void)ctx; return g_vol_kill_after >= 0 && ++g_vol_calls > g_vol_kill_after ? 0 : 1; }
static int g_cancel_calls, g_cancel_after = -1;
static int cap_cancel(void *ctx) { (void)ctx; return g_cancel_after >= 0 && ++g_cancel_calls > g_cancel_after; }

static void cap_del_tree(const char *dir)
{
    char pat[3 * MAX_PATH], f[3 * MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    lstrcpynA(pat, dir, (int)sizeof(pat));
    catA(pat, (int)sizeof(pat), "\\*");
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
        lstrcpynA(f, dir, (int)sizeof(f));
        catA(f, (int)sizeof(f), "\\");
        catA(f, (int)sizeof(f), fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) cap_del_tree(f);
        else { SetFileAttributesA(f, FILE_ATTRIBUTE_NORMAL); DeleteFileA(f); }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    RemoveDirectoryA(dir);
}
static void cap_count(const char *dir, int *files, int *partials)
{
    char pat[3 * MAX_PATH], f[3 * MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    (void)f;
    *files = 0; *partials = 0;
    lstrcpynA(pat, dir, (int)sizeof(pat));
    catA(pat, (int)sizeof(pat), "\\*");
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
        (*files)++;
        if (strstr(fd.cFileName, ".partial")) (*partials)++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}
static int cap_read_file(const char *path, char *buf, int cap, DWORD *n_out)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, buf, (DWORD)(cap - 1), &n, NULL)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    buf[n] = 0;
    if (n_out) *n_out = n;
    return 1;
}
static void cap_prep(const char *rootA, Cap32Job *j)
{
    CreateDirectoryA(rootA, NULL);
    memset(j, 0, sizeof(*j));
    MultiByteToWideChar(CP_UTF8, 0, rootA, -1, g_cap_wroot, MAX_PATH);
    j->root = g_cap_wroot;
    j->stamp = &g_cap_st;
    j->read_range = cap_reader;
    j->vol_ok = cap_vol_ok;
    j->cancelled = cap_cancel;
    j->targets = CAP32_T_ALL;
    j->nor_bytes = CAP32_NOR_BYTES_30;                 /* host goldens = 3.0 shape; 3.2 case sets own size */
    j->total_sectors = 4096;                       /* 2 MiB default */
    j->part_mib = 8;
    j->file_progress = fp_record;                  /* RA progress lock */
    g_fp_last_sess = -1; g_fp_sess_total0 = 0; g_fp_calls = 0; g_fp_viol = 0;
    g_rd_fault_src = 0xFFFFFFFF; g_rd_fault_after = -1; g_rd_calls = 0;
    g_vol_calls = 0; g_vol_kill_after = -1;
    g_cancel_calls = 0; g_cancel_after = -1;
}

static void test_cap32_names(void)
{
    char l48[49];
    CHECK(cap32_leaf_ok("emmc-000.bin"), "cap32: leaf ok");
    CHECK(!cap32_leaf_ok(""), "cap32: leaf empty rejected");
    CHECK(!cap32_leaf_ok("a b"), "cap32: leaf space rejected");
    memset(l48, 'x', 48); l48[48] = 0;
    CHECK(!cap32_leaf_ok(l48), "cap32: leaf 48 chars rejected");
    l48[47] = 0;
    CHECK(cap32_leaf_ok(l48), "cap32: leaf 47 chars ok");
    { char ctl[8]; lstrcpynA(ctl, "ab\1cd", (int)sizeof(ctl)); CHECK(!cap32_leaf_ok(ctl), "cap32: leaf control char rejected"); }
    CHECK(cap32_managed_ok("nor-full.bin") && cap32_managed_ok("emmc.txt")
          && cap32_managed_ok("capture.txt") && cap32_managed_ok("emmc-042.bin"),
          "cap32: managed vocabulary positives");
    CHECK(!cap32_managed_ok("emmc-42.bin"), "cap32: 2-digit part rejected");
    CHECK(!cap32_managed_ok("emmc-0042.bin"), "cap32: 4-digit part rejected");
    CHECK(!cap32_managed_ok("EMMC-042.BIN"), "cap32: vocabulary case-sensitive");
    CHECK(!cap32_managed_ok("DONE.txt"), "cap32: DONE.txt not managed (D7)");
    CHECK(!cap32_managed_ok("SensusProbe-run.txt"), "cap32: stick live log not managed (D7)");
    CHECK(cap32_managed_ok("emmc-001.bin.partial"), "cap32: .partial tolerated AS A NAME (scanner)");
}

static void test_cap32_planner(void)
{
    static Cap32Part parts[CAP32_MAX_PARTS];
    Cap32Geom g;
    int n, i;
    unsigned long long sum;

    g.total_sectors = 13533184; g.bytes_per_sector = 512; g.part_mib = 256;   /* IHU-3.0 */
    n = cap32_plan_parts(&g, parts, CAP32_MAX_PARTS);
    CHECK(n == 26, "cap32: 3.0 -> 26 parts");
    CHECK(parts[0].bytes == 268435456ull && strcmp(parts[0].leaf, "emmc-000.bin") == 0,
          "cap32: part0 256 MiB, leaf emmc-000.bin");
    CHECK(parts[25].bytes == 218103808ull && strcmp(parts[25].leaf, "emmc-025.bin") == 0,
          "cap32: 3.0 tail 208 MiB (6608-25*256)");
    for (sum = 0, i = 0; i < n; i++) sum += parts[i].bytes;
    CHECK(sum == 6928990208ull, "cap32: 3.0 full coverage 6,928,990,208 B");
    CHECK(parts[1].start_byte == 268435456ull && parts[1].start_sector == 524288
          && parts[25].start_sector == 13107200, "cap32: contiguous ranges (bytes+sectors)");

    g.total_sectors = 13434880;                                          /* IHU-3.2 DSK0 */
    n = cap32_plan_parts(&g, parts, CAP32_MAX_PARTS);
    CHECK(n == 26 && parts[25].bytes == 167772160ull, "cap32: 3.2 -> 26 parts, 160 MiB tail");
    for (sum = 0, i = 0; i < n; i++) sum += parts[i].bytes;
    CHECK(sum == 6878658560ull, "cap32: 3.2 full coverage 6,878,658,560 B");

    g.total_sectors = 32768;                                             /* 16 MiB @256 */
    n = cap32_plan_parts(&g, parts, CAP32_MAX_PARTS);
    CHECK(n == 1 && parts[0].bytes == 16777216ull, "cap32: exact multiple -> 1 part");
    g.total_sectors = 20480; g.part_mib = 8;                             /* 10 MiB @8 */
    n = cap32_plan_parts(&g, parts, CAP32_MAX_PARTS);
    CHECK(n == 2 && parts[0].bytes == 8388608ull && parts[1].bytes == 2097152ull,
          "cap32: 10 MiB @8 -> 8 + 2 (short tail)");

    g.total_sectors = 1015808; g.part_mib = 8;                           /* 496 MiB = 62 parts */
    CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == -1, "cap32: 62 parts refused (63-rec budget)");
    g.total_sectors = 13434880;
    g.part_mib = 7;    CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == -1, "cap32: part-mib 7 rejected");
    g.part_mib = 2049; CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == -1, "cap32: part-mib 2049 rejected");
    g.part_mib = 256;  g.bytes_per_sector = 1024;
    CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == -1, "cap32: bytes/sector != 512 rejected");
    g.bytes_per_sector = 512; g.total_sectors = 0;
    CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == -1, "cap32: zero sectors rejected");
    g.total_sectors = 3;                                                 /* 1536 B (no whole MiB) */
    n = cap32_plan_parts(&g, parts, CAP32_MAX_PARTS);
    CHECK(n == 1 && parts[0].bytes == 1536 && parts[0].sectors == 3,
          "cap32: sub-MiB device fully covered (byte-ceil, planner NOTE)");
}

static void test_cap32_catalog(void)
{
    /* golden = docs/m3_format_parity_20261226.md 2.3 (fixture CRCs), ihu-3.0 tag */
    static const char GOLD30[] =
        "SENSUS-CAPTURE-1 ihu-3.0\r\n"
        "BA3B3B71 8388608 nor-full.bin\r\n"
        "FF045123 268435456 emmc-000.bin\r\n"
        "FF045123 218103808 emmc-025.bin\r\n"
        "01020304 781 emmc.txt\r\n";
    Buf o;
    Cap32Cat c;

    cap32_cat_init(&c);
    CHECK(strcmp(c.tag, "ihu-3.2") == 0, "cap32: default device tag ihu-3.2");
    cap32_cat_tag(&c, "ihu-3.0");
    CHECK(cap32_cat_add(&c, "nor-full.bin", 0xBA3B3B71, 8388608)
          && cap32_cat_add(&c, "emmc-000.bin", 0xFF045123, 268435456)
          && cap32_cat_add(&c, "emmc-025.bin", 0xFF045123, 218103808)
          && cap32_cat_add(&c, "emmc.txt", 0x01020304, 781), "cap32: golden records accepted");
    buf_init(&o);
    CHECK(cap32_cat_render(&c, &o) && o.p && o.len == strlen(GOLD30)
          && strcmp(o.p, GOLD30) == 0, "cap32: golden catalog byte-exact (D1/D11, CRLF, upper CRC)");
    buf_free(&o);

    cap32_cat_init(&c);
    cap32_cat_tag(&c, "has space");
    CHECK(strcmp(c.tag, "ihu-3.2") == 0, "cap32: tag with space rejected");
    CHECK(!cap32_cat_add(&c, "capture.txt", 1, 10), "cap32: catalog never lists itself");
    CHECK(!cap32_cat_add(&c, "emmc-000.bin.partial", 1, 10), "cap32: .partial record rejected");
    CHECK(!cap32_cat_add(&c, "emmc-000.bin", 1, 0), "cap32: zero-size record rejected");
    CHECK(!cap32_cat_add(&c, "nor_full.bin", 1, 10), "cap32: non-managed record rejected");
    CHECK(cap32_cat_add(&c, "emmc-000.bin", 0xDEADBEEF, 4096), "cap32: managed record accepted");
    CHECK(!cap32_cat_add(&c, "emmc-000.bin", 1, 10), "cap32: duplicate leaf rejected");
    {   /* 63 records fill, 64th rejected (MaxFiles-1) */
        int i2, ok63 = 1;
        cap32_cat_init(&c);
        for (i2 = 0; i2 < 61; i2++) {
            char lf[16], d3[4];
            d3[0] = (char)('0' + (i2 / 100) % 10); d3[1] = (char)('0' + (i2 / 10) % 10);
            d3[2] = (char)('0' + i2 % 10); d3[3] = 0;
            lstrcpynA(lf, "emmc-", (int)sizeof(lf));
            catA(lf, (int)sizeof(lf), d3);
            catA(lf, (int)sizeof(lf), ".bin");
            if (!cap32_cat_add(&c, lf, 0x11111111, 1)) ok63 = 0;
        }
        ok63 = ok63 && cap32_cat_add(&c, "nor-full.bin", 1, 1) && cap32_cat_add(&c, "emmc.txt", 1, 1);
        CHECK(ok63 && c.n == 63 && !cap32_cat_add(&c, "nor-full2.bin", 1, 1)
              && !cap32_cat_add(&c, "emmc.txt", 2, 2), "cap32: 63-record budget enforced");
    }
}

static void test_cap32_sidecar(void)
{
    static Cap32Part parts[8];
    unsigned long crcs[8];
    Cap32Geom g;
    Buf o;
    int n;
    g.total_sectors = 20480; g.bytes_per_sector = 512; g.part_mib = 8;
    n = cap32_plan_parts(&g, parts, 8);
    crcs[0] = 0x11111111; crcs[1] = 0x22222222;
    buf_init(&o);
    CHECK(cap32_sidecar_render(&g, parts, n, crcs, 0xDEDD244A, &o) && o.p, "cap32: sidecar renders");
    CHECK(strncmp(o.p, "SENSUS-EMMC-1 ihu-3.2 8 512 20480 DEDD244A\r\n", 44) == 0,
          "cap32: sidecar magic line shape");
    CHECK(strstr(o.p, "Format=parts files=2 sectors=20480\r\n") != NULL, "cap32: sidecar mode line");
    CHECK(strstr(o.p, "0 16384 8388608 11111111\r\n") != NULL, "cap32: sidecar part0 record");
    CHECK(strstr(o.p, "16384 4096 2097152 22222222\r\n") != NULL, "cap32: sidecar part1 record");
    CHECK(strstr(o.p, "IHU 3.2 DSK0: 20480 x 512 bytes, MBR CRC32 DEDD244A\r\n") != NULL,
          "cap32: sidecar identity line (DERIVED-UNV)");
    CHECK(o.len < 8192, "cap32: sidecar < 8 KiB");
    buf_free(&o);
}

static void test_cap32_session(void)
{
    WCHAR wout[2 * MAX_PATH], wroot[MAX_PATH];
    char nm[40], full[3 * MAX_PATH];
    int attempt, files, partials;

    memset(&g_cap_st, 0, sizeof(g_cap_st));
    g_cap_st.wYear = 2026; g_cap_st.wMonth = 12; g_cap_st.wDay = 26;
    g_cap_st.wHour = 10; g_cap_st.wMinute = 11; g_cap_st.wSecond = 12;
    lstrcpynA(g_cap_root, ".\\host_out\\cap32", (int)sizeof(g_cap_root));
    CreateDirectoryA(".\\host_out", NULL);
    cap_del_tree(g_cap_root);
    CreateDirectoryA(g_cap_root, NULL);

    CHECK(cap32_session_name(&g_cap_st, 0, nm, (int)sizeof(nm))
          && strcmp(nm, "capture-20261226-101112") == 0, "cap32: session name (LOCAL shape, D5)");
    CHECK(cap32_session_name(&g_cap_st, 7, nm, (int)sizeof(nm))
          && strcmp(nm, "capture-20261226-101112-07") == 0, "cap32: collision suffix -07");
    CHECK(!cap32_session_name(&g_cap_st, 100, nm, (int)sizeof(nm)), "cap32: attempt 100 rejected");

    MultiByteToWideChar(CP_UTF8, 0, g_cap_root, -1, wroot, MAX_PATH);
    CHECK(cap32_session_create(wroot, &g_cap_st, wout, (int)(sizeof(wout) / sizeof(wout[0])), &attempt)
          && attempt == 0, "cap32: fresh create attempt 0");
    /* sentinel inside attempt-0 dir proves a retry never enters/replaces it */
    lstrcpynA(full, g_cap_root, (int)sizeof(full));
    catA(full, (int)sizeof(full), "\\capture-20261226-101112\\sentinel.txt");
    { HANDLE h = CreateFileA(full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
      if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    CHECK(cap32_session_create(wroot, &g_cap_st, wout, (int)(sizeof(wout) / sizeof(wout[0])), &attempt)
          && attempt == 1, "cap32: collision -> -01, never reuse (D5/D6)");
    {   /* fill -02..-99, then the planner must refuse (100 tries) */
        int i2;
        for (i2 = 2; i2 <= 99; i2++) {
            char p2[3 * MAX_PATH], d2[3];
            lstrcpynA(p2, g_cap_root, (int)sizeof(p2));
            catA(p2, (int)sizeof(p2), "\\capture-20261226-101112-");
            d2[0] = (char)('0' + i2 / 10); d2[1] = (char)('0' + i2 % 10); d2[2] = 0;
            catA(p2, (int)sizeof(p2), d2);
            CreateDirectoryA(p2, NULL);
        }
    }
    CHECK(!cap32_session_create(wroot, &g_cap_st, wout, (int)(sizeof(wout) / sizeof(wout[0])), &attempt),
          "cap32: 100 names taken -> refuse, no deletion");
    CHECK(GetFileAttributesA(full) != INVALID_FILE_ATTRIBUTES, "cap32: existing session content untouched");
    (void)files; (void)partials;
}

static void test_cap32_pub(void)
{
    char dir[3 * MAX_PATH], fin[3 * MAX_PATH];
    WCHAR wdir[MAX_PATH];
    static BYTE blob[300];
    Cap32Rec rec;
    unsigned long crc;
    int i;

    lstrcpynA(dir, g_cap_root, (int)sizeof(dir));
    catA(dir, (int)sizeof(dir), "\\pub");
    cap_del_tree(dir);
    CreateDirectoryA(dir, NULL);
    MultiByteToWideChar(CP_UTF8, 0, dir, -1, wdir, MAX_PATH);
    for (i = 0; i < 300; i++) blob[i] = (unsigned char)(i * 7);
    crc = crc32_update(0, blob, sizeof(blob));
    CHECK(cap32_pub_mem(wdir, "emmc.txt", blob, 300), "cap32: pub_mem publish+verify");
    lstrcpynA(rec.leaf, "emmc.txt", (int)sizeof(rec.leaf));
    rec.bytes = 300; rec.crc32 = crc;
    CHECK(cap32_verify_file(wdir, &rec), "cap32: verify_file passes on clean media");
    CHECK(!cap32_pub_mem(wdir, "emmc.txt", blob, 300), "cap32: second publish REFUSED (fresh-only D6)");
    /* mutate on media -> CRC reject */
    lstrcpynA(fin, dir, (int)sizeof(fin));
    catA(fin, (int)sizeof(fin), "\\emmc.txt");
    { HANDLE h = CreateFileA(fin, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
      if (h != INVALID_HANDLE_VALUE) {
          unsigned char z = (unsigned char)(blob[5] ^ 0xFF); DWORD w;
          SetFilePointer(h, 5, NULL, FILE_BEGIN);
          WriteFile(h, &z, 1, &w, NULL);
          CloseHandle(h);
      } }
    CHECK(!cap32_verify_file(wdir, &rec), "cap32: flipped byte caught by CRC re-verify");
    CHECK(!cap32_pub_mem(wdir, "evil.txt", blob, 300), "cap32: non-managed leaf not publishable");
    CHECK(!cap32_pub_mem(wdir, "emmc.txt", NULL, 0), "cap32: empty publish rejected");
    CHECK(!cap32_space_ok(wdir, 1ull << 60), "cap32: absurd space demand refused");
    CHECK(cap32_space_ok(wdir, 1024), "cap32: tiny space demand passes");

    /* QZ A lock: base IS device-absolute - the reader must be called at
     * base+off (the QY-review bug published every part from LBA 0). */
    {
        unsigned long brc = 0, hlen = 0;
        unsigned char head[512], want[512];
        CHECK(cap32_pub_stream(wdir, "emmc-001.bin", cap_reader, CAP32_SRC_EMMC, NULL,
                               0x100000ull, 1024, &brc, head, &hlen, NULL, NULL)
              && hlen == 512, "cap32: pub_stream honors base (publishes)");
        cap_pat(want, 0x100000ull, 512, CAP32_SRC_EMMC);
        CHECK(memcmp(head, want, 512) == 0, "cap32: reader got device-absolute base+off");
        CHECK(!cap32_pub_stream(wdir, "emmc-002.bin", cap_reader, CAP32_SRC_EMMC, NULL,
                                0xFFFFFFFFFFF00000ull, 0x200000ull, &brc, NULL, NULL,
                                NULL, NULL),
              "cap32: base+size wrap refused");
    }
}

static void test_cap32_run(void)
{
    char rA[3 * MAX_PATH], sA[3 * MAX_PATH], fin[3 * MAX_PATH];
    static char catbuf[8192];
    DWORD cn = 0;
    int files, partials;

    lstrcpynA(rA, g_cap_root, (int)sizeof(rA));
    catA(rA, (int)sizeof(rA), "\\full");

    /* happy full set: NOR + 20 MiB eMMC @8 MiB (8/8/4) + sidecar ON */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.total_sectors = 40960;
    g_job.emit_sidecar = 1;
    CHECK(cap32_run(&g_job) == 1 && g_job.session_dir[0] && g_job.published == 5,
          "cap32: full run publishes complete set (NOR+3 parts+sidecar+marker)");
    w2u(g_job.session_dir, sA, (int)sizeof(sA));
    CHECK(strcmp(sA + strlen(sA) - 23, "capture-20261226-101112") == 0, "cap32: session dir name from stamp");
    cap_count(sA, &files, &partials);
    CHECK(files == 6 && partials == 0, "cap32: closed folder = 6 files, no .partial (D7)");
    /* QZ A lock (THE regression the QY review caught): every part must carry
     * ITS OWN device range. All-identical parts verify clean everywhere
     * (stick CRCs match the same wrong data) - only a content-level check
     * here catches a missing per-part base. */
    {
        unsigned long c0 = 0, c1 = 0, c2 = 0;
        unsigned long long s0 = 0, s1 = 0, s2 = 0;
        unsigned char head2[16], pat[16];
        CHECK(host_crc(sA, "emmc-000.bin", &c0, &s0)
              && host_crc(sA, "emmc-001.bin", &c1, &s1)
              && host_crc(sA, "emmc-002.bin", &c2, &s2), "cap32: parts readable for the base lock");
        CHECK(c0 != c1 && c1 != c2 && c0 != c2, "cap32: DISTINCT per-part CRCs (no LBA-0 clones)");
        CHECK(s0 == 8388608ull && s1 == 8388608ull && s2 == 4194304ull, "cap32: part sizes 8/8/4 MiB");
        cap_pat(pat, 0, 16, CAP32_SRC_EMMC);
        (void)host_head(sA, "emmc-000.bin", head2, 16);
        CHECK(memcmp(head2, pat, 16) == 0, "cap32: part0 content = device bytes [0..)");
        cap_pat(pat, 0x800000ull, 16, CAP32_SRC_EMMC);
        (void)host_head(sA, "emmc-001.bin", head2, 16);
        CHECK(memcmp(head2, pat, 16) == 0, "cap32: part1 content = device bytes [8 MiB..)");
    }
    { lstrcpynA(fin, sA, (int)sizeof(fin)); catA(fin, (int)sizeof(fin), "\\capture.txt"); }
    CHECK(cap_read_file(fin, catbuf, (int)sizeof(catbuf), &cn)
          && memcmp(catbuf, "SENSUS-CAPTURE-1 ihu-3.2\r\n", 26) == 0, "cap32: emitted catalog header");
    CHECK(strstr(catbuf, " 8388608 nor-full.bin\r\n") != NULL
          && strstr(catbuf, " 4194304 emmc-002.bin\r\n") != NULL, "cap32: catalog has NOR + 4 MiB short tail");
    CHECK(cn >= 11 && memcmp(catbuf + cn - 11, " emmc.txt\r\n", 11) == 0, "cap32: emmc.txt is LAST record (D9)");
    CHECK(strstr(catbuf, "capture.txt") == NULL, "cap32: catalog does not list itself");
    /* RA session-progress lock: monotonic, constant denominator, chunk-granular
     * enough, final = write pass + verify pass over 28 MiB of data (+sidecar). */
    CHECK(!g_fp_viol, "ui: capture progress monotonic (sess) + bounded (step)");
    CHECK(g_fp_calls > 100, "ui: capture progress is chunk-granular (100+ calls)");
    CHECK(g_fp_last_sess >= 56ll * 1048576ll
          && g_fp_last_sess <= 56ll * 1048576ll + 4096ll,
          "ui: session bytes final ~ 2x(NOR+eMMC) incl. verify");

    /* sidecar DEFAULT OFF: no emmc.txt; last record = last part */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.total_sectors = 40960;                      /* emit_sidecar stays 0 */
    CHECK(cap32_run(&g_job) == 1 && g_job.published == 4, "cap32: run OK with sidecar OFF (default)");
    w2u(g_job.session_dir, sA, (int)sizeof(sA));
    cap_count(sA, &files, &partials);
    CHECK(files == 5, "cap32: sidecar OFF -> 5 files (no emmc.txt)");
    { lstrcpynA(fin, sA, (int)sizeof(fin)); catA(fin, (int)sizeof(fin), "\\capture.txt"); }
    CHECK(cap_read_file(fin, catbuf, (int)sizeof(catbuf), &cn)
          && cn >= 15 && memcmp(catbuf + cn - 15, " emmc-002.bin\r\n", 15) == 0,
          "cap32: sidecar OFF -> catalog ends at last part");

    /* RC sess_extra lock: the caller's post-run lane bytes join the session
     * denominator (constant across the run, final lands on 2x data + extra).
     * This is how the tail leg keeps the bar honest after cap32 completes. */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.total_sectors = 40960;
    g_job.sess_extra    = 1ull << 20;                 /* pretend 1 MiB lane */
    CHECK(cap32_run(&g_job) == 1, "cap32: run OK with sess_extra set");
    CHECK(!g_fp_viol && g_fp_sess_total0 == 56ull * 1048576ull + (1ull << 20),
          "ui: sess_extra on session denominator, constant for the run");
    CHECK(g_fp_last_sess >= 56ll * 1048576ll
          && g_fp_last_sess <= 56ll * 1048576ll + 4096ll,
          "ui: cap32 leg ends at 2x data - extra stays for the post-lane (bar honest)");

    /* abort-first: reader dies mid-NOR -> run fails, NO marker, temp removed */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.emit_sidecar = 1;
    g_rd_fault_src = (unsigned)CAP32_SRC_NOR;
    g_rd_fault_after = 3;                             /* 3rd reader call fails */
    CHECK(cap32_run(&g_job) == 0 && g_job.err[0] != 0, "cap32: reader fault aborts run (D8)");
    w2u(g_job.session_dir, sA, (int)sizeof(sA));
    cap_count(sA, &files, &partials);
    CHECK(files == 0 && partials == 0, "cap32: aborted run leaves no marker/no temp");

    /* abort-first: volume vanishes before 2nd file (NOR published, parts NOT) */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.total_sectors = 40960;
    g_job.emit_sidecar = 1;
    g_vol_kill_after = 1;                             /* pre-flight ok, before-NOR check fails */
    CHECK(cap32_run(&g_job) == 0 && g_job.published == 0, "cap32: volume loss aborts run");
    w2u(g_job.session_dir, sA, (int)sizeof(sA));
    cap_count(sA, &files, &partials);
    CHECK(files == 0 && partials == 0, "cap32: volume-loss session visibly incomplete (no capture.txt)");

    /* cancelled before start -> NO session dir at all */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_cancel_after = 0;
    CHECK(cap32_run(&g_job) == 0 && g_job.session_dir[0] == 0, "cap32: cancel before start = no session dir");

    /* NOR-only subset */
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.targets = CAP32_T_NOR;
    CHECK(cap32_run(&g_job) == 1, "cap32: NOR-only run");
    w2u(g_job.session_dir, sA, (int)sizeof(sA));
    cap_count(sA, &files, &partials);
    CHECK(files == 2, "cap32: NOR-only = nor-full.bin + capture.txt");

    /* guard matrix */
    cap_prep(rA, &g_job);
    g_job.targets = CAP32_T_NOR; g_job.emit_sidecar = 1;
    CHECK(cap32_run(&g_job) == 0, "cap32: sidecar-without-eMMC refused");
    cap_prep(rA, &g_job);
    g_job.total_sectors = 0;
    CHECK(cap32_run(&g_job) == 0 && strstr(g_job.err, "geometry") != NULL, "cap32: zero geometry refused");
    cap_prep(rA, &g_job);
    g_job.vol_ok = NULL; g_job.vol_id = NULL;
    CHECK(cap32_run(&g_job) == 0 && strstr(g_job.err, "identity") != NULL, "cap32: volume identity mandatory");
    /* NOR size discipline (2026-12-27): nor-full.bin is DEVICE-sized. 3.0's
     * 8 MiB constant silently truncated 3.2 DRF1 (12,582,912 B, keys above
     * the 8 MiB line). Locks: unset size refused; 3.2 size reaches both the
     * catalog record and the published file. */
    cap_prep(rA, &g_job);
    g_job.targets = CAP32_T_NOR; g_job.nor_bytes = 0;
    CHECK(cap32_run(&g_job) == 0 && strstr(g_job.err, "nor_bytes") != NULL,
          "cap32: T_NOR without device size refused");
    cap_del_tree(rA); CreateDirectoryA(rA, NULL);
    cap_prep(rA, &g_job);
    g_job.targets = CAP32_T_NOR; g_job.nor_bytes = CAP32_NOR_BYTES_32;
    CHECK(cap32_run(&g_job) == 1, "cap32: 3.2 device-sized NOR run");
    w2u(g_job.session_dir, sA, (int)sizeof(sA));
    {   char fp[3 * MAX_PATH];
        WIN32_FILE_ATTRIBUTE_DATA fa;
        lstrcpynA(fp, sA, (int)sizeof(fp));
        catA(fp, (int)sizeof(fp), "\\nor-full.bin");
        CHECK(GetFileAttributesExA(fp, GetFileExInfoStandard, &fa) &&
              fa.nFileSizeLow == 12582912u && fa.nFileSizeHigh == 0,
              "cap32: published nor-full.bin = 12,582,912 B (not 3.0's 8 MiB)");
        lstrcpynA(fp, sA, (int)sizeof(fp));
        catA(fp, (int)sizeof(fp), "\\capture.txt");
        {   HANDLE hc = CreateFileA(fp, GENERIC_READ, FILE_SHARE_READ, NULL,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            char catbuf[256]; DWORD rd = 0;
            if (hc != INVALID_HANDLE_VALUE) {
                ReadFile(hc, catbuf, (DWORD)sizeof(catbuf) - 1, &rd, NULL);
                CloseHandle(hc);
            }
            catbuf[rd] = 0;
            CHECK(rd > 0 && strstr(catbuf, " 12582912 nor-full.bin") != NULL,
                  "cap32: catalog record size = 12582912 (truncation-class guard)");
        }
    }
    cap_del_tree(rA);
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
    test_ui_model();
    test_cap32_names();
    test_cap32_planner();
    test_cap32_catalog();
    test_cap32_sidecar();
    test_cap32_session();
    test_cap32_pub();
    test_cap32_run();
    printf(g_fail ? "\n%d FAILURES\n" : "\nALL PASS\n", g_fail);
    return g_fail ? 1 : 0;
}
