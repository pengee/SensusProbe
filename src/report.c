/* report.c - inventory.txt + strict inventory.json writer + file/blob registry.
 * One model rendered two ways (spec 5): sections are flat objects, insertion-ordered. */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

static Buf g_txt, g_json;
static const char *g_sec = NULL;
static int g_sec_open = 0;
static int g_note_i = 0;

ReportFile g_files[64];
int g_file_count = 0;

void rep_begin_run(const char *sw_version, const char *run_id)
{
    SYSTEMTIME st;
    buf_init(&g_txt);
    buf_init(&g_json);
    GetSystemTime(&st);
    buf_s(&g_json, "{\"schema\":1,\"app\":\"SensusProbe\",\"app_version\":");
    buf_i(&g_json, SPROBE_APP_VERSION);
    buf_s(&g_json, ",\"vbf_sw_version\":\""); buf_esc(&g_json, sw_version);
    buf_s(&g_json, "\",\"device_rtc\":\"");    buf_utc(&g_json, &st);
    buf_s(&g_json, "\",\"device_tick\":");     buf_u(&g_json, GetTickCount());
    buf_s(&g_json, ",\"run_id\":\"");          buf_esc(&g_json, run_id);
    buf_s(&g_json, "\",\"sections\":{");

    buf_s(&g_txt, "SensusProbe inventory\nschema: 1\napp_version: ");
    buf_i(&g_txt, SPROBE_APP_VERSION);
    buf_s(&g_txt, "\nvbf_sw_version: "); buf_s(&g_txt, sw_version);
    buf_s(&g_txt, "\ndevice_rtc: ");     buf_utc(&g_txt, &st);
    buf_s(&g_txt, "\ndevice_tick: ");    buf_u(&g_txt, GetTickCount());
    buf_s(&g_txt, "\nrun_id: ");         buf_s(&g_txt, run_id);
    buf_s(&g_txt, "\n\n");
}

static void close_section(void)
{
    if (!g_sec_open) return;
    /* trim trailing comma in json */
    if (g_json.len && g_json.p[g_json.len - 1] == ',') g_json.p[--g_json.len] = 0;
    buf_s(&g_json, "},");
    buf_c(&g_txt, '\n');
    g_sec_open = 0;
}

/* ---- live shadow (QK): mirror report lines into the dual log as they happen.
 * A kernel-side reboot loses the in-memory report entirely (QI proved it);
 * log_msg writes+flushes to the stick log per line, so shadowed sections
 * survive any crash that comes after them. Used only around risky steps. ---- */
static int g_shadow = 0;
void rep_shadow(int on) { g_shadow = on; }

static void shv(const char *key, const char *val)
{
    char line[440];
    if (!g_shadow) return;
    lstrcpynA(line, "shadow: ", (int)sizeof(line));
    if (g_sec) {
        int l = (int)strlen(line);
        int i = 0;
        while (g_sec[i] && l < 79) line[l++] = g_sec[i++];
        line[l++] = '.'; line[l] = 0;
    }
    lstrcpynA(line + strlen(line), key, (int)sizeof(line) - (int)strlen(line));
    lstrcpynA(line + strlen(line), ": ", (int)sizeof(line) - (int)strlen(line));
    lstrcpynA(line + strlen(line), val ? val : "", (int)sizeof(line) - (int)strlen(line));
    log_msg(line);
}

/* numeric formatters for shadow value strings */
static void shi(int v, char *b)
{
    if (v < 0) { b[0] = '-'; u32s((unsigned)(-(long)v), b + 1); }
    else u32s((unsigned)v, b);
}
static void shx(unsigned v, char *b)
{
    Buf t; buf_init(&t); buf_x(&t, v);
    lstrcpynA(b, t.p ? t.p : "", 16);
    buf_free(&t);
}
static void shl(LONGLONG v, char *b)
{
    Buf t; buf_init(&t); buf_ll(&t, v);
    lstrcpynA(b, t.p ? t.p : "", 24);
    buf_free(&t);
}

void rep_section(const char *name)
{
    close_section();
    g_sec = name;
    buf_s(&g_json, "\""); buf_esc(&g_json, name); buf_s(&g_json, "\":{");
    buf_s(&g_txt, "["); buf_s(&g_txt, name); buf_s(&g_txt, "]\n");
    g_sec_open = 1;
    g_note_i = 0;
    if (g_shadow) log_msg("shadow: --- section ---");
}

void rep_end(void)
{
    close_section();
    if (g_json.len && g_json.p[g_json.len - 1] == ',') g_json.p[--g_json.len] = 0;
    buf_s(&g_json, "}}\n");
}

static void kv_head(const char *key)
{
    if (!g_sec_open) rep_section("misc");
    buf_s(&g_json, "\""); buf_esc(&g_json, key); buf_s(&g_json, "\":");
    buf_s(&g_txt, "  "); buf_s(&g_txt, key); buf_s(&g_txt, ": ");
}

void rep_s(const char *key, const char *val)
{
    char sv[2208];  /* QP: control chars in a value must not forge report
                     * lines (field QO/QN: swallowed cfg text appeared as a
                     * second "GRAB_IDS=1" line via rd_target).
                     * QP rev3 review: scratch must not move the length
                     * threshold - gl/egl_extensions come from 2048-byte
                     * buffers and cross-run diffs must see full values;
                     * any real overflow is now MARKED, never silent. */
    int i, n;
    const char *v;
    lstrcpynA(sv, val ? val : "", (int)sizeof(sv));
    n = (int)strlen(sv);
    if (n == (int)sizeof(sv) - 1) {   /* lstrcpyn truncates silently */
        sv[n - 4] = '<'; sv[n - 3] = 'T'; sv[n - 2] = '>'; sv[n - 1] = 0;
    }
    for (i = 0; sv[i]; i++)
        if ((unsigned char)sv[i] < 0x20 || sv[i] == 0x7F) sv[i] = '.';
    v = sv;
    kv_head(key);
    buf_c(&g_json, '"'); buf_esc(&g_json, v); buf_s(&g_json, "\",");
    buf_s(&g_txt, v); buf_c(&g_txt, '\n');
    if (g_shadow) shv(key, v);
}

void rep_w(const char *key, const WCHAR *val)
{
    char u[768];
    w2u(val ? val : L"", u, (int)sizeof(u));
    rep_s(key, u);
}

void rep_i(const char *key, int v)
{
    char vb[16];
    kv_head(key);
    buf_i(&g_json, v); buf_c(&g_json, ',');
    buf_i(&g_txt, v); buf_c(&g_txt, '\n');
    if (g_shadow) { shi(v, vb); shv(key, vb); }
}

void rep_hex(const char *key, unsigned v)
{
    char vb[16];
    /* TXT: 0x convention. JSON: hex literals are INVALID numbers (QD field bug:
     * inventory.json unparseable from the first 0x value) -> quoted hex string. */
    kv_head(key);
    buf_c(&g_json, '"'); buf_x(&g_json, v); buf_s(&g_json, "\",");
    buf_x(&g_txt, v); buf_c(&g_txt, '\n');
    if (g_shadow) { shx(v, vb); shv(key, vb); }
}

void rep_ll(const char *key, LONGLONG v)
{
    char vb[24];
    kv_head(key);
    buf_ll(&g_json, v); buf_c(&g_json, ',');
    buf_ll(&g_txt, v); buf_c(&g_txt, '\n');
    if (g_shadow) { shl(v, vb); shv(key, vb); }
}

void rep_ok(const char *key, int v) { rep_s(key, v ? "ok" : "fail"); }

void rep_err(const char *key, DWORD err)
{
    char kbuf[128];
    lstrcpynA(kbuf, key, 100);
    lstrcpynA(kbuf + strlen(kbuf), "_error", (int)(sizeof(kbuf) - strlen(kbuf)));
    rep_hex(kbuf, err);
}

void rep_note(const char *text)
{
    char key[24];
    int n = g_note_i++;
    int i = 0;
    const char *p = "note";
    key[i++] = 'n'; key[i++] = 'o'; key[i++] = 't'; key[i++] = 'e';
    (void)p;
    if (n >= 10) key[i++] = (char)('0' + n / 10);
    key[i++] = (char)('0' + n % 10);
    key[i] = 0;
    kv_head(key);
    buf_c(&g_json, '"'); buf_esc(&g_json, text ? text : ""); buf_s(&g_json, "\",");
    buf_s(&g_txt, "  "); buf_s(&g_txt, text ? text : ""); buf_c(&g_txt, '\n');
    if (g_shadow) shv(key, text);
}

static int write_whole_file(const WCHAR *wpath, const char *data, size_t len)
{
    HANDLE h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, (DWORD)len, &wr, NULL) && (wr == (DWORD)len);
    FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}

static void register_file(const char *name, size_t bytes, unsigned long crc)
{
    if (g_file_count >= (int)(sizeof(g_files) / sizeof(g_files[0]))) return;
    lstrcpynA(g_files[g_file_count].name, name, sizeof(g_files[g_file_count].name));
    g_files[g_file_count].bytes = (unsigned long)bytes;
    g_files[g_file_count].crc32 = crc;
    g_file_count++;
}

int rep_add_file(const char *dir, const char *name, const void *data, unsigned long len)
{
    WCHAR wpath[MAX_PATH * 2];
    char path[MAX_PATH * 2];
    if (g_file_count >= (int)(sizeof(g_files) / sizeof(g_files[0]))) return 0;
    lstrcpynA(path, dir, MAX_PATH);
    lstrcpynA(path + strlen(dir), name, (int)(sizeof(path) - strlen(dir)));
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, (int)(sizeof(wpath) / sizeof(WCHAR)));
    if (!write_whole_file(wpath, (const char *)data, len)) return 0;
    register_file(name, len, crc32_update(0, data, len));
    return 1;
}

int rep_finish_files(const char *dir)
{
    char path[MAX_PATH * 2];
    WCHAR wpath[MAX_PATH * 2];
    int ok = 1;

    rep_end();
    if (g_txt.oom || g_json.oom) { /* still write what we have */ }

    lstrcpynA(path, dir, MAX_PATH);
    lstrcpynA(path + strlen(dir), "inventory.txt", (int)(sizeof(path) - strlen(dir)));
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, (int)(sizeof(wpath) / sizeof(WCHAR)));
    if (g_txt.p && write_whole_file(wpath, g_txt.p, g_txt.len))
        register_file("inventory.txt", g_txt.len, crc32_update(0, g_txt.p, g_txt.len));
    else
        ok = 0;

    lstrcpynA(path, dir, MAX_PATH);
    lstrcpynA(path + strlen(dir), "inventory.json", (int)(sizeof(path) - strlen(dir)));
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, (int)(sizeof(wpath) / sizeof(WCHAR)));
    if (g_json.p && write_whole_file(wpath, g_json.p, g_json.len))
        register_file("inventory.json", g_json.len, crc32_update(0, g_json.p, g_json.len));
    else
        ok = 0;

    return ok;
}
