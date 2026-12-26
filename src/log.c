/* log.c - always-on dual log: \Temp\SensusProbe.log + first USB stick found
 * (SDK-sample precedent: run reconstructable from log alone, spec 6). */
#include "sp.h"
#include <string.h>

static HANDLE g_hlog_car = INVALID_HANDLE_VALUE;
static HANDLE g_hlog_usb = INVALID_HANDLE_VALUE;

static void write_line(HANDLE h, const char *s)
{
    DWORD wr;
    Buf b;
    if (h == INVALID_HANDLE_VALUE) return;
    buf_init(&b);
    buf_s(&b, "[");
    buf_u(&b, GetTickCount());
    buf_s(&b, "] ");
    buf_s(&b, s);
    buf_s(&b, "\r\n");
    if (b.p) {
        WriteFile(h, b.p, (DWORD)b.len, &wr, NULL);
        FlushFileBuffers(h);
    }
    buf_free(&b);
}

void log_open(const WCHAR *exe_path)
{
    WCHAR path[MAX_PATH];
    int i;
    (void)exe_path;

    lstrcpynW(path, L"\\Temp\\SensusProbe.log", MAX_PATH);
    g_hlog_car = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                             OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_hlog_car != INVALID_HANDLE_VALUE)
        SetFilePointer(g_hlog_car, 0, NULL, FILE_END);

    /* stick log: \UH10 proven on the M0 unit; scan UH0..UH31 otherwise */
    for (i = 0; i < 32; i++) {
        WCHAR root[8], full[64];
        int n = 0;
        root[n++] = L'\\'; root[n++] = L'U'; root[n++] = L'H';
        if (i >= 10) root[n++] = (WCHAR)(L'0' + i / 10);
        root[n++] = (WCHAR)(L'0' + i % 10);
        root[n] = 0;
        if (GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES) continue;
        lstrcpynW(full, root, 64);
        wcatW(full, 64, L"\\SensusProbe-run.txt");
        /* append, don't truncate: a relaunch after a failure must not destroy
         * the evidence of the previous run (review H3); session marker separates */
        g_hlog_usb = CreateFileW(full, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                 OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (g_hlog_usb != INVALID_HANDLE_VALUE) {
            SetFilePointer(g_hlog_usb, 0, NULL, FILE_END);
            break;
        }
    }

    log_msg("=== SensusProbe log open ===");
}

void log_msg(const char *s)
{
    char sv[384];   /* QP: sanitize control chars - a value with an embedded
                     * newline must not forge a timestamped log line (field
                     * QO: rd value echoed "GRAB_IDS=1" as a bare line) */
    int i;
    lstrcpynA(sv, s ? s : "", (int)sizeof(sv));
    for (i = 0; sv[i]; i++)
        if ((unsigned char)sv[i] < 0x20 || sv[i] == 0x7F) sv[i] = '.';
    write_line(g_hlog_car, sv);
    write_line(g_hlog_usb, sv);
}

void log_close(void)
{
    log_msg("=== log close ===");
    if (g_hlog_car != INVALID_HANDLE_VALUE) CloseHandle(g_hlog_car);
    if (g_hlog_usb != INVALID_HANDLE_VALUE) CloseHandle(g_hlog_usb);
    g_hlog_car = g_hlog_usb = INVALID_HANDLE_VALUE;
}
