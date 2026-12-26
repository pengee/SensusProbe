/* exporter.c - spec 5: verified copy to stick.
 * 256 KiB chunks with on-the-fly CRC32, .partial -> publish rename, post-copy
 * reopen + CRC compare vs manifest, volume re-check per file (Export.h semantics,
 * design clone of sensus-capture's MIT pipeline). */
#include "sp.h"
#include <stdlib.h>
#include <string.h>

#define CHUNK (256 * 1024)

static int copy_verified(const char *src_dir, const WCHAR *dst_root,
                         const ReportFile *rf)
{
    char apath[3 * MAX_PATH];
    WCHAR wsrc[3 * MAX_PATH], wdst[2 * MAX_PATH], wtmp[2 * MAX_PATH];
    BYTE *buf;
    HANDLE hs, hd;
    unsigned long crc = 0;
    DWORD rd, wr;
    int ok = 0;

    lstrcpynA(apath, src_dir, 3 * MAX_PATH);
    lstrcpynA(apath + strlen(src_dir), rf->name, (int)(sizeof(apath) - strlen(src_dir)));
    MultiByteToWideChar(CP_UTF8, 0, apath, -1, wsrc, (int)(sizeof(wsrc) / sizeof(WCHAR)));

    lstrcpynW(wdst, dst_root, 2 * MAX_PATH);
    {
        WCHAR wname[128];
        MultiByteToWideChar(CP_UTF8, 0, rf->name, -1, wname, 128);
        wcatW(wdst, 2 * MAX_PATH, L"\\");
        wcatW(wdst, 2 * MAX_PATH, wname);
    }
    lstrcpynW(wtmp, wdst, 2 * MAX_PATH);
    wcatW(wtmp, 2 * MAX_PATH, L".partial");

    buf = (BYTE *)malloc(CHUNK);
    if (!buf) return 0;

    hs = CreateFileW(wsrc, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hs == INVALID_HANDLE_VALUE) { free(buf); return 0; }
    hd = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd == INVALID_HANDLE_VALUE) { CloseHandle(hs); free(buf); return 0; }

    while (ReadFile(hs, buf, CHUNK, &rd, NULL) && rd) {
        if (!WriteFile(hd, buf, rd, &wr, NULL) || wr != rd) break;
        crc = crc32_update(crc, buf, rd);
    }
    FlushFileBuffers(hd);
    CloseHandle(hd);
    CloseHandle(hs);

    /* publish */
    if (crc != rf->crc32) goto done;
    DeleteFileW(wdst);
    if (!MoveFileW(wtmp, wdst)) goto done;

    /* re-verify from media */
    hd = CreateFileW(wdst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd == INVALID_HANDLE_VALUE) goto done;
    crc = 0;
    while (ReadFile(hd, buf, CHUNK, &rd, NULL) && rd)
        crc = crc32_update(crc, buf, rd);
    CloseHandle(hd);
    ok = (crc == rf->crc32);

done:
    if (!ok) DeleteFileW(wtmp);
    free(buf);
    return ok;
}

int export_to_usb(void)
{
    WCHAR dst[2 * MAX_PATH];
    char dsta[2 * MAX_PATH];
    Buf m;
    int i, ok_count = 0, total_bytes = 0;
    SYSTEMTIME st;
    HANDLE h;
    WCHAR wpath[2 * MAX_PATH];

    if (g_usb_selftest_ok != 1) {
        if (g_usb_selftest_ok == 0)
            ui_result("No writable USB stick (self-test failed or none present)");
        else
            ui_result("Multiple writable sticks - leave only one for autosave");
        return 0;
    }

    GetSystemTime(&st);
    lstrcpynW(dst, g_usb_root[0], 2 * MAX_PATH);
    wcatW(dst, 2 * MAX_PATH, L"\\sensusprobe-");
    {
        WCHAR wts[24];
        char ts[24];
        fmt_utc_w(&st, ts, (int)sizeof(ts));
        /* use compact form yyyymmdd-hhmmss */
        wts[0] = (WCHAR)ts[0]; wts[1] = (WCHAR)ts[1]; wts[2] = (WCHAR)ts[2]; wts[3] = (WCHAR)ts[3];
        wts[4] = (WCHAR)ts[5]; wts[5] = (WCHAR)ts[6]; wts[6] = (WCHAR)ts[8]; wts[7] = (WCHAR)ts[9];
        wts[8] = L'-';
        wts[9] = (WCHAR)ts[11]; wts[10] = (WCHAR)ts[12];
        wts[11] = (WCHAR)ts[14]; wts[12] = (WCHAR)ts[15];
        wts[13] = (WCHAR)ts[17]; wts[14] = (WCHAR)ts[18];
        wts[15] = 0;
        wcatW(dst, 2 * MAX_PATH, wts);
    }
    if (!CreateDirectoryW(dst, NULL)) {
        DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) {
            char msg[96];
            lstrcpynA(msg, "mkdir on stick failed err=", (int)sizeof(msg));
            { char num[12]; u32s(e, num); lstrcpynA(msg + strlen(msg), num, (int)(sizeof(msg) - strlen(msg))); }
            ui_result(msg);
            return 0;
        }
    }

    /* manifest.json first-listed-last: build and write into report dir */
    buf_init(&m);
    buf_s(&m, "{\"schema\":1,\"files\":[");
    for (i = 0; i < g_file_count; i++) {
        if (i) buf_c(&m, ',');
        buf_s(&m, "{\"name\":\"");
        buf_esc(&m, g_files[i].name);
        buf_s(&m, "\",\"bytes\":");
        buf_u(&m, g_files[i].bytes);
        buf_s(&m, ",\"crc32\":\"");
        buf_x(&m, g_files[i].crc32);
        buf_c(&m, '"');   /* QD bug: bare 0x... was invalid JSON */
        buf_c(&m, '}');
        total_bytes += (int)g_files[i].bytes;
    }
    buf_s(&m, "]}\n");
    if (m.p)
        rep_add_file(g_report_dir, "manifest.json", m.p, (unsigned long)m.len);
    buf_free(&m);

    /* copy every registered file */
    for (i = 0; i < g_file_count; i++) {
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) return 0;
        /* volume liveness re-check */
        if (GetFileAttributesW(g_usb_root[0]) == INVALID_FILE_ATTRIBUTES) {
            ui_result("USB stick vanished mid-export");
            return 0;
        }
        if (copy_verified(g_report_dir, dst, &g_files[i]))
            ok_count++;
        ui_status("Copying to USB...");
    }

    /* done marker */
    {
        WCHAR wdone[2 * MAX_PATH];
        BYTE done[128];
        DWORD wr2;
        Buf b;
        buf_init(&b);
        buf_s(&b, "SensusProbe export done files=");
        buf_i(&b, ok_count);
        buf_s(&b, " of ");
        buf_i(&b, g_file_count);
        buf_s(&b, " bytes=");
        buf_i(&b, total_bytes);
        buf_s(&b, " utc=");
        buf_utc(&b, &st);
        buf_s(&b, "\r\n");
        lstrcpynW(wdone, dst, 2 * MAX_PATH);
        wcatW(wdone, 2 * MAX_PATH, L"\\DONE.txt");
        h = CreateFileW(wdone, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            WriteFile(h, b.p, (DWORD)b.len, &wr2, NULL);
            FlushFileBuffers(h);
            CloseHandle(h);
        }
        buf_free(&b);
    }

    w2u(dst, dsta, (int)sizeof(dsta));
    {
        char msg[2 * MAX_PATH + 64];
        lstrcpynA(msg, "Exported ", (int)sizeof(msg));
        lstrcpynA(msg + strlen(msg), dsta, (int)(sizeof(msg) - strlen(msg)));
        lstrcpynA(msg + strlen(msg), " (", (int)(sizeof(msg) - strlen(msg)));
        { char num[12];
          u32s((unsigned)ok_count, num); lstrcpynA(msg + strlen(msg), num, (int)(sizeof(msg) - strlen(msg)));
          lstrcpynA(msg + strlen(msg), "/", (int)(sizeof(msg) - strlen(msg)));
          u32s((unsigned)g_file_count, num); lstrcpynA(msg + strlen(msg), num, (int)(sizeof(msg) - strlen(msg))); }
        lstrcpynA(msg + strlen(msg), " verified)", (int)(sizeof(msg) - strlen(msg)));
        ui_result(msg);
    }
    (void)wpath;
    return ok_count == g_file_count && g_file_count > 0;
}
