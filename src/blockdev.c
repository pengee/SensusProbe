/* blockdev.c - spec 4.2: block-device enumeration, geometry, identity, header blobs.
 * Primary read path: ReadFile at sector-aligned offsets (evidenced: CaptureWorker).
 * Fallback path: vendor DSK_IOControl 0x226404 {lba,count}, 512B, <=128/req
 * (constants from SensusCapture-RE/ANALYSIS.md). Everything recorded, nothing assumed. */
#include "sp.h"
#include <stdlib.h>
#include <string.h>
#include <devmgmt.h>

#define IOCTL_DISK_GET_DRIVE_GEOMETRY    0x00074000 /* CTL_CODE(FILE_DEVICE_DISK,0x00,BUF,RD) */
#define IOCTL_DISK_GET_STORAGEID         0x00070004 /* CTL_CODE(FILE_DEVICE_DISK,0x01,BUF,ANY) */
#define IOCTL_DISK_GET_PARTITION_INFO    0x00074004 /* CTL_CODE(FILE_DEVICE_DISK,0x01,BUF,RD) */
#define IOCTL_DISK_GET_LENGTH_INFO       0x0007005C /* CTL_CODE(FILE_DEVICE_DISK,0x17,BUF,ANY) */
#define IOCTL_DISK_GET_GEOMETRY_EX       0x000740A0 /* CTL_CODE(FILE_DEVICE_DISK,0x28,BUF,RD) */
#define IOCTL_VENDOR_SECTOR_READ         0x226404   /* {lba,count} via DSK_IOControl */

typedef struct {
    LARGE_INTEGER Cylinders;
    DWORD TracksPerCylinder;
    DWORD SectorsPerTrack;
    DWORD BytesPerSector;
} MY_DISK_GEOMETRY;

typedef struct { DWORD lba; DWORD count; } VENDOR_READ_REQ;

static DWORD rd32(const unsigned char *p)
{ return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24); }
static WORD rd16(const unsigned char *p)
{ return (WORD)((WORD)p[0] | ((WORD)p[1] << 8)); }
static LONGLONG rd64(const unsigned char *p)
{ return (LONGLONG)((ULONGLONG)rd32(p) | ((ULONGLONG)rd32(p + 4) << 32)); }

/* u32 -> decimal string (CE C89, no printf) */
static void u32str(unsigned v, char *out)
{
    char rev[12];
    int ri = 0, oi = 0;
    if (!v) rev[ri++] = '0';
    while (v) { rev[ri++] = (char)('0' + v % 10); v /= 10; }
    while (ri) out[oi++] = rev[--ri];
    out[oi] = 0;
}

/* ------------------------------------------------------------------ */
/* read chain                                                          */
/* ------------------------------------------------------------------ */

/* Read 'count' sectors of 'bps' bytes starting at 'lba'. Returns method used:
 * 1 = ReadFile, 2 = vendor ioctl (512B only), 0 = failed (*err set). */
static int read_sectors(HANDLE h, LONGLONG lba, DWORD count, DWORD bps,
                        unsigned char *out, DWORD *err)
{
    LONGLONG off = lba * (LONGLONG)bps;
    DWORD high = (DWORD)(off >> 32), low = (DWORD)(off & 0xFFFFFFFF);
    DWORD done = 0, got = 0;
    BOOL seek_ok;

    SetLastError(0);
    seek_ok = (SetFilePointer(h, low, (PLONG)&high, FILE_BEGIN) != 0xFFFFFFFF
               || GetLastError() == NO_ERROR);
    if (seek_ok) {
        while (done < count * bps) {
            if (!ReadFile(h, out + done, count * bps - done, &got, NULL) || got == 0) break;
            done += got;
        }
        if (done == count * bps) { *err = 0; return 1; }
    }
    *err = GetLastError();

    if (bps == 512) {
        /* vendor path: <=128 sectors per request (3.0 validator rule) */
        DWORD left = count, pos = 0;
        BOOL all = TRUE;
        while (left) {
            VENDOR_READ_REQ rq;
            DWORD chunk = left > 128 ? 128 : left, ret = 0;
            rq.lba = (DWORD)(lba + (LONGLONG)(pos / 512));
            rq.count = chunk;
            if (!DeviceIoControl(h, IOCTL_VENDOR_SECTOR_READ, &rq, sizeof(rq),
                                 out + pos, chunk * 512, &ret, NULL) || ret != chunk * 512) {
                all = FALSE;
                *err = GetLastError();
                break;
            }
            pos += chunk * 512;
            left -= chunk;
        }
        if (all) { *err = 0; return 2; }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* identity/ioctl battery (shared with flash.c via probe_block_handle) */
/* ------------------------------------------------------------------ */

void probe_block_handle(HANDLE h, const char *tag)
{
    BYTE buf[256];
    DWORD got = 0;
    PFN_GET_DEVINFO_FILE pGet = (PFN_GET_DEVINFO_FILE)api("GetDeviceInformationByFileHandle");

    (void)tag;

    /* raw responses are the finding; parse only what is safe */
    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, buf, sizeof(buf), &got, NULL)) {
        if (got >= sizeof(MY_DISK_GEOMETRY)) {
            MY_DISK_GEOMETRY g;
            memcpy(&g, buf, sizeof(g));
            rep_ll("geom_cylinders", g.Cylinders.QuadPart);
            rep_ll("geom_tracks_per_cyl", g.TracksPerCylinder);
            rep_ll("geom_sectors_per_track", g.SectorsPerTrack);
            rep_ll("geom_bytes_per_sector", g.BytesPerSector);
        }
        rep_hex("geom_raw_len", got);
        {
            Buf b; buf_init(&b);
            buf_s(&b, "geom_raw_hex=");
            buf_hex(&b, buf, got > 64 ? 64 : (int)got);
            if (b.p) rep_note(b.p);
            buf_free(&b);
        }
    } else {
        rep_err("ioctl_get_drive_geometry", GetLastError());
    }

    got = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, buf, sizeof(buf), &got, NULL)
        && got >= 8) {
        LONGLONG len;
        memcpy(&len, buf, 8);
        rep_ll("length_info_bytes", len);
    } else {
        rep_err("ioctl_get_length_info", GetLastError());
    }

    got = 0;
    memset(buf, 0, sizeof(buf));
    if (DeviceIoControl(h, IOCTL_DISK_GET_STORAGEID, NULL, 0, buf, sizeof(buf), &got, NULL)
        && got >= 4) {
        WCHAR namebuf[64];
        DWORD dt = rd32(buf);
        int i, cch = (int)((got - 4) / 2);
        if (cch > 63) cch = 63;
        for (i = 0; i < cch; i++) namebuf[i] = (WCHAR)rd16(buf + 4 + i * 2);
        namebuf[cch] = 0;
        rep_hex("storageid_devtype", dt);
        rep_w("storageid_name", namebuf);
    } else {
        rep_err("ioctl_get_storageid", GetLastError());
    }

    got = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_PARTITION_INFO, NULL, 0, buf, sizeof(buf), &got, NULL)) {
        Buf b; buf_init(&b);
        buf_s(&b, "partition_info_raw_hex=");
        buf_hex(&b, buf, got > 64 ? 64 : (int)got);
        if (b.p) rep_note(b.p);
        buf_free(&b);
    } else {
        rep_err("ioctl_get_partition_info", GetLastError());
    }

    got = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_GEOMETRY_EX, NULL, 0, buf, sizeof(buf), &got, NULL)
        && got >= sizeof(MY_DISK_GEOMETRY) + 8) {
        LONGLONG dsz;
        memcpy(&dsz, buf + sizeof(MY_DISK_GEOMETRY), 8);
        rep_ll("geom_ex_disk_size", dsz);
    } else {
        rep_err("ioctl_get_geometry_ex", GetLastError());
    }

    if (pGet) {
        DEVMGR_DEVICE_INFORMATION di;
        memset(&di, 0, sizeof(di));
        di.dwSize = sizeof(di);
        SetLastError(0);
        if (pGet(h, &di)) {
            rep_w("devmgr_legacy_name", di.szLegacyName);
            rep_w("devmgr_device_key", di.szDeviceKey);   /* e.g. Drivers\BlockDevice\MMC1 */
            rep_w("devmgr_device_name", di.szDeviceName);
            rep_w("devmgr_bus_name", di.szBusName);
        } else {
            rep_err("devmgr_by_file_handle", GetLastError());
        }
    } else {
        rep_s("devmgr_by_file_handle", "api_absent");
    }
}

/* ------------------------------------------------------------------ */
/* GPT / MBR                                                           */
/* ------------------------------------------------------------------ */

static void fmt_guid(const unsigned char *g, char *out)
{
    static const char hx[] = "0123456789abcdef";
    int o = 0, j, i;
#define BYTES(b0, b1, rev)                                             \
    for (j = (rev); j >= 0; j--) {                                     \
        out[o] = hx[(g[(b0) + j] >> 4) & 0xF]; out[o + 1] = hx[g[(b0) + j] & 0xF]; o += 2; \
    }
    BYTES(0, 3, 3)      /* Data1 LE */
    out[o++] = '-';
    BYTES(4, 5, 1)      /* Data2 LE */
    out[o++] = '-';
    BYTES(6, 7, 1)      /* Data3 LE */
    out[o++] = '-';
    for (i = 8; i < 10; i++) { out[o] = hx[(g[i] >> 4) & 0xF]; out[o + 1] = hx[g[i] & 0xF]; o += 2; }
    out[o++] = '-';
    for (i = 10; i < 16; i++) { out[o] = hx[(g[i] >> 4) & 0xF]; out[o + 1] = hx[g[i] & 0xF]; o += 2; }
    out[o] = 0;
#undef BYTES
}

static void hex_byte_to(Buf *b, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    buf_c(b, hx[(v >> 4) & 0xF]);
    buf_c(b, hx[v & 0xF]);
}

static void parse_gpt(const unsigned char *hdr,
                      const unsigned char *array, DWORD array_bytes,
                      DWORD bps)
{
    LONGLONG my_lba, entry_lba, first_u, last_u;
    DWORD entry_count, entry_size, hdr_crc_stored, arr_crc_stored, hs;
    unsigned long hdr_crc_calc, arr_crc_calc;
    unsigned char zeroed[512];
    char guid[40];
    DWORD i;

    my_lba         = rd64(hdr + 0x18);
    first_u        = rd64(hdr + 0x28);
    last_u         = rd64(hdr + 0x30);
    fmt_guid(hdr + 0x38, guid);
    entry_lba      = rd64(hdr + 0x48);
    entry_count    = rd32(hdr + 0x50);
    entry_size     = rd32(hdr + 0x54);
    hdr_crc_stored = rd32(hdr + 0x10);
    arr_crc_stored = rd32(hdr + 0x58);

    rep_s("gpt_signature", "EFI PART");
    rep_ll("gpt_my_lba", my_lba);
    rep_ll("gpt_first_usable_lba", first_u);
    rep_ll("gpt_last_usable_lba", last_u);
    rep_s("gpt_disk_guid", guid);
    rep_ll("gpt_entry_lba", entry_lba);
    rep_i("gpt_entry_count", (int)entry_count);
    rep_i("gpt_entry_size", (int)entry_size);

    /* header CRC: over HeaderSize bytes with the CRC field zeroed */
    hs = rd32(hdr + 0x0C);
    if (hs == 0 || hs > 512) hs = 512;
    memset(zeroed, 0, sizeof(zeroed));
    memcpy(zeroed, hdr, hs);
    memset(zeroed + 0x10, 0, 4);
    hdr_crc_calc = crc32_update(0, zeroed, hs);
    rep_hex("gpt_header_crc32_stored", hdr_crc_stored);
    rep_hex("gpt_header_crc32_calc", hdr_crc_calc);
    rep_ok("gpt_header_crc_match", hdr_crc_calc == hdr_crc_stored);

    if (array && array_bytes) {
        DWORD used = entry_count * entry_size;
        if (used > array_bytes) used = array_bytes;
        arr_crc_calc = crc32_update(0, array, used);
        rep_hex("gpt_array_crc32_stored", arr_crc_stored);
        rep_hex("gpt_array_crc32_calc", arr_crc_calc);
        rep_ok("gpt_array_crc_match", arr_crc_calc == arr_crc_stored);

        for (i = 0; i < entry_count && i < 32; i++) {
            const unsigned char *e = array + (size_t)i * entry_size;
            LONGLONG lba0, lba1;
            if ((size_t)i * entry_size + 0x80 > array_bytes) break; /* name spans 0x38..0x80 */
            if (!rd32(e) && !rd32(e + 4) && !rd32(e + 8) && !rd32(e + 12)) continue;
            fmt_guid(e, guid);
            lba0 = rd64(e + 0x20);
            lba1 = rd64(e + 0x28);
            {
                Buf b;
                WCHAR nm[40];
                char u[160];
                int c;
                buf_init(&b);
                buf_s(&b, "gpt part ");
                buf_i(&b, (int)i);
                buf_s(&b, ": ");
                buf_s(&b, guid);
                buf_s(&b, " lba ");
                buf_ll(&b, lba0);
                buf_s(&b, "..");
                buf_ll(&b, lba1);
                buf_s(&b, " (");
                buf_ll(&b, (lba1 - lba0 + 1) * (LONGLONG)bps);
                buf_s(&b, " B)");
                for (c = 0; c < 36; c++) nm[c] = (WCHAR)rd16(e + 0x38 + c * 2);
                nm[36] = 0;
                w2u(nm, u, (int)sizeof(u));
                if (u[0]) { buf_s(&b, " name="); buf_s(&b, u); }
                if (b.p) rep_note(b.p);
                buf_free(&b);
            }
        }
    } else {
        rep_s("gpt_array", "not_in_blob");
    }
}

static void parse_mbr(const unsigned char *mbr, DWORD bps)
{
    int i, any = 0;
    rep_ok("mbr_signature", rd16(mbr + 0x1FE) == 0xAA55);
    for (i = 0; i < 4; i++) {
        const unsigned char *e = mbr + 0x1BE + i * 16;
        DWORD start = rd32(e + 8), cnt = rd32(e + 12);
        if (!e[4] && !start && !cnt) continue;
        any = 1;
        {
            Buf b;
            char num[12];
            buf_init(&b);
            buf_s(&b, "mbr part ");
            buf_i(&b, i);
            buf_s(&b, ": type=0x");
            hex_byte_to(&b, e[4]);
            buf_s(&b, " lba ");
            u32str(start, num); buf_s(&b, num);
            buf_s(&b, " sectors ");
            u32str(cnt, num); buf_s(&b, num);
            buf_s(&b, " (");
            buf_ll(&b, (LONGLONG)cnt * bps);
            buf_s(&b, " B)");
            if (b.p) rep_note(b.p);
            buf_free(&b);
        }
    }
    if (!any) rep_note("mbr: no partition entries");
}

/* ------------------------------------------------------------------ */
/* device scan                                                         */
/* ------------------------------------------------------------------ */

#define BLOB_CAP_BYTES (1024 * 1024)
#define MAX_SECTOR_BYTES 4096

static const DWORD kSpecialLbas[] = { 6, 16393, 34816, 11763712 }; /* 3.0 whitelist (E6) */

static void probe_device(const WCHAR *pfx, int index)
{
    WCHAR dev[8];
    char tag[24];
    int n = 0, li, mode;
    HANDLE h = INVALID_HANDLE_VALUE;
    int share_modes[] = { FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_SHARE_READ, 0 };
    const char *mode_name[] = { "share_rw", "share_read", "exclusive" };
    DWORD mode_err[3];
    DWORD bps = 0, err = 0;
    int geom_bps = 0;
    LONGLONG total = 0;
    unsigned char *blob = NULL;
    unsigned char *sector = NULL;

    for (li = 0; pfx[li]; li++) dev[n++] = pfx[li];
    if (index >= 10) dev[n++] = (WCHAR)(L'0' + index / 10);
    dev[n++] = (WCHAR)(L'0' + index % 10);
    dev[n++] = L':';
    dev[n] = 0;
    w2u(dev, tag, (int)sizeof(tag));

    rep_section(tag);

    for (mode = 0; mode < 3; mode++) {
        h = CreateFileW(dev, GENERIC_READ, share_modes[mode], NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
        mode_err[mode] = GetLastError();
        if (h != INVALID_HANDLE_VALUE) break;
    }
    if (h == INVALID_HANDLE_VALUE) {
        rep_s("open", "fail_all_modes");               /* Q1: absent vs held, spec 4.2 */
        rep_hex("err_share_rw", mode_err[0]);
        rep_hex("err_share_read", mode_err[1]);
        rep_hex("err_exclusive", mode_err[2]);
        return;
    }
    rep_s("open", mode_name[mode]);

    probe_block_handle(h, tag);

    /* bytes per sector strictly from geometry; unknown -> read-size ladder below
     * (QD field: geometry-less handles rejected the 512B assumption with 0x57) */
    {
        MY_DISK_GEOMETRY g;
        DWORD got = 0;
        memset(&g, 0, sizeof(g));
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &g, sizeof(g), &got, NULL)
            && g.BytesPerSector >= 512 && g.BytesPerSector <= MAX_SECTOR_BYTES)
            bps = g.BytesPerSector;
    }
    if (bps) geom_bps = 1;
    if (!bps) { rep_note("bytes_per_sector_unknown: trying read-size ladder"); bps = 512; }

    {
        BYTE lb[16];
        DWORD got = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, lb, sizeof(lb), &got, NULL)
            && got >= 8)
            memcpy(&total, lb, 8);
    }

    sector = (unsigned char *)malloc(MAX_SECTOR_BYTES);
    if (!sector) { rep_err("sector_alloc", 0); CloseHandle(h); return; }

    /* Read-size ladder (QD evidence: every geometry-less device answered 0x57 to a
     * 512B ReadFile while page_size reports 4096 - 4Kn media behind twcache.dll is
     * prime suspect). Try 512/1024/2048/4096; the size that works IS the sector size. */
    if (!geom_bps) {
        static const DWORD ladder[] = { 512, 1024, 2048, 4096 };
        int k;
        for (k = 0; k < (int)(sizeof(ladder) / sizeof(ladder[0])); k++) {
            if (read_sectors(h, 0, 1, ladder[k], sector, &err)) {
                if (ladder[k] != 512) {
                    rep_hex("readfile_ladder_ok_size", ladder[k]);
                    rep_note("512B read rejected, larger read ok: using it as sector size (4Kn media?)");
                }
                bps = ladder[k];
                break;
            }
        }
    }
    rep_hex("bps_used", bps);

    if (read_sectors(h, 0, 1, bps, sector, &err)) {
        DWORD blob_sectors = 34;
        rep_hex("sector0_crc32", crc32_update(0, sector, bps));
        rep_note("reference: 3.0 eMMC MBR crc32 = 0xdded244a (E6 compare)");
        parse_mbr(sector, bps);

        /* GPT header at LBA 1? */
        if (read_sectors(h, 1, 1, bps, sector, &err)
            && memcmp(sector, "EFI PART", 8) == 0) {
            LONGLONG entry_lba = rd64(sector + 0x48);
            DWORD entry_bytes = rd32(sector + 0x50) * rd32(sector + 0x54);
            LONGLONG need = entry_lba + (entry_bytes + bps - 1) / bps;
            rep_ok("gpt_present", 1);
            if (need > 34) {
                LONGLONG cap = BLOB_CAP_BYTES / bps;
                blob_sectors = (DWORD)(need > cap ? cap : need);
            }
        } else {
            rep_ok("gpt_present", 0);
        }

        /* header blob */
        {
            char name[96], num[16];
            unsigned long nb = blob_sectors * bps;
            int bm;
            blob = (unsigned char *)malloc(nb);
            if (!blob) {
                rep_err("blob_alloc", 0);
            } else {
                bm = read_sectors(h, 0, blob_sectors, bps, blob, &err);
                if (bm) {
                    lstrcpynA(name, "head-", (int)sizeof(name));
                    lstrcpynA(name + strlen(name), tag, (int)(sizeof(name) - strlen(name)));
                    lstrcpynA(name + strlen(name), "-lba0-n", (int)(sizeof(name) - strlen(name)));
                    u32str(blob_sectors, num);
                    lstrcpynA(name + strlen(name), num, (int)(sizeof(name) - strlen(name)));
                    lstrcpynA(name + strlen(name), "s.bin", (int)(sizeof(name) - strlen(name)));

                    rep_s("blob_name", name);
                    rep_i("blob_sectors", (int)blob_sectors);
                    rep_s("blob_method", bm == 1 ? "readfile" : "vendor_ioctl_226404");
                    rep_hex("blob_crc32", crc32_update(0, blob, nb));
                    rep_ok("blob_written", rep_add_file(g_report_dir, name, blob, nb));

                    /* GPT detail from blob (header must be at byte bps) */
                    if (nb >= (unsigned long)(bps + 0x5C) && memcmp(blob + bps, "EFI PART", 8) == 0) {
                        LONGLONG entry_lba = rd64(blob + bps + 0x48);
                        DWORD entry_bytes = rd32(blob + bps + 0x50) * rd32(blob + bps + 0x54);
                        size_t arr_off = (size_t)entry_lba * bps;
                        if (entry_bytes == 0) entry_bytes = rd32(blob + bps + 0x50) * 128;
                        if (arr_off < nb && entry_bytes && arr_off + entry_bytes <= nb)
                            parse_gpt(blob + bps, blob + arr_off, entry_bytes, bps);
                        else
                            parse_gpt(blob + bps, NULL, 0, bps);
                    }
                } else {
                    rep_err("blob_read", err);
                }
                free(blob);
            }
        }

        /* special LBAs (3.0 whitelist) - defined as 512-BYTE offsets, so read by
         * byte position and CRC exactly 512 bytes (works even if media is 4Kn).
         * total==0 (length ioctl unsupported on 3.2) -> attempt anyway and let
         * per-LBA errors be the evidence. */
        {
            int si;
            for (si = 0; si < (int)(sizeof(kSpecialLbas) / sizeof(kSpecialLbas[0])); si++) {
                DWORD lba = kSpecialLbas[si];
                char key[40], num[16];
                LONGLONG byte30 = (LONGLONG)lba * 512;         /* position in 3.0 terms */
                LONGLONG al = byte30 & ~(LONGLONG)(bps - 1);   /* sector-aligned start */
                DWORD off_in = (DWORD)(byte30 - al);
                DWORD sectors_needed = (off_in + 512 + bps - 1) / bps;
                if (total > 0 && byte30 + 512 > total) continue;
                u32str(lba, num);
                if (sectors_needed * bps <= MAX_SECTOR_BYTES &&
                    read_sectors(h, al / bps, sectors_needed, bps, sector, &err)) {
                    lstrcpynA(key, "special_lba_", (int)sizeof(key));
                    lstrcpynA(key + strlen(key), num, (int)(sizeof(key) - strlen(key)));
                    lstrcpynA(key + strlen(key), "_crc32", (int)(sizeof(key) - strlen(key)));
                    rep_hex(key, crc32_update(0, sector + off_in, 512));
                } else {
                    lstrcpynA(key, "special_lba_", (int)sizeof(key));
                    lstrcpynA(key + strlen(key), num, (int)(sizeof(key) - strlen(key)));
                    lstrcpynA(key + strlen(key), "_read_error", (int)(sizeof(key) - strlen(key)));
                    rep_hex(key, err);
                }
            }
        }
    } else {
        rep_err("sector0_read", err);
    }
    free(sector);

    /* vendor ioctl probe recorded even when ReadFile worked (E-gate evidence).
     * 512-byte contract on this driver family - only meaningful to try when we
     * could not read via ReadFile at native bps (QD: 0x57 everywhere). */
    if (bps == 512) {
        VENDOR_READ_REQ rq;
        BYTE out[512];
        DWORD ret = 0;
        SetLastError(0);
        rq.lba = 0;
        rq.count = 1;
        if (DeviceIoControl(h, IOCTL_VENDOR_SECTOR_READ, &rq, sizeof(rq),
                            out, sizeof(out), &ret, NULL))
            rep_s("vendor_ioctl_226404", ret == 512 ? "ok" : "ok_unexpected_size");
        else
            rep_err("vendor_ioctl_226404", GetLastError());
    }

    /* ============ QI raw-access trials (issue ZERO writes) ============
     * safe: read-only-shaped ioctls, NO_BUFFERING open, DevMgr $device path.
     * consented (user OK 2026-12-25): write-capable reopen + vendor request
     * shape variants. Never WriteFile, never setting/mutating ioctls. */
    {
        DWORD d = 0;
        if (DeviceIoControl(h, 0x002D0200 /* IOCTL_STORAGE_CHECK_VERIFY */,
                            NULL, 0, NULL, 0, &d, NULL))
            rep_s("qi_check_verify", "ok");
        else
            rep_err("qi_check_verify", GetLastError());
        SetLastError(0);
        if (DeviceIoControl(h, 0x070024 /* IOCTL_DISK_IS_WRITABLE */,
                            NULL, 0, NULL, 0, &d, NULL))
            rep_s("qi_is_writable", "ok");
        else
            rep_err("qi_is_writable", GetLastError());
    }
    {
        HANDLE hn = CreateFileW(dev, GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL);
        if (hn == INVALID_HANDLE_VALUE) {
            rep_err("qi_nobuffer_open", GetLastError());
        } else {
            void *ab = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
            DWORD got = 0;
            if (!ab)
                rep_err("qi_nobuffer_alloc", 0);
            else if (ReadFile(hn, ab, 4096, &got, NULL) && got >= 512)
                rep_hex("qi_nobuffer_crc32", crc32_update(0, ab, got));
            else
                rep_err("qi_nobuffer_read", GetLastError());
            if (ab) VirtualFree(ab, 0, MEM_RELEASE);
            CloseHandle(hn);
        }
    }
    {
        WCHAR alt[80];
        HANDLE ha;
        int dl = (int)lstrlenW(dev);
        if (dl > 1) dl--;                 /* strip trailing ':' */
        if (dl > 8) dl = 8;
        lstrcpynW(alt, L"$device\\", 9);
        lstrcpynW(alt + 8, dev, dl + 1);
        ha = CreateFileW(alt, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha != INVALID_HANDLE_VALUE) {
            rep_s("qi_devpath_open", "ok");
            CloseHandle(ha);
        } else {
            rep_err("qi_devpath_open", GetLastError());
        }
    }
    /* consented: write-capable open, no write ever issued */
    {
        HANDLE hw = CreateFileW(dev, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hw == INVALID_HANDLE_VALUE) {
            rep_err("qi_writecap_open", GetLastError());
        } else {
            DWORD got = 0;
            rep_s("qi_writecap_open", "ok");
            if (ReadFile(hw, sector, 512, &got, NULL) && got == 512)
                rep_hex("qi_writecap_crc32", crc32_update(0, sector, 512));
            else
                rep_err("qi_writecap_read", GetLastError());
            CloseHandle(hw);
        }
    }
    /* consented: vendor 0x226404 request-shape variants (8 / 128 sectors) */
    if (bps == 512) {
        static const DWORD counts[] = { 8, 128 };
        int ci;
        void *vb = VirtualAlloc(NULL, 65536, MEM_COMMIT, PAGE_READWRITE);
        if (!vb) {
            rep_err("qi_vendor_alloc", 0);
        } else {
            for (ci = 0; ci < 2; ci++) {
                VENDOR_READ_REQ rq;
                DWORD ret = 0, need = counts[ci] * 512;
                char k2[40];
                int l;
                rq.lba = 0;
                rq.count = counts[ci];
                lstrcpynA(k2, "qi_vendor_r", (int)sizeof(k2));
                l = (int)strlen(k2);
                u32s(counts[ci], k2 + l);
                if (DeviceIoControl(h, IOCTL_VENDOR_SECTOR_READ, &rq, sizeof(rq),
                                    vb, need, &ret, NULL)) {
                    l = (int)strlen(k2);
                    lstrcpynA(k2 + l, "_crc32", (int)sizeof(k2) - l);
                    rep_hex(k2, crc32_update(0, vb, ret ? ret : need));
                } else {
                    rep_err(k2, GetLastError());
                }
            }
            VirtualFree(vb, 0, MEM_RELEASE);
        }
    }

    /* ============ QM CE-native codes ============
     * The QD/QI verdicts ("all ioctls 0x57", "reads empty") used desktop-era
     * IOCTL codes against CE-native objects - 0x57 (ERROR_INVALID_FUNCTION)
     * meant "never heard of that code", not lockdown. Retry with the codes
     * this platform actually speaks (public\COMMON\oak\inc\diskio.h):
     * IOCTL_DISK_GETINFO 0x00071C00, IOCTL_DISK_READ 0x00075C08 (SG_REQ,
     * METHOD_BUFFERED). Read-only by construction. */
    {
        DWORD di[6];                      /* DISK_INFO: 6 x DWORD */
        DWORD got2 = 0;
        memset(di, 0, sizeof(di));
        if (DeviceIoControl(h, 0x00071C00 /* IOCTL_DISK_GETINFO */,
                            NULL, 0, di, (DWORD)sizeof(di), &got2, NULL)) {
            rep_ll("ce_getinfo_sectors", (LONGLONG)di[0]);
            rep_i("ce_getinfo_bytes_per_sect", (int)di[1]);
            rep_hex("ce_getinfo_flags", di[5]);
        } else {
            rep_err("ce_getinfo", GetLastError());
        }
    }
    /* QS: gated eMMC identity (third-party-proven pattern, ihu-emmc-dump).
     * IOCTL_DISK_DEVICE_INFO (0x71800, STORAGEDEVICEINFO in lpInBuffer)
     * asks the driver to name itself; ONLY when the profile is "MMCDisk"
     * we send mmc.dll's custom 0x24000 = cached CID (40B) + CSD (80B),
     * Ghidra-verified read-only by them on SWDL 09.54. Forbidden by policy:
     * mmc.dll CMD6 SWITCH (device type 4, function 0 = 0x00040000) -
     * programs EXT_CSD partitioning, ONE-TIME. Also never probe ata_hdd's
     * private codes (theirs are dangerous per same review). */
    {
        struct { DWORD cb; WCHAR prof[32]; DWORD dc, dt, df; } sdi;   /* 80 B */
        DWORD got3 = 0;
        memset(&sdi, 0, sizeof(sdi));
        sdi.cb = (DWORD)sizeof(sdi);
        if (DeviceIoControl(h, 0x00071800 /* IOCTL_DISK_DEVICE_INFO */,
                            &sdi, (DWORD)sizeof(sdi), NULL, 0, &got3, NULL)) {
            char pa[40];
            int j;
            for (j = 0; j < 32 && sdi.prof[j]; j++)
                pa[j] = (sdi.prof[j] < 0x100) ? (char)sdi.prof[j] : '?';
            pa[j] = 0;
            rep_s("ce_profile", pa);
            for (j = 0; pa[j]; j++)
                if (pa[j] >= 'a' && pa[j] <= 'z') pa[j] = (char)(pa[j] - 32);
            if (j == 7 && pa[0] == 'M' && pa[1] == 'M' && pa[2] == 'C'
                    && pa[3] == 'D' && pa[4] == 'I' && pa[5] == 'S'
                    && pa[6] == 'K') {
                unsigned char cbuf[120];
                char hb[3 * 120];
                int o = 0;
                static const char hx[] = "0123456789ABCDEF";
                if (DeviceIoControl(h, 0x00024000 /* mmc CID+CSD query */,
                                    NULL, 0, cbuf, (DWORD)sizeof(cbuf),
                                    &got3, NULL) && got3 >= 40) {
                    for (j = 0; j < (int)got3 && o < (int)sizeof(hb) - 3; j++) {
                        hb[o++] = hx[cbuf[j] >> 4];
                        hb[o++] = hx[cbuf[j] & 15];
                    }
                    hb[o] = 0;
                    rep_s("ce_mmc_cid_csd_hex", hb);
                    rep_i("ce_mmc_cid_csd_bytes", (int)got3);
                } else {
                    rep_err("ce_mmc_cid_csd", GetLastError());
                }
            }
        } else {
            rep_err("ce_device_info", GetLastError());
        }
    }
    {
        struct { DWORD start, nsec, nsg, status; void *cb;
                 struct { unsigned char *b; DWORD l; } sg; } rq;
        unsigned char *sb = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT,
                                                          PAGE_READWRITE);
        DWORD g2 = 0;
        if (!sb) {
            rep_err("ce_sgread_alloc", 0);
        } else {
            memset(&rq, 0, sizeof(rq));
            rq.start = 0; rq.nsec = 8; rq.nsg = 1;
            rq.sg.b = sb; rq.sg.l = 4096;
            if (DeviceIoControl(h, 0x00075C08 /* IOCTL_DISK_READ */, &rq,
                                (DWORD)sizeof(rq), sb, 4096, &g2, NULL)) {
                rep_hex("ce_sgread_crc", crc32_update(0, sb, 4096));
                rep_ok("ce_sgread_mbr_sig",
                       sb[510] == 0x55 && sb[511] == 0xAA);
            } else {
                rep_err("ce_sgread", GetLastError());
            }
            VirtualFree(sb, 0, MEM_RELEASE);
        }
    }

    CloseHandle(h);
}

void step_blockdev(void)
{
    int i;
    log_msg("blockdev: DSK 0..31, HDK 0..3, MMC 0..3");
    for (i = 0; i < 32; i++) {
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) return;
        probe_device(L"DSK", i);
    }
    for (i = 0; i < 4; i++) {
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) return;
        probe_device(L"HDK", i);
    }
    for (i = 0; i < 4; i++) {
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) return;
        probe_device(L"MMC", i);
    }
    if (!InterlockedCompareExchange(&g_cancel, 0, 0))
        step_store_census();
}
