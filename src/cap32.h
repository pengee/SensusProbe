/* cap32.h - M3 capture engine (sls13n "sensus-capture" format parity).
 *
 * Layer 1 = pure format core: session planning, leaf grammar, part geometry,
 * capture.txt/emmc.txt writers, and the publish state machine. Host-compilable
 * (tools/host_test.c) on the same plain Win32 file-API subset exporter.c uses;
 * NO store-manager / DRF / OEM-DLL dependency lives in Layer 1.
 * Layer 2 = thin glue: cap32_run sequences NOR -> eMMC parts -> emmc.txt ->
 * capture.txt, plus the DRF1 reader and the volume-identity helper.
 *
 * Contract source: docs/m3_format_parity_20261226.md (byte grammar, D1-D11).
 * Integration notes: docs/cap32-design_20261226.md.
 */
#ifndef SPROBE_CAP32_H
#define SPROBE_CAP32_H

#include <windows.h>
#include "sp.h"          /* Buf (render targets) */

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- format constants (normative values per the parity spec) -------- */
#define CAP32_DEVICE_TAG    "ihu-3.2"          /* NOT ihu-3.0: byte-parity is 3.0-only (spec 5) */
#define CAP32_IDY_TAG       "IHU 3.2"          /* emmc.txt identity-line device form (DERIVED-UNV) */
#define CAP32_CAT_HEAD      "SENSUS-CAPTURE-1 "
#define CAP32_SIDECAR_HEAD  "SENSUS-EMMC-1 "   /* DERIVED-UNV semantics (spec 2.4) */
#define CAP32_CATALOG_NAME  "capture.txt"
#define CAP32_SIDECAR_NAME  "emmc.txt"
#define CAP32_NOR_NAME      "nor-full.bin"
#define CAP32_SESSION_PFX   "capture-"         /* + YYYYMMDD-HHMMSS [-01..-99], LOCAL time */
/* nor-full.bin is DEVICE-sized, NOT a format constant: 3.0 factory NOR = 8 MiB
 * (Ihu30Format norBytes), 3.2 DRF1 = 12,582,912 B (FILE_END oracle, field x3).
 * 3.2 keys live ABOVE 8 MiB (UI_ANDROIDAUTO @0xA80800 per nor_table_decode),
 * so the job MUST carry the device size - a 3.0-sized publish silently
 * truncates a 3.2 dump. job.nor_bytes=0 with T_NOR -> run REFUSES. */
#define CAP32_NOR_BYTES_30  0x00800000ul
#define CAP32_NOR_BYTES_32  12582912ul
#define CAP32_NOR_MAX       0x04000000ul       /* sanity ceiling for job.nor_bytes */
#define CAP32_PART_MIB_DEF  256ul              /* app mode = --parts --part-mib 256 */
#define CAP32_PART_MIB_MIN  8ul                /* their CLI gate 8..2048 */
#define CAP32_PART_MIB_MAX  2048ul
#define CAP32_MAX_LEAF      47                 /* managedFile: 1..47 chars 0x21..0x7E */
#define CAP32_MAX_RECS      63                 /* catalog records (MaxFiles-1) */
#define CAP32_MAX_PARTS     61                 /* 63 - nor - sidecar */
#define CAP32_CATALOG_MAX   8192               /* readInventory: one block, n < 8192 */
#define CAP32_FREE_MARGIN   0x200000ul         /* gate = catalog total + 2 MiB */
#define CAP32_CHUNK         0x40000ul          /* 256 KiB, same chunking as theirs */

/* reader sources + cap32_run target selection bitmask */
#define CAP32_SRC_NOR       0
#define CAP32_SRC_EMMC      1
#define CAP32_T_NOR         0x00000001ul
#define CAP32_T_EMMC        0x00000002ul
#define CAP32_T_ALL         (CAP32_T_NOR | CAP32_T_EMMC)

/* ---------- Layer 1: pure format core -------------------------------------- */

/* one capture.txt record: "%08lX %lu <leaf>\r\n" */
typedef struct {
    char          leaf[CAP32_MAX_LEAF + 1];
    unsigned long crc32;
    unsigned long bytes;      /* 1 .. 0xFFFFFFFF, written unpadded */
} Cap32Rec;

/* catalog builder, publication order; never contains capture.txt itself */
typedef struct {
    char     tag[32];                          /* device token, 1..31 printable non-space */
    Cap32Rec rec[CAP32_MAX_RECS];
    int      n;
} Cap32Cat;

typedef struct {
    unsigned long total_sectors;               /* 32-bit sector space (SG_REQ semantics) */
    unsigned long bytes_per_sector;            /* 512 (format hard-codes 512) */
    unsigned long part_mib;                    /* 8..2048 */
} Cap32Geom;

typedef struct {
    char               leaf[CAP32_MAX_LEAF + 1]; /* emmc-NNN.bin */
    unsigned long long start_byte;               /* absolute in eMMC user area */
    unsigned long long bytes;                    /* exact size (short tail) */
    unsigned long      start_sector;
    unsigned long      sectors;
} Cap32Part;

/* source reader: fill EXACTLY n bytes of 'src' (CAP32_SRC_*) at absolute byte
 * offset abs_byte. 1 = filled, 0 = fatal -> run aborts (D8, no catalog). */
typedef int (*Cap32ReadFn)(void *ctx, int src, unsigned long long abs_byte,
                           void *dst, unsigned long n);

/* RA byte-level progress, job level: sess_* cover the WHOLE run (data written
 * + equal second verify pass over it). Optional (NULL ok); worker thread
 * only. cap32_pub_stream's simpler per-file twin: Cap32PosFn. */
typedef void (*Cap32FileProgressFn)(void *ctx,
                                    unsigned long long step_done,
                                    unsigned long long step_total,
                                    unsigned long long sess_done,
                                    unsigned long long sess_total);
typedef void (*Cap32PosFn)(void *ctx, unsigned long long done,
                           unsigned long long size);

/* leaf grammar: 1..47 chars, printable non-space ASCII 0x21..0x7E */
int cap32_leaf_ok(const char *leaf);
/* closed vocabulary (Catalog.h::managedFile): nor-full.bin | emmc-[0-9]{3}.bin |
 * emmc.txt | capture.txt; a trailing .partial is tolerated AS A NAME (temp
 * state, scanner semantics) but cap32_cat_add rejects it as a record */
int cap32_managed_ok(const char *leaf);

/* session planner: "capture-YYYYMMDD-HHMMSS" (attempt 0) or "-NN" (1..99).
 * LOCAL time is a parameter -> host-testable; glue calls GetLocalTime. */
int cap32_session_name(const SYSTEMTIME *local, int attempt, char *out, int outcch);
/* fresh-only directory: CreateDirectoryW must succeed; ERROR_ALREADY_EXISTS
 * retries -01..-99; NEVER reuses/replaces/deletes (deviation fix D5/D6). */
int cap32_session_create(const WCHAR *root, const SYSTEMTIME *local,
                         WCHAR *out_dir, int cch_dir, int *attempt_out);

/* geometry guards + range partitioner: n = ceil(total_bytes / part_bytes),
 * part i covers [i*part_bytes, +min(part_bytes, total-i*part_bytes)). Covers
 * the WHOLE device incl. exact short tail (3.2: 25x256 MiB + 160 MiB).
 * Returns part count (>=1) or -1 on guard trip / max_parts / 32-bit overflow. */
int cap32_geom_ok(const Cap32Geom *g);
int cap32_plan_parts(const Cap32Geom *g, Cap32Part *out, int max_parts);

/* catalog: init sets CAP32_DEVICE_TAG; cat_tag validates 1..31 (else keeps
 * old). cat_add rejects: bad/non-managed leaf, .partial, capture.txt itself,
 * zero size, duplicate leaf, >63 records. render emits exact grammar, CRLF,
 * UPPERCASE %08lX, unpadded decimal; fails (0) if total >= 8192 B. */
void cap32_cat_init(Cap32Cat *c);
void cap32_cat_tag(Cap32Cat *c, const char *tag);
int  cap32_cat_add(Cap32Cat *c, const char *leaf, unsigned long crc, unsigned long bytes);
int  cap32_cat_render(const Cap32Cat *c, Buf *out);

/* emmc.txt sidecar - ALL FIELD SEMANTICS DERIVED-UNV (spec 2.4 / 8.1/8.4:
 * restore.py absent; 2nd magic field = partMiB candidate, trailing %08lX =
 * MBR CRC32 candidate). Only ever written when job.emit_sidecar is set
 * (default OFF). Returns 0 if the result would reach 8 KiB. */
int cap32_sidecar_render(const Cap32Geom *g, const Cap32Part *parts, int nparts,
                         const unsigned long *part_crc, unsigned long mbr_crc,
                         Buf *out);

/* publish state machine (plain Win32 file API -> host + CE7):
 * CREATE_NEW <leaf>.partial -> stream write (256 KiB chunks, running CRC32) ->
 * FlushFileBuffers -> close -> size check -> rename -> reopen + CRC re-verify.
 * Existing target or .partial = refusal (never replace). On failure the
 * .partial is removed and 0 returned. head_out/head_len_out optionally
 * receive the first <=512 bytes AS READ BACK FROM MEDIA (MBR CRC source).
 * base (QZ): DEVICE-absolute byte offset of this leaf's first byte. The
 * reader is called at base + off. NOR/mem sources use base 0; eMMC part i
 * MUST use parts[i].start_byte - omitting it silently re-published LBA 0 in
 * every part (QY review; host lock: distinct per-part CRCs). */
int cap32_pub_stream(const WCHAR *dir, const char *leaf,
                     Cap32ReadFn rd, int src, void *rd_ctx,
                     unsigned long long base, unsigned long long size,
                     unsigned long *crc_out,
                     unsigned char *head_out, unsigned long *head_len_out,
                     Cap32PosFn pos, void *pos_ctx);
/* same protocol from a memory image; verifies reopen crc == crc32(image). */
int cap32_pub_mem(const WCHAR *dir, const char *leaf, const void *data,
                  unsigned long len);
/* re-read one published file from media, size + CRC vs record. */
int cap32_verify_file(const WCHAR *dir, const Cap32Rec *rec);
/* full second pass over every catalog record (pre-marker, Export.h semantics). */
int cap32_verify_all(const WCHAR *dir, const Cap32Cat *cat);
/* free-space gate: bytes free >= total_bytes + CAP32_FREE_MARGIN. */
int cap32_space_ok(const WCHAR *path, unsigned long long total_bytes);

/* ---------- Layer 2: thin glue (CE7 semantics, compiles on host too) ------- */

typedef struct {
    /* target */
    const WCHAR     *root;            /* volume root, NO trailing '\\', e.g. L"\\UH10" */
    unsigned long    targets;         /* CAP32_T_* bitmask */
    /* eMMC source geometry (used with CAP32_T_EMMC) */
    unsigned long    total_sectors;   /* 3.2 DSK0: 13434880 */
    unsigned long    bytes_per_sector;/* 0 => 512 */
    unsigned long    part_mib;        /* 0 => CAP32_PART_MIB_DEF */
    /* NOR size in bytes (used with CAP32_T_NOR). REQUIRED >0 when NOR is
     * selected; caller MUST source it from the device (cap32_drf1_size),
     * never from a constant - see CAP32_NOR_BYTES_* note above. */
    unsigned long long nor_bytes;
    int              emit_sidecar;    /* emmc.txt: DEFAULT OFF (DERIVED-UNV) */
    const SYSTEMTIME *stamp;          /* LOCAL time for the session name */
    const char      *vol_id;          /* identity captured at start (below) */
    /* callbacks (all invoked on the caller's worker thread) */
    Cap32ReadFn      read_range;      /* required */
    int            (*vol_ok)(void *ctx);      /* optional; else vol_id is re-fetched+compared */
    int            (*cancelled)(void *ctx);   /* optional; checked BETWEEN files only */
    void           (*progress)(void *ctx, int step, int total); /* optional */
    Cap32FileProgressFn file_progress;        /* optional (RA): byte-level, see typedef */
    unsigned long long sess_extra;            /* RC: extra bytes on the progress denominator
                                               * for post-run lanes (SWDL tail adds 2x its
                                               * size) - session bytes then span the WHOLE
                                               * run with cap32 first. 0 = pure cap32
                                               * session (host-locked). */
    void            *cb_ctx;
    /* results */
    WCHAR            session_dir[2 * MAX_PATH];
    unsigned long    published;       /* data files published (no marker) */
    int              session_attempt; /* collision suffix used (0..99) */
    char             err[128];        /* set on failure */
} Cap32Job;

/* runs the whole sequence (D9 order): [nor-full.bin] -> emmc-000..NNN ->
 * [emmc.txt] -> full verify pass -> capture.txt LAST. Abort-on-first-failure
 * (D8): no marker is ever written for an incomplete run. Returns 1 = complete
 * published set. Does not touch rep_* / g_files / log liveness globals. */
int cap32_run(Cap32Job *job);

/* proven DRF raw lane (same pattern as nor.c lane A: CreateFileW + ReadFile
 * paging is fine on device-manager handles; the store-handle ReadFile ban
 * does NOT apply here, see nor.c header). NOR reader implementation the UI
 * can pass straight into Cap32Job.read_range via a thin dispatcher. */
void *cap32_drf1_open(const WCHAR *dev);        /* NULL arg => L"DRF1:" */
unsigned long long cap32_drf1_size(void *v);    /* FILE_END oracle; 0 = unreadable */
int   cap32_drf1_read(void *v, unsigned long long off, void *dst, unsigned long n);
void  cap32_drf1_close(void *v);

/* volume identity: CE7 -> CeGetVolumeInfoW().szStoreName (their connected()
 * source), host -> GetVolumeInformationW fs-name+serial (test only).
 * Compare the UTF-8 string before/after every file. */
int cap32_glue_vol_id(const WCHAR *root, char *out, int cch);

#ifdef __cplusplus
}
#endif
#endif /* SPROBE_CAP32_H */
