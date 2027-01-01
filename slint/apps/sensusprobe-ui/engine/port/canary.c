/* SPDX-License-Identifier: GPL-3.0-only
 * Startup selftest for the vendored capture engine's PURE core (the Layer-1
 * half of cap32.c that needs no devices, threads or stick). These are the
 * same byte-level goldens tools/host_test.c asserts on the desktop and the
 * QZ field session produced: leaf grammar, the closed managed-name vocabulary,
 * LOCAL-time session naming, the 25x256 MiB + 160 MiB part plan over a
 * 6560 MiB device (m3 parity: parts cover every sector), and the capture.txt
 * grammar "SENSUS-CAPTURE-1 <tag>\r\n" + "%08lX %lu <leaf>\r\n".
 *
 * Runs at engine init BEFORE anything can touch a stick, both backends
 * (pure = safe in the simulator too). Any mismatch means the vendored C was
 * mis-ported or the toolchain changed meaning - the Rust side turns a nonzero
 * return into a visible fail, never a silent capture.
 *
 * Returns the number of failed checks (0 = all good); *checks = total run. */
#include <windows.h>
#include <string.h>
#include "../cap32.h"

#define CHECK(cond) do { (*checks)++; if (!(cond)) fails++; } while (0)

/* the 6560 MiB user area of the IHU 3.2 eMMC exactly as the QZ run saw it */
#define QZ_TOTAL_SECTORS 13434880ul          /* 6560 MiB */
#define QZ_PART_BYTES    (256ull << 20)
#define QZ_TOTAL_BYTES   (QZ_TOTAL_SECTORS * 512ull)   /* 6878658560 */

int spui_engine_selftest(int *checks)
{
    int fails = 0;
    char out[64];
    Cap32Geom g;
    static Cap32Part parts[CAP32_MAX_PARTS];
    Cap32Cat cat;
    Buf rendered;
    SYSTEMTIME st;

    if (!checks) return -1;
    *checks = 0;

    /* --- leaf grammar: 1..47 printable non-space ASCII (Catalog.h) --------- */
    CHECK(cap32_leaf_ok("nor-full.bin") == 1);
    CHECK(cap32_leaf_ok("") == 0);
    CHECK(cap32_leaf_ok("bad name.bin") == 0);

    /* --- closed managed vocabulary (+ .partial tolerated AS A NAME only) --- */
    CHECK(cap32_managed_ok("nor-full.bin") == 1);
    CHECK(cap32_managed_ok("DONE.txt") == 0);
    CHECK(cap32_managed_ok("emmc-025.bin") == 1);
    CHECK(cap32_managed_ok("emmc-025.bin.partial") == 1);

    /* --- session planner: LOCAL time in, verbatim folder name out ---------- */
    memset(&st, 0, sizeof(st));
    st.wYear = 2026; st.wMonth = 12; st.wDay = 27;
    st.wHour = 13;  st.wMinute = 37; st.wSecond = 42;
    CHECK(cap32_session_name(&st, 0, out, (int)sizeof(out)) == 1
          && strcmp(out, "capture-20261227-133742") == 0);
    CHECK(cap32_session_name(&st, 5, out, (int)sizeof(out)) == 1
          && strcmp(out, "capture-20261227-133742-05") == 0);

    /* --- part planner over the QZ geometry: full coverage + short tail ----- */
    g.total_sectors = QZ_TOTAL_SECTORS;
    g.bytes_per_sector = 512;
    g.part_mib = 256;
    CHECK(cap32_geom_ok(&g) == 1);
    CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == 26);
    CHECK(strcmp(parts[25].leaf, "emmc-025.bin") == 0);
    CHECK(parts[25].start_byte == 25ull * QZ_PART_BYTES);
    CHECK(parts[25].bytes == QZ_TOTAL_BYTES - 25ull * QZ_PART_BYTES);  /* 160 MiB */
    {   /* m3 parity invariant: parts tile EVERY sector, no gaps, no overlap */
        unsigned long long acc = 0;
        int i, tile_ok = 1;
        for (i = 0; i < 26; i++) {
            if (parts[i].start_byte != acc) tile_ok = 0;
            acc += parts[i].bytes;
        }
        CHECK(tile_ok && acc == QZ_TOTAL_BYTES);
    }
    /* the format hard-codes 512 B/sector: a 1024 geometry must be refused */
    g.bytes_per_sector = 1024;
    CHECK(cap32_geom_ok(&g) == 0);
    CHECK(cap32_plan_parts(&g, parts, CAP32_MAX_PARTS) == -1);
    g.bytes_per_sector = 512;

    /* --- catalog: default tag, add gates, byte-exact render ---------------- */
    cap32_cat_init(&cat);
    CHECK(strcmp(cat.tag, "ihu-3.2") == 0);
    CHECK(cap32_cat_add(&cat, "nor-full.bin", 0xDEADBEEFul, 12582912ul) == 1);
    CHECK(cap32_cat_add(&cat, "capture.txt", 1ul, 1ul) == 0);   /* never itself */
    CHECK(cap32_cat_add(&cat, "nor-full.bin", 1ul, 1ul) == 0);  /* dup leaf     */
    CHECK(cap32_cat_add(&cat, "emmc-000.bin", 1ul, 0ul) == 0);  /* zero size    */

    buf_init(&rendered);
    CHECK(cap32_cat_render(&cat, &rendered) == 1
          && rendered.p != 0
          && strcmp(rendered.p,
                    "SENSUS-CAPTURE-1 ihu-3.2\r\n"
                    "DEADBEEF 12582912 nor-full.bin\r\n") == 0);
    buf_free(&rendered);

    return fails;
}
