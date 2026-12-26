/* logsieve.c - see logsieve.h. Pure C, no platform calls. */
#include <string.h>
#include "logsieve.h"

static char ldown(unsigned char x)
{
    if (x >= 'A' && x <= 'Z') x = (unsigned char)(x + 32);
    return (char)x;
}

int ls_id_hit(const char *blob, int len)
{
    const unsigned char *b = (const unsigned char *)blob;
    int i;
    for (i = 0; i + 2 < len; i++) {
        if (ldown(b[i]) == 'v' && ldown(b[i + 1]) == 'i' && ldown(b[i + 2]) == 'n')
            return i;
    }
    /* QM review M1: UTF-16 text ("V\0I\0N\0") must not sail past the gate.
     * Check both byte orders: LE = char,NUL,... / BE = NUL,char,... */
    for (i = 0; i + 5 < len; i++) {
        if (b[i + 1] == 0 && b[i + 3] == 0 && b[i + 5] == 0 &&
            ldown(b[i]) == 'v' && ldown(b[i + 2]) == 'i' && ldown(b[i + 4]) == 'n')
            return i;
        if (b[i] == 0 && b[i + 2] == 0 && b[i + 4] == 0 &&
            ldown(b[i + 1]) == 'v' && ldown(b[i + 3]) == 'i' && ldown(b[i + 5]) == 'n')
            return i;
    }
    return -1;
}

void ls_magic(const unsigned char *head, int n, char *out, int m)
{
    int i = 0;
    if (m <= 0) return;
    while (i < n && i < 12 && head[i] >= 0x20 && head[i] <= 0x7E) {
        if (i < m - 1) out[i] = (char)head[i];
        i++;
    }
    if (i == 0) { out[0] = 0; strncpy(out, "none", m); return; }
    if (i >= m) i = m - 1;
    out[i] = 0;
}

static const char *ls_stamp_key(const char *nm)   /* 14-digit run or NULL */
{
    const char *p = nm;
    for (; *p; p++) {
        int i;
        for (i = 0; i < 14 && p[i] >= '0' && p[i] <= '9'; i++);
        if (i == 14) return p;
    }
    return 0;
}

/* QO: reset-trigger slots ("..._<stamp>_R") are the crash-adjacent ones and
 * must be picked FIRST even when they fall out of the newest-N window
 * (field QN: 108_R lost to newer DTC-event slots). */
static int ls_is_reset_slot(const char *nm)
{
    const char *k = ls_stamp_key(nm), *t;
    if (!k) return 0;
    t = k + 14;
    if (*t == '_') t++;
    return (*t == 'R');
}

int ls_slot_pick(char names[64][40], int n, int out_idx[4], int max)
{
    int picked = 0, i;
    int used[64];
    if (max > 4) max = 4;
    memset(used, 0, sizeof(used));
    while (picked < max) {
        int best = -1, bp = -1;
        const char *bk = 0;
        for (i = 0; i < n; i++) {
            const char *k;
            int p;
            if (used[i]) continue;
            k = ls_stamp_key(names[i]);
            if (!k) continue;
            p = ls_is_reset_slot(names[i]);
            if (best < 0 || p > bp || (p == bp && strcmp(k, bk) > 0)) {
                best = i; bk = k; bp = p;
            }
        }
        if (best < 0) break;
        used[best] = 1;
        out_idx[picked++] = best;
    }
    return picked;
}

/* ---------------- MBR / geometry ---------------- */

static unsigned rd32(const unsigned char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16)
         | ((unsigned)p[3] << 24);
}

void ls_map(const unsigned char *head16, unsigned total, LSMAP *o)
{
    int i;

    memset(o, 0, sizeof(*o));
    if (!head16) return;
    o->sig = head16[510] | (head16[511] << 8);
    o->gpt_lba1 = (memcmp(head16 + 512, "EFI PART", 8) == 0) ? 1 : 0;

    for (i = 0; i < 4; i++) {
        const unsigned char *e = head16 + 446 + i * 16;
        unsigned st = rd32(e + 8), sz = rd32(e + 12);
        o->part_boot[i] = e[0];
        o->part_type[i] = e[4];
        o->part_start[i] = st;
        o->part_sectors[i] = sz;
        if (sz != 0) {
            o->n_parts++;
            if (st == 0 && (e[1] | e[2] | e[3] | e[5] | e[6] | e[7]) != 0)
                o->chs_fallback = 1;
        }
    }

    /* hole map: sweep [0,total) over sorted partition ranges */
    /* insertion-sort the usable entries by start (permute all four arrays) */
    for (i = 0; i < o->n_parts; i++) {
        int j;
        unsigned ks = o->part_start[i], kz = o->part_sectors[i];
        int kt = o->part_type[i], kb = o->part_boot[i];
        for (j = i - 1; j >= 0 && o->part_start[j] > ks; j--) {
            o->part_start[j + 1]   = o->part_start[j];
            o->part_sectors[j + 1] = o->part_sectors[j];
            o->part_type[j + 1]    = o->part_type[j];
            o->part_boot[j + 1]    = o->part_boot[j];
        }
        o->part_start[j + 1]   = ks;
        o->part_sectors[j + 1] = kz;
        o->part_type[j + 1]    = kt;
        o->part_boot[j + 1]    = kb;
    }
    {
        unsigned cur = 0;
        for (i = 0; i < o->n_parts && o->n_holes < 6; i++) {
            unsigned st = o->part_start[i], en = o->part_start[i] + o->part_sectors[i];
            if (st > cur) {
                o->hole_start[o->n_holes] = cur;
                o->hole_sectors[o->n_holes] = st - cur;
                o->n_holes++;
            }
            if (en > cur) cur = en;
        }
        if (total > cur && o->n_holes < 6) {
            o->hole_start[o->n_holes] = cur;
            o->hole_sectors[o->n_holes] = total - cur;
            o->n_holes++;
        }
    }
}
