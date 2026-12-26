/* spstate.c - crash-aware auto-ladder state (QL), pure logic (no file I/O,
 * no platform headers -> host-testable; store.c owns the state file).
 *
 * WHY: the store census kills the IHU asynchronously (QK died ~2 s after
 * DSK0's partition ops while the last breadcrumb sat on DSK3), and every
 * level change used to cost a car trip to edit the stick cfg. This module
 * turns the stick into the decision record:
 *
 *   - a "pending" marker names the op/store/part IN FLIGHT; it is written to
 *     the stick BEFORE the call and only moves after it returns;
 *   - completed store escalations go into a timestamped ring;
 *   - on the next boot, pending still set => the run ended unclean => blame
 *     = pending store (sync suspect) + every ring store inside SP_BLAME_MS
 *     of the last write (async-corruption signature);
 *   - two strikes on one store => learned skip, monotonic (cfg reset=1 only
 *     way back). One strike absorbs false positives (e.g. tile killed by
 *     hand at the exact pending moment);
 *   - a COMPLETED export advances the auto level (cap 3: reads on MOUNTED
 *     partitions are never automatic). cfg level=N pins the level and only
 *     disables the advance - blame/learned keep working either way.
 */
#include <string.h>
#include <stdlib.h>
#include "spstate.h"

static void cpy(char *d, int n, const char *s)
{
    int i = 0;
    if (n <= 0) return;
    for (; s[i] && i < n - 1; i++) d[i] = s[i];
    d[i] = 0;
}

int sp_norm_name(const char *in, char *out, int n)
{
    int i = 0, o = 0;
    if (n <= 0) return 0;
    for (; in[i] && o < n - 1; i++) {
        char c = in[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        out[o++] = c;
    }
    if (o > 0 && out[o - 1] == '_') o--;   /* sanitized ':' artifact */
    out[o] = 0;
    return o;
}

static int list_add(char arr[SP_MAX][SP_NAME], int *count, const char *name)
{
    int i;
    for (i = 0; i < *count; i++)
        if (strncmp(arr[i], name, SP_NAME) == 0) return 0;
    if (*count >= SP_MAX) return 0;
    cpy(arr[*count], SP_NAME, name);
    (*count)++;
    return 1;
}

void sp_reset(SPSTATE *s) { memset(s, 0, sizeof(*s)); }

int sp_learned_hit(const SPSTATE *s, const char *store)
{
    char norm[SP_NAME];
    int i;
    sp_norm_name(store, norm, SP_NAME);
    for (i = 0; i < s->learned_n; i++)
        if (strncmp(s->learned[i], norm, SP_NAME) == 0) return 1;
    return 0;
}

/* ---------------- parse / serialize ---------------- */

static char *next_line(char **pp)
{
    char *ln = *pp, *p = ln;
    if (!*p) return 0;
    while (*p && *p != '\n') p++;
    if (*p) *p++ = 0;
    *pp = p;
    return ln;
}

/* CE7-safe numeric emit (no snprintf in the WEC7 CRT) */
static int em_u(unsigned v, char *d)          /* decimal out, returns len */
{
    char t[12];
    int n = 0, i;
    if (!v) { d[0] = '0'; return 1; }
    while (v) { t[n++] = (char)('0' + v % 10); v /= 10; }
    for (i = 0; i < n; i++) d[i] = t[n - 1 - i];
    return n;
}
static int em_i(int v, char *d)
{
    if (v < 0) { d[0] = '-'; return 1 + em_u((unsigned)(-(long)v), d + 1); }
    return em_u((unsigned)v, d);
}
static unsigned pa_u(const char *s)          /* decimal parse (no strtoul) */
{
    unsigned v = 0;
    while (*s == ' ') s++;
    while (*s >= '0' && *s <= '9') v = v * 10u + (unsigned)(*s++ - '0');
    return v;
}
static void em_s(char *d, int cap, int *o, const char *s)
{
    int i = 0;
    while (s[i] && *o < cap - 1) d[(*o)++] = s[i++];
}

static int key_is(const char *ln, const char *key, const char **val)
{
    int k = (int)strlen(key);
    if (strncmp(ln, key, k) != 0 || ln[k] != '=') return 0;
    *val = ln + k + 1;
    return 1;
}

int sp_parse(SPSTATE *s, const char *text)
{
    char buf[1024];
    char *pp, *ln;
    int saw = 0;

    cpy(buf, (int)sizeof(buf), text);
    pp = buf;
    while ((ln = next_line(&pp)) != 0) {
        const char *v;
        while (*ln == ' ' || *ln == '\r' || *ln == '\t') ln++;
        if (strncmp(ln, "spstate v1", 10) == 0) { saw = 1; continue; }
        if (key_is(ln, "level", &v))     { s->level = atoi(v); continue; }
        if (key_is(ln, "deaths", &v))    { s->deaths = atoi(v); continue; }
        if (key_is(ln, "complete", &v))  { s->complete = atoi(v); continue; }
        if (key_is(ln, "last_tick", &v)) { s->last_tick = pa_u(v); continue; }
        if (key_is(ln, "learned", &v)) {
            char tok[SP_NAME];
            const char *p = v;
            while (*p) {
                int j = 0;
                while (*p == ',' || *p == ' ') p++;
                while (*p && *p != ',' && j < SP_NAME - 1) tok[j++] = *p++;
                tok[j] = 0;
                if (j > 0) {
                    char norm[SP_NAME];
                    sp_norm_name(tok, norm, SP_NAME);
                    list_add(s->learned, &s->learned_n, norm);
                }
                while (*p && *p != ',') p++;
            }
            continue;
        }
        if (key_is(ln, "strike", &v)) {
            const char *c = strchr(v, ':');
            if (c) {
                char nm[SP_NAME], norm[SP_NAME];
                int j = 0;
                while (v < c && j < SP_NAME - 1) nm[j++] = *v++;
                nm[j] = 0;
                sp_norm_name(nm, norm, SP_NAME);
                if (s->strike_n < SP_MAX) {
                    cpy(s->strike_name[s->strike_n], SP_NAME, norm);
                    s->strike_cnt[s->strike_n] = atoi(c + 1);
                    s->strike_n++;
                }
            }
            continue;
        }
        if (key_is(ln, "pending", &v)) {
            /* "op[ store[ part]]" space-split, manual (no sscanf on trimmed CE) */
            const char *p = v;
            int f = 0;
            s->pending_op[0] = s->pending_store[0] = s->pending_part[0] = 0;
            while (*p && f < 3) {
                char *dst = f == 0 ? s->pending_op : (f == 1 ? s->pending_store : s->pending_part);
                int j = 0;
                while (*p == ' ' || *p == '\t') p++;
                while (*p && *p != ' ' && *p != '\r' && j < SP_NAME - 1) dst[j++] = *p++;
                dst[j] = 0;
                if (j > 0) {
                    if (f == 1) {
                        char nm[SP_NAME];
                        sp_norm_name(dst, nm, SP_NAME);
                        cpy(dst, SP_NAME, nm);
                    }
                    f++;
                }
                else break;
            }
            continue;
        }
        if (key_is(ln, "esc", &v)) {
            const char *at = strchr(v, '@');
            if (at && s->esc_n < SP_MAX) {
                char nm[SP_NAME], norm[SP_NAME];
                int j = 0;
                while (v < at && j < SP_NAME - 1) nm[j++] = *v++;
                nm[j] = 0;
                sp_norm_name(nm, norm, SP_NAME);
                cpy(s->esc_name[s->esc_n], SP_NAME, norm);
                s->esc_tick[s->esc_n] = pa_u(at + 1);
                s->esc_n++;
            }
            continue;
        }
        /* unknown keys ignored forward-compat */
    }
    s->valid = saw;
    return saw;
}

int sp_serialize(const SPSTATE *s, char *out, int n)
{
    char buf[1024];
    int o = 0, i;
    em_s(buf, (int)sizeof(buf), &o, "spstate v1\nlevel=");
    o += em_i(s->level, buf + o);
    em_s(buf, (int)sizeof(buf), &o, "\ndeaths=");
    o += em_i(s->deaths, buf + o);
    em_s(buf, (int)sizeof(buf), &o, "\ncomplete=");
    o += em_i(s->complete, buf + o);
    em_s(buf, (int)sizeof(buf), &o, "\n");
    if (s->learned_n) {
        em_s(buf, (int)sizeof(buf), &o, "learned=");
        for (i = 0; i < s->learned_n; i++) {
            if (i) em_s(buf, (int)sizeof(buf), &o, ",");
            em_s(buf, (int)sizeof(buf), &o, s->learned[i]);
        }
        em_s(buf, (int)sizeof(buf), &o, "\n");
    }
    for (i = 0; i < s->strike_n; i++) {
        em_s(buf, (int)sizeof(buf), &o, "strike=");
        em_s(buf, (int)sizeof(buf), &o, s->strike_name[i]);
        em_s(buf, (int)sizeof(buf), &o, ":");
        o += em_i(s->strike_cnt[i], buf + o);
        em_s(buf, (int)sizeof(buf), &o, "\n");
    }
    if (s->pending_op[0]) {
        em_s(buf, (int)sizeof(buf), &o, "pending=");
        em_s(buf, (int)sizeof(buf), &o, s->pending_op);
        if (s->pending_store[0]) {
            em_s(buf, (int)sizeof(buf), &o, " ");
            em_s(buf, (int)sizeof(buf), &o, s->pending_store);
        }
        if (s->pending_part[0]) {
            em_s(buf, (int)sizeof(buf), &o, " ");
            em_s(buf, (int)sizeof(buf), &o, s->pending_part);
        }
        em_s(buf, (int)sizeof(buf), &o, "\n");
    }
    for (i = 0; i < s->esc_n; i++) {
        em_s(buf, (int)sizeof(buf), &o, "esc=");
        em_s(buf, (int)sizeof(buf), &o, s->esc_name[i]);
        em_s(buf, (int)sizeof(buf), &o, "@");
        o += em_u(s->esc_tick[i], buf + o);
        em_s(buf, (int)sizeof(buf), &o, "\n");
    }
    em_s(buf, (int)sizeof(buf), &o, "last_tick=");
    o += em_u(s->last_tick, buf + o);
    em_s(buf, (int)sizeof(buf), &o, "\n");
    cpy(out, n, buf);
    return (int)strlen(out);
}

/* ---------------- session markers ---------------- */

void sp_note_pending(SPSTATE *s, const char *op, const char *store,
                     const char *part, unsigned tick)
{
    cpy(s->pending_op, SP_NAME, op);
    sp_norm_name(store, s->pending_store, SP_NAME);
    cpy(s->pending_part, SP_NAME, part);
    s->last_tick = tick;
}

void sp_note_escal_done(SPSTATE *s, const char *store, unsigned tick)
{
    char norm[SP_NAME];
    sp_norm_name(store, norm, SP_NAME);
    if (s->esc_n >= SP_MAX) {                     /* drop oldest */
        int i;
        for (i = 1; i < SP_MAX; i++) {
            cpy(s->esc_name[i - 1], SP_NAME, s->esc_name[i]);
            s->esc_tick[i - 1] = s->esc_tick[i];
        }
        s->esc_n = SP_MAX - 1;
    }
    cpy(s->esc_name[s->esc_n], SP_NAME, norm);
    s->esc_tick[s->esc_n] = tick;
    s->esc_n++;
    /* session coverage stays closed: the next thing that can kill us is the
     * store-enumeration call itself */
    cpy(s->pending_op, SP_NAME, "NextStore");
    s->pending_store[0] = 0;
    s->pending_part[0] = 0;
    s->last_tick = tick;
}

void sp_note_census_done(SPSTATE *s, unsigned tick)
{
    cpy(s->pending_op, SP_NAME, "export");
    s->pending_store[0] = 0;
    s->pending_part[0] = 0;
    s->last_tick = tick;
}

/* QU review (H): NOR-lane marker. Store-less on purpose - the nor step is
 * gated by explicit human consent (cfg nor=1), so a death inside it is an
 * accepted risk of that step, NOT evidence against a store. While pending_op
 * is "NorStep", sp_apply_death counts the death but blames nobody: without
 * this exemption, a collateral kernel death in nor.c would strike the ring
 * stores from the census (still inside SP_BLAME_MS), learned-skip a healthy
 * DSK0, and silently kill the rd= goal path until cfg reset=1. */
void sp_note_nor_start(SPSTATE *s, unsigned tick)
{
    cpy(s->pending_op, SP_NAME, "NorStep");
    s->pending_store[0] = 0;
    s->pending_part[0] = 0;
    s->last_tick = tick;
}

/* ---------------- death / blame ---------------- */

static void sp_strike1(SPSTATE *s, const char *norm)
{
    int i;
    if (sp_learned_hit(s, norm)) return;
    for (i = 0; i < s->strike_n; i++) {
        if (strncmp(s->strike_name[i], norm, SP_NAME) == 0) break;
    }
    if (i == s->strike_n) {
        if (s->strike_n >= SP_MAX) return;
        cpy(s->strike_name[i], SP_NAME, norm);
        s->strike_cnt[i] = 0;
        s->strike_n++;
    }
    s->strike_cnt[i]++;
    if (s->strike_cnt[i] >= 2) {
        list_add(s->learned, &s->learned_n, norm);
        /* compact strike list */
        for (; i < s->strike_n - 1; i++) {
            cpy(s->strike_name[i], SP_NAME, s->strike_name[i + 1]);
            s->strike_cnt[i] = s->strike_cnt[i + 1];
        }
        s->strike_n--;
    }
}

int sp_apply_death(SPSTATE *s, char blamed[SP_MAX][SP_NAME])
{
    int nb = 0, i;

    if (s->pending_op[0]
        && strncmp(s->pending_op, "NorStep", SP_NAME) != 0) {
        /* "NorStep" exemption: consented-risk death (see sp_note_nor_start).
         * Death still counts, ring still resets below - only blame skipped. */
        if (s->pending_store[0]) {
            cpy(blamed[nb++], SP_NAME, s->pending_store);
        }
        for (i = 0; i < s->esc_n && nb < SP_MAX; i++) {
            unsigned dt = s->last_tick - s->esc_tick[i];   /* wrap-safe */
            int dup = 0, j;
            if (dt > SP_BLAME_MS) continue;
            for (j = 0; j < nb; j++)
                if (strncmp(blamed[j], s->esc_name[i], SP_NAME) == 0) { dup = 1; break; }
            if (!dup) cpy(blamed[nb++], SP_NAME, s->esc_name[i]);
        }
    }
    for (i = 0; i < nb; i++) sp_strike1(s, blamed[i]);
    s->deaths++;
    s->pending_op[0] = 0;
    s->pending_store[0] = 0;
    s->pending_part[0] = 0;
    s->esc_n = 0;
    return nb;
}
