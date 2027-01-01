/* spstate.h - crash-aware auto-ladder state (QL). See spstate.c for rules.
 * Pure C: shared by store.c (UNICODE TU) and the host harness. */
#ifndef SPSTATE_H
#define SPSTATE_H

#define SP_NAME   24
#define SP_MAX    8
#define SP_BLAME_MS 5000u   /* async-corruption blame window */

typedef struct {
    int  valid;                        /* parsed/read a state file          */
    int  level;                        /* next level to run (auto ladder)   */
    int  deaths;                       /* unclean ends observed             */
    int  complete;                     /* exported at max level             */
    char learned[SP_MAX][SP_NAME];     /* learned-skip stores (normalized)  */
    int  learned_n;
    char strike_name[SP_MAX][SP_NAME]; /* pending-blame strikes             */
    int  strike_cnt[SP_MAX];
    int  strike_n;
    char pending_op[SP_NAME];          /* non-empty = session in flight     */
    char pending_store[SP_NAME];
    char pending_part[SP_NAME];
    char esc_name[SP_MAX][SP_NAME];    /* escalation completion ring        */
    unsigned esc_tick[SP_MAX];
    int  esc_n;
    unsigned last_tick;
} SPSTATE;

void sp_reset(SPSTATE *s);
int  sp_parse(SPSTATE *s, const char *text);          /* 1 = saw spstate v1 */
int  sp_serialize(const SPSTATE *s, char *out, int n);

void sp_note_pending(SPSTATE *s, const char *op, const char *store,
                     const char *part, unsigned tick);
void sp_note_census_done(SPSTATE *s, unsigned tick);
void sp_note_escal_done(SPSTATE *s, const char *store, unsigned tick);
void sp_note_nor_start(SPSTATE *s, unsigned tick);  /* consented-risk marker */

/* unclean end detected at boot: blame = pending store (if any) + every ring
 * store completed within SP_BLAME_MS of last_tick. strike+1 each, promote to
 * learned at 2. Returns number blamed, fills blamed[] (normalized names).
 * EXEMPTION: pending_op "NorStep" (cfg nor=1 consented risk) counts the
 * death but blames no store. */
int  sp_apply_death(SPSTATE *s, char blamed[SP_MAX][SP_NAME]);

int  sp_learned_hit(const SPSTATE *s, const char *store);   /* normalizes  */
int  sp_norm_name(const char *in, char *out, int n);        /* upper, drop trailing '_' */

#endif
