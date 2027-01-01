/* SPDX-License-Identifier: GPL-3.0-only
 * The C<->Rust seam for the real capture engine (plan E2/E3). The vendored
 * production engine keeps its own globals exactly as the QZ run ran them;
 * this header adds ONLY the read surface the Slint UI polls, plus the few
 * entry points that replace what main.cpp did on the production side.
 *
 * Threading: everything here is called from the GUI thread (Rust, via
 * Hooks::tick / button handlers). The engine worker is one CreateThread;
 * every cross-thread scalar it touches is a volatile LONG written with
 * Interlocked* (production doctrine, probe.c), so a torn read here is
 * structurally impossible: the snapshot copies single words and copies the
 * strings under the same spin-lock the worker's ui_status uses.
 *
 * Progress model (deliberate): the snapshot carries NO task/bar structure.
 * The BAR CONTRACT is bars.rs - one implementation, both backends. Rust
 * derives (band, lane) from the same roster the mock builds (step index +
 * walk bytes) and computes permilles through it; the engine only owes
 * "which file, how far" exactly like g_probe_step/g_probe_sperm always did. */
#ifndef SPROBE_UI_SNAP_H
#define SPROBE_UI_SNAP_H

#ifdef __cplusplus
extern "C" {
#endif

#define SPUI_ROWS_N   5
#define SPUI_LABELW  96                    /* == SPUI_TEXTW (sp.h) exactly:
                                            * the row line IS production's
                                            * text, tags like ' !space' and */
#define SPUI_NOTEW   8                     /* the Rust side splits nothing */

typedef struct {
    /* state machine: the g_probe_state values themselves (SP_ST_* in sp.h) */
    int state;
    int step, total;            /* census step, then cap32 file step (RA)    */
    int sperm, fperm;           /* session / current-file permille (RA)      */

    /* picker truth as the C sees it (production build_picker_rows output).
     * label carries the whole row line incl. the ' !space' tag; availability
     * is g_avail_mask - rows the scan cannot serve stay unchecked+untapped. */
    int  avail_mask;
    int  picker_mask;
    int  row_checked[SPUI_ROWS_N];        /* mask bits, flattened            */
    int  row_available[SPUI_ROWS_N];      /* avail bits, flattened           */
    char row_text[SPUI_ROWS_N][SPUI_LABELW];

    /* narration: the verbatim C lines (ui_status multi-line, ui_result) */
    char status[256];
    char result[256];

    /* worker life: 1 while the thread runs; 0 after its final state landed */
    int  running;

    /* ---- BAR CONTRACT inputs (bars.rs stays the single implementation) -----
     * The engine publishes the DEVICE geometry and the session byte cursor;
     * Rust rebuilds the exact roster()/task layout with these REAL sizes
     * (the mock does the same with its fixture constants), so the two bars
     * are computed identically in both backends - never here. */
    int  plan;                      /* spui_plan(mask): NONE/CAP32/TAIL      */
    unsigned int dsk_sectors;       /* 0 when the scan had no DSK0 geometry  */
    unsigned int dsk_bps;           /* 512 or 0                              */
    unsigned long long nor_bytes;   /* DRF1 device oracle (0 if no NOR row)  */
    unsigned long long fore_bytes;  /* sys_* harvest total (forensics task)  */
    unsigned long long sess_done;   /* bytes walked incl. the verify pass    */
    unsigned long long sess_total;  /* the C's session denominator           */
} SpuiSnap;

/* Entry points (engine_bridge.c). All callable from the GUI thread only. */
int  spui_eng_select(void);         /* 0 real (default) / 1 stick 'mock' /
                                     * 2 mock by simulator tell (the kit's
                                     * GetModuleFileNameW reports \SD2\APL\
                                     * OpenIHU\; the sim has no census
                                     * imports) / 3 stick 'real' overrides */
void spui_eng_start_thread(void);   /* the one-time probe_thread kick        */
                                    /* no relaunch: one capture per process,
                                     * like the field tool (see bridge note) */
void spui_eng_toggle(int row);      /* honored only while state==SP_ST_TARGETS
                                     * and only on available rows (fail-
                                     * visible, exactly production)          */
void spui_eng_request_start(void);  /* the START latch (g_start_req)         */
void spui_eng_abort_capture(void);  /* in-app CANCEL (g_cap_abort)           */
void spui_eng_cancel(void);         /* shell exit: g_cancel (production law) */
void spui_eng_poll(SpuiSnap *out);  /* lock-held copy, cheap                 */

#ifdef __cplusplus
}
#endif
#endif
