// SPDX-License-Identifier: MIT
//! src/model.rs on a PC: every lock of the shipped app's tools/host_test.c
//! ::test_ui_model, ported case for case so the two sides stay greppable
//! against each other. Runs via ihu_look.rust (plain `rustc --test`, no Cargo,
//! no Slint) - the model must stay portable core-only Rust for that.

extern crate alloc;
#[path = "../src/model.rs"]
mod model;
#[path = "../src/status.rs"]
mod status;
#[path = "../src/bars.rs"]
mod bars;
use model::*;

const TT: i32 = 318; // fake tile.top() (IHU_NEW)

// ---- geometry sanity: every row visible - scroll is retired (QY dead arrows) ----
#[test]
fn ui_geometry_locks() {
    assert!(SPUI_VISIBLE >= SPUI_ROWS, "ui: every row visible - scroll retired (QY dead-arrow finding)");
    assert!(SPUI_BTN_Y + SPUI_BTN_H <= 587, "ui: buttons fit the SMALLER tile variant (587px)");
    // RA touch-edge locks: the control row inside the proven band (field: nothing
    // above y~822 ever missed; 840+ under-reports on this digitizer).
    assert!(334 + SPUI_BTN_Y <= 822, "ui: RA button band starts within proven touch zone (oldHmi)");
    assert!(318 + SPUI_BTN_Y <= 822, "ui: RA button band starts within proven touch zone (newHmi)");
    assert!(SPUI_ROW_H >= 40 && SPUI_BTN_H >= 72, "ui: glove-sized rows (>=40) and grown button (>=72)");
}

// ---- tap grid: rows ----
#[test]
fn ui_tap_rows() {
    assert_eq!(spui_hit(400, TT + SPUI_LIST_TOP + 20, 0, TT, false), (SPUI_H_ROW, 0), "ui: tap first row -> row 0");
    assert_eq!(
        spui_hit(400, TT + SPUI_LIST_TOP + (SPUI_ROWS - 1) * SPUI_ROW_H + 20, 0, TT, false),
        (SPUI_H_ROW, SPUI_ROWS - 1),
        "ui: tap last row -> row 4"
    );
    assert_eq!(spui_hit(400, TT + SPUI_LIST_TOP - 1, 0, TT, false), (SPUI_H_NONE, -1), "ui: tap above list -> NONE");
    assert_eq!(
        spui_hit(400, TT + SPUI_LIST_TOP + SPUI_VISIBLE * SPUI_ROW_H, 0, TT, false).0,
        SPUI_H_NONE,
        "ui: tap below list -> NONE"
    );
    assert_eq!(spui_hit(10, TT + SPUI_LIST_TOP + 20, 0, TT, false).0, SPUI_H_NONE, "ui: tap left margin -> NONE");
    assert_eq!(spui_hit(760, TT + SPUI_LIST_TOP + 20, 0, TT, false).0, SPUI_H_NONE, "ui: tap right margin -> NONE");
}

// ---- tap grid: scroll clamp (retired to constant 0, math kept pure) ----
#[test]
fn ui_scroll_clamp() {
    assert_eq!(
        (spui_scroll_clamp(0, SPUI_ROWS), spui_scroll_clamp(1, SPUI_ROWS), spui_scroll_clamp(9, SPUI_ROWS), spui_scroll_clamp(-3, SPUI_ROWS)),
        (0, 0, 0, 0),
        "ui: scroll clamps to 0 (all rows visible)"
    );
    assert_eq!(spui_hit(400, TT + SPUI_LIST_TOP + 20, 5, TT, false), (SPUI_H_ROW, 0), "ui: scroll param cannot shift rows anymore");
}

// ---- tap grid: ONE control per screen (RC) ----
#[test]
fn ui_one_control_per_screen() {
    assert_eq!(spui_hit(60, TT + SPUI_BTN_Y + 30, 0, TT, false).0, SPUI_H_NONE, "ui: old-UP zone still dead (picker)");
    assert_eq!(spui_hit(140, TT + SPUI_BTN_Y + 30, 0, TT, true).0, SPUI_H_NONE, "ui: old-DOWN zone still dead (running)");
    for x in [200, 400, 480, 740] {
        assert_eq!(spui_hit(x, TT + SPUI_BTN_Y + 30, 0, TT, false).0, SPUI_H_START, "ui: picker band -> START (x={x})");
    }
    for x in [200, 480, 740] {
        assert_eq!(spui_hit(x, TT + SPUI_BTN_Y + 30, 0, TT, true).0, SPUI_H_CANCEL, "ui: running band -> CANCEL (x={x})");
    }
    assert_eq!(spui_hit(300, TT + SPUI_BTN_Y - 2, 0, TT, true).0, SPUI_H_NONE, "ui: above band -> NONE");
    assert_eq!(spui_hit(300, TT + SPUI_BTN_Y + SPUI_BTN_H, 0, TT, false).0, SPUI_H_NONE, "ui: below band -> NONE");
}

// ---- RA progress math ----
#[test]
fn ui_progress_math() {
    assert_eq!(
        (spui_permille(0, 100), spui_permille(1, 2), spui_permille(100, 100), spui_permille(200, 100), spui_permille(5, 0)),
        (0, 500, 1000, 1000, 0),
        "ui: permille math"
    );
    assert_eq!(
        (spui_eta_minutes(0, 100, 50), spui_eta_minutes(100, 100, 50), spui_eta_minutes(500, 1000, 600), spui_eta_minutes(1, 1000, 60)),
        (-1, -1, 10, 999),
        "ui: ETA math (unknown/exact/capped)"
    );
}

// ---- row toggle + subsumption semantics ----
#[test]
fn ui_toggle_and_subsume() {
    let all = row_b(0) | row_b(1) | row_b(2) | row_b(3) | row_b(4);
    assert_eq!(spui_toggle(all, SP_ROW_TAIL), all & !row_b(SP_ROW_TAIL), "ui: toggle unchecks tail");
    assert_eq!(spui_toggle(spui_toggle(all, SP_ROW_TAIL), SP_ROW_TAIL), all, "ui: toggle round-trips");
    assert_eq!((spui_toggle(all, -1), spui_toggle(all, 5)), (all, all), "ui: toggle out-of-range no-op");
    assert_eq!(spui_subsume(all), all & !row_b(SP_ROW_TAIL), "ui: subsume drops tail when eMMC checked");
    assert_eq!(spui_subsume(row_b(SP_ROW_EMMC) | row_b(SP_ROW_TAIL)), row_b(SP_ROW_EMMC), "ui: subsume eMMC+tail -> eMMC only");
    assert_eq!(spui_subsume(row_b(SP_ROW_TAIL)), row_b(SP_ROW_TAIL), "ui: subsume leaves standalone tail");
    assert_eq!(
        spui_subsume(row_b(SP_ROW_NOR) | row_b(SP_ROW_TAIL)),
        row_b(SP_ROW_NOR) | row_b(SP_ROW_TAIL),
        "ui: subsume leaves NOR+tail (tail standalone alongside NOR)"
    );
}

// ---- plan + INTEGRITY RULE (capture.txt only from a complete cap32 run) ----
#[test]
fn ui_plan_and_integrity() {
    assert_eq!(spui_plan(row_b(SP_ROW_NOR) | row_b(SP_ROW_EMMC)), SPUI_PLAN_CAP32, "ui: plan NOR+eMMC -> cap32");
    assert_eq!(
        spui_plan(row_b(SP_ROW_NOR) | row_b(SP_ROW_EMMC) | row_b(SP_ROW_TAIL)),
        SPUI_PLAN_CAP32,
        "ui: plan all raw -> cap32 (tail subsumed)"
    );
    assert_eq!(spui_plan(row_b(SP_ROW_TAIL)), SPUI_PLAN_TAIL, "ui: plan tail-only -> custom range");
    assert_eq!(spui_plan(row_b(SP_ROW_KEYS) | row_b(SP_ROW_FORE)), SPUI_PLAN_NONE, "ui: plan export-rows only -> NONE");
    assert_eq!(spui_plan(0), SPUI_PLAN_NONE, "ui: plan nothing -> NONE");
    assert!(spui_emits_catalog(row_b(SP_ROW_NOR)), "integrity: NOR set emits capture.txt");
    assert!(spui_emits_catalog(row_b(SP_ROW_EMMC) | row_b(SP_ROW_TAIL)), "integrity: eMMC(+tail subsumed) emits capture.txt");
    assert!(!spui_emits_catalog(row_b(SP_ROW_TAIL)), "integrity: tail-only NEVER emits capture.txt");
    assert!(!spui_emits_catalog(row_b(SP_ROW_KEYS)), "integrity: keys-only NEVER emits capture.txt");
}

// ---- custom tail range + 256 KiB chunk boundaries ----
#[test]
fn ui_tail_range_and_chunks() {
    let (sb, nb) = spui_tail_range(13434880, 512).expect("tail: 3.2 range exists");
    assert_eq!((sb, nb), (10747904u64 * 512, 1312 * 0x100000), "tail: 3.2 range 10747904..13434880 = 1312 MiB");
    assert_eq!(spui_chunk_count(nb, SPUI_CHUNK), 5248, "tail: 1312 MiB = 5248 exact 256KiB chunks");
    assert!(spui_tail_range(10747904, 512).is_none(), "tail: device ending AT region start refuses");
    assert_eq!(spui_tail_range(10747905, 512), Some((10747904u64 * 512, 512)), "tail: 1-sector tail");
    assert_eq!(
        (
            spui_chunk_count(512, SPUI_CHUNK),
            spui_chunk_count(SPUI_CHUNK as u64, SPUI_CHUNK),
            spui_chunk_count(SPUI_CHUNK as u64 + 1, SPUI_CHUNK)
        ),
        (1, 1, 2),
        "tail: chunk count rounds up"
    );
    assert_eq!(spui_chunk_count(1312 * 0x100000 - 1, SPUI_CHUNK), 5248, "tail: last chunk partially used");
}

// ---- free-space gate (spec D: cumulative total + 2 MiB), real START order:
// subsume first (TAIL never coexists with EMMC), then trim ----
#[test]
fn ui_space_trim() {
    let rb = [8 * 0x100000u64, 6560 * 0x100000, 1312 * 0x100000, 0, 0]; // NOR, eMMC, TAIL, keys, fore
    let (kept, dropped) = spui_space_trim(&rb, spui_subsume(7 | row_b(SP_ROW_KEYS)), 10 * 0x100000);
    assert_eq!(
        (kept, dropped),
        (row_b(SP_ROW_NOR) | row_b(SP_ROW_KEYS), row_b(SP_ROW_EMMC)),
        "space: 10MiB free keeps NOR, unchecks eMMC visibly, keeps keys"
    );
    let (kept, dropped) = spui_space_trim(&rb, spui_subsume(7 | row_b(SP_ROW_FORE)), 7000 * 0x100000);
    assert_eq!(
        (kept, dropped),
        (row_b(SP_ROW_NOR) | row_b(SP_ROW_EMMC) | row_b(SP_ROW_FORE), 0),
        "space: 7GiB free keeps NOR+eMMC (tail was subsumed, not counted)"
    );
    let (kept, dropped) = spui_space_trim(&rb, row_b(SP_ROW_TAIL), 1314 * 0x100000);
    assert_eq!((kept, dropped), (row_b(SP_ROW_TAIL), 0), "space: standalone tail fits 1314MiB free (1312+2 margin exactly)");
    let (kept, dropped) = spui_space_trim(&rb, row_b(SP_ROW_TAIL), 1313 * 0x100000);
    assert_eq!((kept, dropped), (0, row_b(SP_ROW_TAIL)), "space: 2MiB margin enforced (1313MiB free refuses 1312MiB tail)");
    let (kept, dropped) = spui_space_trim(&rb, 7, 0x100000);
    assert_eq!((kept, dropped), (0, 7), "space: tiny stick unchecks every raw row");
}

// ---- the narrator: golden strings from the shipped capture.c / probe.c ----
// These are the anti-drift defence: while the mock narrates, it must say what
// the car-proven C says; when the real engine arrives, the same goldens become
// the parity check against a replayed field log.
#[test]
fn status_goldens() {
    assert_eq!(status::eta_text(-1), "ETA ...", "eta: not computable yet");
    assert_eq!(status::eta_text(31), "ETA ~31 min", "eta: exact");
    assert_eq!(status::eta_text(999), "ETA >16h", "eta: beyond display range");
    assert_eq!(
        status::capture_line("12/27: emmc-011.bin", 432, 381, 31),
        "capturing 12/27: emmc-011.bin 43%\nsession 38%  ETA ~31 min",
        "RD two-line form, verbatim from capture.c cap_file_progress"
    );
    assert_eq!(
        status::capture_line("1/29: nor-full.bin", 0, 0, -1),
        "capturing 1/29: nor-full.bin 0%\nsession 0%  ETA ...",
        "first file, no rate yet"
    );
    assert_eq!(
        status::capture_line("29/29: capture.txt", 1000, 1000, 999),
        "capturing 29/29: capture.txt 100%\nsession 100%  ETA >16h",
        "final step, capped eta"
    );
    // fmt_hsize: whole MiB / KiB / B, probe.c rules
    assert_eq!(status::fmt_hsize(12582912), "12MiB", "hsize: NOR device");
    assert_eq!(status::fmt_hsize(0x3FFFFF), "3MiB", "hsize: truncating MiB");
    assert_eq!(status::fmt_hsize(0x400), "1KiB", "hsize: KiB floor");
    assert_eq!(status::fmt_hsize(0x3FF), "1023B", "hsize: below KiB");
    // picker row wording the engine fixture must keep (probe.c build_picker_rows)
    let emmc = 13434880u64 * 512;
    assert_eq!(
        alloc::format!("eMMC DSK0 {}->emmc-000..{}", status::fmt_hsize(emmc), (emmc + 0x10000000 - 1) / 0x10000000 - 1),
        "eMMC DSK0 6560MiB->emmc-000..25",
        "row: QZ 3.2 eMMC label, parts from 256MiB byte-ceil"
    );
    assert_eq!(
        alloc::format!("SWDL tail {} (subset eMMC)", status::fmt_hsize(1375731712)),
        "SWDL tail 1312MiB (subset eMMC)",
        "row: QZ tail label"
    );
}

// ---- ST_* machine with fake scan results ----
#[test]
fn ui_state_machine() {
    let all = 31;
    assert_eq!(spui_state_next(1, SPUI_EV_SCAN_DONE, SPUI_CAP_OFF, all), 2, "state: cap=off scan -> report/export -> done");
    assert_eq!(spui_state_next(1, SPUI_EV_SCAN_DONE, SPUI_CAP_AUTO, all), SP_ST_CAPTURE, "state: cap=auto scan -> straight to capture");
    assert_eq!(spui_state_next(1, SPUI_EV_SCAN_DONE, SPUI_CAP_PICK, all), SP_ST_TARGETS, "state: picker shown after scan (capture NEVER auto-starts)");
    assert_eq!(spui_state_next(SP_ST_TARGETS, SPUI_EV_START, SPUI_CAP_PICK, 0), SP_ST_TARGETS, "state: START with nothing selected stays on picker");
    assert_eq!(spui_state_next(SP_ST_TARGETS, SPUI_EV_START, SPUI_CAP_PICK, row_b(SP_ROW_KEYS)), SP_ST_CAPTURE, "state: START keys-only -> capture lane (export pass, no raw)");
    assert_eq!(spui_state_next(SP_ST_TARGETS, SPUI_EV_START, SPUI_CAP_PICK, row_b(SP_ROW_NOR)), SP_ST_CAPTURE, "state: START NOR -> capture");
    assert_eq!(spui_state_next(SP_ST_TARGETS, SPUI_EV_CANCEL, SPUI_CAP_PICK, all), 3, "state: picker CANCEL path cancels cleanly");
    assert_eq!(spui_state_next(SP_ST_CAPTURE, SPUI_EV_CANCEL, SPUI_CAP_PICK, all), 3, "state: cancel during capture -> cancelled");
    assert_eq!(spui_state_next(SP_ST_CAPTURE, SPUI_EV_CAP_DONE, SPUI_CAP_PICK, all), 2, "state: capture done -> done");
    assert_eq!(spui_state_next(1, SPUI_EV_CANCEL, SPUI_CAP_PICK, all), 3, "state: cancel during scan -> cancelled");
    assert_eq!(spui_state_next(SP_ST_TARGETS, SPUI_EV_SCAN_DONE, SPUI_CAP_PICK, all), SP_ST_TARGETS, "state: invalid transition is a no-op");
}

// ---- THE BAR CONTRACT (user 2026-12-31), single impl in bars.rs shared by the
// mock and the real C engine: top bar = overall progress of ALL targets, bottom
// = the CURRENT TASK. These three invariants are what the field review pinned. ----
const NOR: u64 = 12582912;
const FOREN: u64 = 15_693_519;

#[test]
fn bars_single_task_identical() {
    use bars::*;
    // NOR alone (with its catalogue): the two bars must match at EVERY walk tick.
    let b = Bars { caps: alloc::vec![NOR], cat: 4096, export: 0 };
    let d = b.data_total();
    assert_eq!(d, NOR, "single: data total is the one lane");
    assert_eq!(b.total(), 2 * NOR + 4096, "single: denominator = 2x capture + catalogue");
    let mut walk = 0;
    while walk <= b.total() {
        let task = b.task_perm(b.task_index(BAND_DATA, 0), walk);
        let sess = spui_permille(walk, b.total());
        assert_eq!(task, sess, "single task: bars identical at walk {walk}");
        walk += NOR / 8;
    }
    assert_eq!(b.task_perm(0, b.total()), 1000, "single task closes at 100%");
}

#[test]
fn bars_export_lanes_are_their_own_task() {
    use bars::*;
    // NOR + forensics: NOR's slice closes once its capture+verify+catalogue is
    // done, and the export task walks the remaining bytes (they do NOT stay glued).
    let b = Bars { caps: alloc::vec![NOR], cat: 4096, export: FOREN };
    let d = b.data_total();
    let nor_task = b.task_index(BAND_DATA, 0);
    assert_eq!(b.task_perm(nor_task, 2 * d + 4096), 1000, "export: NOR slice full at end of catalogue");
    assert_eq!(b.task_perm(b.task_index(BAND_EXPORT, 0), 2 * d + 4096), 0, "export: export bar starts empty after catalogue");
    let mid = 2 * d + 4096 + FOREN / 2;
    assert_eq!(b.task_perm(b.task_index(BAND_EXPORT, 0), mid), spui_permille(FOREN / 2, FOREN), "export: export bar tracks its own bytes");
    assert_eq!(b.task_perm(b.task_index(BAND_EXPORT, 0), b.total()), 1000, "export: export bar closes");
    // two tasks NOR + eMMC: one full while the other is only partway (field wording).
    let emmc = 13434880u64 * 512;
    let b = Bars { caps: alloc::vec![NOR, emmc], cat: 4096, export: 0 };
    let d = b.data_total();
    // at the moment the raw pass reaches the end of eMMC capture (NOR already done + verify),
    // NOR's proportional slice is full and eMMC's is full too; check partway through verify:
    let partway = d + d / 2; // half of the verify pass done
    assert_eq!(b.task_perm(0, partway), spui_permille(NOR + (NOR / 2), 2 * NOR), "two: NOR verify proportional");
    // the u128 proportional term must not wrap on eMMC-sized products (6.5 GiB x bytes):
    assert!(b.task_perm(1, 2 * d + 4096) == 1000, "two: eMMC closes, no u64 wrap in verify term");
}

#[test]
fn bars_task_index_routes_bands() {
    use bars::*;
    let b = Bars { caps: alloc::vec![NOR, 1312 * 0x100000], cat: 4096, export: FOREN };
    assert_eq!(b.task_index(BAND_VERIFY, 0), 1, "bands: verify shows the last raw task");
    assert_eq!(b.task_index(BAND_CATALOG, 0), 1, "bands: catalogue shows the last raw task");
    assert_eq!(b.task_index(BAND_EXPORT, 0), 2, "bands: export is its own task after the raw lanes");
    assert_eq!(b.n_tasks(), 3, "bands: 2 raw + 1 export");
    assert!(Bars::default().empty(), "bands: empty bars idle");
}

#[test]
fn bars_nor_forensics_only_sweep() {
    // The SL field run (2027-01-02) selected NOR + forensics with NO tail and
    // no eMMC - mask 0x10001, a walk shape the car had never run: one raw lane,
    // the catalogue riding it, the export lane after, in case 1 where the
    // bridge remap is the plain min(2*data). The session froze seconds after
    // START and the stick stayed silent on what the UI did next, so this locks
    // the whole coordinate path this selection can reach - every task route,
    // every walk edge - panic-free and 0..=1000 by construction.
    use bars::*;
    let b = Bars { caps: alloc::vec![NOR], cat: 4096, export: FOREN };
    let d = b.data_total();                       // == NOR alone
    let base = 2 * d + b.cat;
    // the tick's roster for this mask: nor-full.bin, verify pass, capture.txt,
    // forensics export (cum over file bytes, walk in Bars coordinates)
    let cum = alloc::vec![d, 2 * d, 2 * d + 4096, base + FOREN];
    let task_of = alloc::vec![(BAND_DATA << 4) as u8, (BAND_VERIFY << 4) as u8,
                              (BAND_CATALOG << 4) as u8, (BAND_EXPORT << 4) as u8];
    let edges = alloc::vec![0u64, 1, d / 2, d - 1, d, d + d / 2, 2 * d - 1, 2 * d,
                            2 * d + 1, 2 * d + 4096, base - 1, base, base + 1,
                            base + FOREN / 2, base + FOREN - 1, base + FOREN,
                            base + FOREN + 1, 1 << 40, u64::MAX];
    for w in edges.iter().copied() {
        let walk = w.min(2 * d);                  // what remap case 1 returns
        let cur = cum.iter().position(|&c| walk < c).unwrap_or(cum.len());
        let e = if cur < task_of.len() { task_of[cur] } else { (BAND_CATALOG << 4) as u8 };
        let p = b.task_perm(b.task_index((e >> 4) as u8, (e & 0xF) as usize), walk);
        assert!((0..=1000).contains(&p), "nor+fore sweep: perm {p} out of range at walk {w}");
    }
    // a coarse sweep of the whole coordinate space too, not only the edges
    let mut w = 0u64;
    while w < base + FOREN {
        let cur = cum.iter().position(|&c| w < c).unwrap_or(cum.len());
        let e = if cur < task_of.len() { task_of[cur] } else { (BAND_CATALOG << 4) as u8 };
        let p = b.task_perm(b.task_index((e >> 4) as u8, (e & 0xF) as usize), w);
        assert!((0..=1000).contains(&p), "nor+fore sweep: coarse perm {p} at {w}");
        w += (base + FOREN) / 4096;
    }
    // the routes no walk reaches but the C could still report: every band x lane
    for band in 0..5u8 {
        for lane in 0..4usize {
            let p = b.task_perm(b.task_index(band, lane), 2 * d + 4096 + FOREN);
            assert!((0..=1000).contains(&p), "nor+fore routes: perm at band {band} lane {lane}");
        }
    }
}
