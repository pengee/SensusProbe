// SPDX-License-Identifier: GPL-3.0-only
//! THE SEAM, two backends behind one contract (state.slint + these narration
//! strings, nothing else crosses): the REAL one polls the vendored C capture
//! engine (engine_bridge.c over the byte-staged QZ-proven worker), the MOCK
//! replays the QZ car's session shapes deterministically (fixture geometry
//! below) for the simulator and the field-validated look of every bar.
//! Real is the default; 'mock' in SensusprobeUi-engine.txt at a stick root
//! forces the fixture (spui_eng_select) - the sim scenes plant that file.
//! Both share bars.rs: the task-bar contract has ONE implementation.
//! All of this runs on the GUI thread (shell.rs rule); the real engine's IO
//! lives behind poll() on its own worker thread (probe_thread).
//!
//! Mock fixture = the 2026-12-27 QZ field run: DSK0 13434880 sectors x 512,
//! tail from LBA 10747904, NOR DRF1 device 12582912 B, parts of 256 MiB.
//! The mock is deliberately honest about shape: subsume at START, CANCEL only
//! at file boundaries, verify pass counted into the session, capture.txt only
//! from a cap32 plan (the integrity rule), fail-visible unavailable rows.

use alloc::{format, rc::Rc, string::String, vec, vec::Vec};
use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::bars::{Bars, BAND_CATALOG, BAND_DATA, BAND_EXPORT, BAND_VERIFY};
use crate::model::{self as m, row_b};
use crate::shell::{log, now};
use crate::status;
use crate::{App, Main, SpRow, State};

// timeline of the mock, ms
const SCAN_MS: u32 = 1200;
const HARVEST_MS: u32 = 1000; // KEYS consent walk
const REPORT_MS: u32 = 500;
const CAPTURE_MS: u32 = 8000;
const NARRATE_MS: u32 = 400; // ~ the C's per-16-MiB rhythm, time-compressed

const NOR_BYTES: u64 = 12582912;
// the real QZ harvest export was 15,693,519 B (DONE.txt + 52 files) - the
// forensics/keys export lane streams about that, and it is its own task:
// its bytes, no verify doubling (SF field run: NOR+forensics must NOT show
// one silent task - the SF walk had no forensics pass at all)
const FOREN_BYTES: u64 = 15_693_519;
const SECTORS: u32 = 13434880; // 3.2 DSK0
const BPS: u32 = 512;
const PART_BYTES: u64 = 256 * 0x100000;

#[derive(PartialEq, Clone, Copy)]
enum Phase { Scan, Harvest, Report, Capture, Done }

struct RowData { label: String, checked: bool, available: bool, note: String }

struct Engine {
    phase: Phase,
    phase_at: u32,          // tick the phase started
    state: i32,             // the exposed g_probe_state value
    rows: Vec<RowData>,
    files: Vec<(String, u64)>,   // the closed-set roster, in step order
    cum: Vec<u64>,          // running totals, cum[i] = end of file i
    // task bars (UI contract, user 2026-12-31) are computed by bars.rs - THE
    // single implementation shared with the real C engine, so the two backends
    // can never drift. The mock only maps each walked file to a (band, lane)
    // and calls into Bars; see bars.rs for the raw/verify/catalogue/export layout.
    bars: Bars,
    task_of: Vec<u8>,       // per file: band<<4 | lane, feeding Bars::task_index
    sess_total: u64,
    sess_done: u64,
    cur: usize,             // index into files
    step_total: usize,
    abort: bool,
    narrated_at: u32,
    status: String,
    result: String,
}

impl Engine {
    fn new() -> Engine {
        // QZ fixture rows, wording verbatim from probe.c build_picker_rows;
        // forensics was empty in the field -> unchecked, unavailable.
        let emmc_bytes = SECTORS as u64 * BPS as u64;
        let tail_bytes = m::spui_tail_range(SECTORS, BPS).map(|(_, b)| b).unwrap_or(0);
        let parts = (emmc_bytes + PART_BYTES - 1) / PART_BYTES;
        let rows = vec![
            RowData { label: "NOR DRF1 full device 12MiB".into(), checked: true, available: true, note: String::new() },
            RowData {
                label: format!("eMMC DSK0 {}->emmc-000..{}", status::fmt_hsize(emmc_bytes), parts - 1),
                checked: true, available: true, note: String::new(),
            },
            RowData {
                label: format!("SWDL tail {} (subset eMMC)", status::fmt_hsize(tail_bytes)),
                checked: true, available: true, note: String::new(),
            },
            RowData { label: "Backup keys (walks @START)".into(), checked: true, available: true, note: String::new() },
            // the C offers the export lane always (it is the walk at START that
            // may find nothing) - SD field note: permanently greying it out read
            // as a broken row, so the mock keeps it selectable, just off
            RowData { label: "Forensics nothing harvested".into(), checked: false, available: true, note: String::new() },
        ];
        Engine {
            phase: Phase::Scan, phase_at: now(), state: 1, rows,
            files: Vec::new(), cum: Vec::new(),
            bars: Bars::default(), task_of: Vec::new(),
            sess_total: 0, sess_done: 0,
            cur: 0, step_total: 0, abort: false, narrated_at: 0,
            status: "scanning the unit...".into(), result: String::new(),
        }
    }

    fn mask(&self) -> i32 {
        let mut mask = 0;
        for (i, r) in self.rows.iter().enumerate() {
            if r.checked { mask |= row_b(i as i32); }
        }
        mask
    }

    fn set_checked(&mut self, i: usize, on: bool) {
        self.rows[i].checked = on;
    }

    fn start(&mut self) {
        let mask = self.mask();
        let next = m::spui_state_next(self.state, m::SPUI_EV_START, m::SPUI_CAP_PICK, mask);
        if next == self.state {
            return; // nothing selected: the picker stays (the tap is the answer)
        }
        // START order, as the C: subsume first and write the mask back visibly,
        // then the free-space gate sees the subsumed mask, then the phase run.
        let plan = m::spui_plan(mask);
        let mask = m::spui_subsume(mask);
        if mask != self.mask() {
            self.set_checked(m::SP_ROW_TAIL as usize, false);
            self.rows[m::SP_ROW_TAIL as usize].note = "inside eMMC".into();
        }
        let row_bytes = self.row_bytes();
        let (kept, dropped) = m::spui_space_trim(&row_bytes, mask, 32 * 0x10000000);
        for i in [m::SP_ROW_NOR, m::SP_ROW_EMMC, m::SP_ROW_TAIL] {
            if dropped & row_b(i) != 0 {
                self.set_checked(i as usize, false);
                self.rows[i as usize].note = "!space".into();
            }
        }
        self.abort = false;
        self.sess_done = 0;
        self.cur = 0;
        self.result = String::new();
        if kept & row_b(m::SP_ROW_KEYS) != 0 {
            self.phase = Phase::Harvest;
            self.status = "harvesting backup keys (picker consent)...".into();
        } else {
            self.phase = Phase::Report;
            self.status = "writing report...".into();
        }
        self.phase_at = now();
        self.state = next;
        if plan == m::SPUI_PLAN_NONE {
            // export rows only: no raw lane, the export pass alone answers
            self.files = Vec::new();
        } else {
            self.files = roster(kept, plan);
        }
        self.cum = Vec::new();
        let mut run = 0;
        for (_, b) in self.files.iter() { run += b; self.cum.push(run); }
        self.sess_total = run;
        self.step_total = self.files.len();
        self.bars = Bars::default();   // start() runs again after "New run"
        let (bars, task_of) = bars_from_roster(&self.files);
        self.bars = bars;
        self.task_of = task_of;
        // what the run DECIDED to walk, in the log (field question SG run: the
        // per-file narration is screen-only verbatim C, so the stick log could
        // not say whether SWDL was walked - mask bits are the picker rows,
        // 0 NOR, 1 eMMC, 2 tail, 3 keys, 4 forensics, after subsume + trim)
        log(&format!("[ui] plan: mask {:#07x}, {} walked, {} tasks", kept, self.files.len(), self.bars.n_tasks()));
    }

    /// the task bar for the current walk position, computed by Bars (the layout
    /// and the single-task invariants live there; the mock just says which band
    /// and lane the walked file is in).
    fn task_perm(&self) -> i32 {
        if self.bars.empty() { return 0 }
        let (band, lane) = self.cur_band_lane();
        let t = self.bars.task_index(band, lane);
        self.bars.task_perm(t, self.sess_done)
    }

    /// band<<4 | lane for the walked file; past the last boundary the session is
    /// complete and the last slice stands (the C cap_progress never prints N+1/N)
    fn cur_band_lane(&self) -> (u8, usize) {
        if self.files.is_empty() { return (BAND_DATA, 0) }
        let e = if self.cur < self.task_of.len() { self.task_of[self.cur] } else { BAND_CATALOG << 4 };
        ((e >> 4) as u8, (e & 0xF) as usize)
    }

    fn row_bytes(&self) -> [u64; m::SPUI_ROWS as usize] {
        let emmc = SECTORS as u64 * BPS as u64;
        let tail = m::spui_tail_range(SECTORS, BPS).map(|(_, b)| b).unwrap_or(0);
        [NOR_BYTES, emmc, tail, 2 * 0x100000, 0]
    }

    fn cancel(&mut self) {
        if m::spui_state_next(self.state, m::SPUI_EV_CANCEL, m::SPUI_CAP_PICK, 0) != self.state {
            self.abort = true;
            if self.phase == Phase::Capture {
                // C in ui_on_tap: the honored place is the next file boundary
                self.status = "capture: cancelling at next file boundary...".into();
            } else {
                self.state = 3;
                self.phase = Phase::Done;
                self.result = "Cancelled before capture - harvested data stays in the data dir".into();
            }
        }
    }

    fn again(&mut self) {
        // the corrected mask stands (probe.c writes the subsumed mask back
        // before any IO): a return to the picker shows what actually ran.
        self.state = m::SP_ST_TARGETS;
        self.phase = Phase::Scan; // replay the scan for the next scene
        self.phase_at = now();
        self.status = "scanning the unit...".into();
        self.result = String::new();
        self.sess_done = 0;
        self.sess_total = 0;
        self.abort = false;
    }

    fn elapsed(&self) -> u32 { now().wrapping_sub(self.phase_at) }

    /* accessors for the Backend dispatch - the shape the mock and the real
     * engine (below) agree on, so sync()/handlers stay backend-blind */
    fn toggle(&mut self, idx: usize) {
        if idx < self.rows.len() && self.rows[idx].available && self.state == m::SP_ST_TARGETS {
            let on = !self.rows[idx].checked;
            self.set_checked(idx, on);
        }
    }
    fn shown_step(&self) -> (i32, i32) {
        (((self.cur + 1).min(self.step_total)) as i32, self.step_total as i32)
    }
    fn session_perm(&self) -> i32 { m::spui_permille(self.sess_done, self.sess_total) }
    fn eta(&self) -> i32 {
        if self.phase == Phase::Capture {
            m::spui_eta_minutes(self.sess_done, self.sess_total, (self.elapsed() / 1000) as u64)
        } else { -1 }
    }

    fn tick(&mut self) {
        match self.phase {
            Phase::Scan => {
                if self.elapsed() >= SCAN_MS {
                    self.state = m::spui_state_next(1, m::SPUI_EV_SCAN_DONE, m::SPUI_CAP_PICK, 0);
                    self.phase = Phase::Done; // waiting on the picker / finished
                }
            }
            Phase::Harvest => {
                if self.abort {
                    self.state = 3;
                    self.phase = Phase::Done;
                    self.result = "Cancelled before capture - harvested data stays in the data dir".into();
                } else if self.elapsed() >= HARVEST_MS {
                    self.phase = Phase::Report;
                    self.phase_at = now();
                    self.status = "writing report...".into();
                }
            }
            Phase::Report => {
                if self.elapsed() >= REPORT_MS {
                    if self.files.is_empty() {
                        self.state = 2;
                        self.phase = Phase::Done;
                        self.sess_done = 1;
                        self.sess_total = 1;
                        self.result = "Exported sensusprobe (2 files, verified)".into();
                        if self.mask() & row_b(m::SP_ROW_FORE) != 0 {
                            self.rows[m::SP_ROW_FORE as usize].label = "Forensics exported 2 files".into();
                        }
                    } else {
                        self.phase = Phase::Capture;
                        self.phase_at = now();
                        self.narrated_at = now();
                    }
                }
            }
            Phase::Capture => {
                let t = self.elapsed();
                self.sess_done = ((self.sess_total as u64 * t as u64) / CAPTURE_MS as u64)
                    .min(self.sess_total);
                // walk the file pointer; CANCEL is honoured at boundaries only,
                // exactly like cap32's cap_cancelled check between files
                while self.cur < self.files.len() && self.sess_done >= self.cum[self.cur] {
                    if self.abort {
                        self.state = 3;
                        self.phase = Phase::Done;
                        self.result = "Cancelled at file boundary - complete files stay".into();
                        return;
                    }
                    self.cur += 1;
                    self.narrate(true);
                }
                self.narrate(false); // narrate() itself keeps the NARRATE_MS rhythm
                if self.sess_done >= self.sess_total {
                    self.cur = self.files.len();
                    if self.abort {
                        self.state = 3;
                        self.result = "Cancelled at file boundary - complete files stay".into();
                    } else {
                        self.state = m::spui_state_next(self.state, m::SPUI_EV_CAP_DONE, m::SPUI_CAP_PICK, 0);
                        self.result = final_result(&self.files);
                        if self.files.iter().any(|(n, _)| n == "forensics export") {
                            self.rows[m::SP_ROW_FORE as usize].label = "Forensics exported 2 files".into();
                        }
                    }
                    self.phase = Phase::Done;
                }
            }
            Phase::Done => {}
        }
    }

    fn narrate(&mut self, force: bool) {
        if self.phase != Phase::Capture || self.files.is_empty() {
            return;
        }
        if !force && now().wrapping_sub(self.narrated_at) < NARRATE_MS {
            return;
        }
        self.narrated_at = now();
        let idx = self.cur.min(self.files.len() - 1);
        let prev = if idx == 0 { 0 } else { self.cum[idx - 1] };
        let (name, fbytes) = &self.files[idx];
        let done = self.sess_done - prev;
        let fp = m::spui_permille(done, *fbytes);
        let sp = m::spui_permille(self.sess_done, self.sess_total);
        let eta = m::spui_eta_minutes(self.sess_done, self.sess_total, (self.elapsed() / 1000) as u64);
        // the announced step never passes the total: after the last boundary
        // cur is len (session complete, no file to name), but C's cap_progress
        // never printed "N+1/N" either - the last line stands at N/N
        let step = (self.cur + 1).min(self.step_total);
        self.status = status::capture_line(
            &format!("{}/{}: {}", step, self.step_total, name), fp, sp, eta);
    }
}

/// The closed-set roster in step order: the checked raw lanes (nor-full.bin,
/// emmc parts, swdl-tail.bin), verify pass over exactly what was walked,
/// capture.txt only from a cap32 plan (integrity rule - a tail-only run never
/// produces the marker), and the forensics export last when its row was
/// checked (SF field run: a checked row that walks nothing reads as broken -
/// the SF run selected forensics and produced no trace of it).
/// SH field fix: the part loop was never gated on its row - the NOR+SWDL run
/// reported "27 files" because 26 phantom eMMC parts rode every cap32 plan,
/// flooding the session bar (and the tail lane wrote nothing at all).
/// E3: the same walk with REAL geometry - the mock passes its QZ fixture
/// constants, the real backend passes what SpuiSnap reported (DRF1 oracle,
/// DSK0 census geometry, live harvest size), so one roster builds both bars.
fn roster_g(mask: i32, plan: i32, nor: u64, sectors: u32, bps: u32, fore: u64)
    -> Vec<(String, u64)>
{
    let mut files: Vec<(String, u64)> = Vec::new();
    let emmc = sectors as u64 * bps as u64;
    let tail = m::spui_tail_range(sectors, bps).map(|(_, b)| b).unwrap_or(0);
    if plan == m::SPUI_PLAN_CAP32 {
        if mask & row_b(m::SP_ROW_NOR) != 0 { files.push(("nor-full.bin".into(), nor)); }
        if mask & row_b(m::SP_ROW_EMMC) != 0 {
            for i in 0..(emmc + PART_BYTES - 1) / PART_BYTES {
                files.push((format!("emmc-{:03}.bin", i), PART_BYTES));
            }
        }
        // the tail lane rides the closed set when it survived subsumption
        // (eMMC off): the C writes swdl-tail.bin beside nor-full.bin (RC wired it)
        if mask & row_b(m::SP_ROW_TAIL) != 0 { files.push(("swdl-tail.bin".into(), tail)); }
        files.push(("verify pass".into(), files.iter().map(|(_, b)| *b).sum()));
        if m::spui_emits_catalog(mask) { files.push(("capture.txt".into(), 4096)); }
    } else {
        files.push(("swdl-tail.bin".into(), tail));
        files.push(("verify pass".into(), tail));
    }
    if mask & row_b(m::SP_ROW_FORE) != 0 && fore > 0 {
        files.push(("forensics export".into(), fore));
    }
    files
}

fn roster(mask: i32, plan: i32) -> Vec<(String, u64)> {
    roster_g(mask, plan, NOR_BYTES, SECTORS, BPS, FOREN_BYTES)
}

/// The shared Bars/task_of build from a walked roster (bars.rs is the single
/// task-bar contract, one implementation for both backends). Raw lanes are
/// the distinct prefixes in walk order; verify pass sizes itself to the raw
/// total; capture.txt is the catalogue; the forensics export rides last.
/// task_of maps each file to (band<<4 | lane) so Bars can answer both bars.
fn bars_from_roster(files: &[(String, u64)]) -> (Bars, Vec<u8>) {
    let mut bars = Bars::default();
    let prefixes = ["nor-", "emmc-", "swdl-"];
    let mut lane_of = [usize::MAX; 3];
    for k in 0..3 {
        if files.iter().any(|(n, _)| n.starts_with(prefixes[k])) {
            lane_of[k] = bars.caps.len();
            bars.caps.push(files.iter().filter(|(n, _)| n.starts_with(prefixes[k])).map(|(_, b)| *b).sum());
        }
    }
    bars.cat = if files.iter().any(|(n, _)| n == "capture.txt") { 4096 } else { 0 };
    bars.export = files.iter().filter(|(n, _)| n.starts_with("forensics")).map(|(_, b)| *b).sum();
    let task_of = files.iter().map(|(n, _)| {
        match prefixes.iter().position(|p| n.starts_with(p)) {
            Some(k) => (BAND_DATA << 4) | lane_of[k] as u8,
            None if n == "verify pass" => BAND_VERIFY << 4,
            None if n == "capture.txt" => BAND_CATALOG << 4,
            None => BAND_EXPORT << 4, // "forensics export"
        }
    }).collect();
    (bars, task_of)
}

fn final_result(files: &[(String, u64)]) -> String {
    let has_catalog = files.iter().any(|(n, _)| n == "capture.txt");
    let foren = files.iter().any(|(n, _)| n == "forensics export");
    let data = files.iter()
        .filter(|(n, _)| n != "capture.txt" && n != "verify pass" && n != "forensics export").count();
    // the export lane must be named too: the SF field run asked "did forensics
    // happen?" because the done line spoke only of the capture
    let suffix = if foren { " + forensics 2 files exported" } else { "" };
    if has_catalog {
        format!("Capture OK: sensusprobe dir ({} files + capture.txt, verified){}", data, suffix)
    } else {
        format!("Tail OK: swdl-tail.bin (verified){}", suffix)
    }
}

/* ---- the REAL backend: poll the vendored C engine, present it --------------
 * No policy lives here: the C census/planner/cap32 is the field-proven
 * QZ code, and every string this shows is C's verbatim narration (status,
 * result, picker rows incl. the ' !space' tags). What Rust rebuilds is only
 * the task-bar layout - the same roster()/bars_from_roster the mock uses,
 * fed with the geometry the C itself planned with (SpuiSnap). The session
 * bar is the C's own permille; the task bar is Bars over the walk.
 *
 * Walk coordinates: the C's sess cursor (sd) is the raw+verify walk of
 * cap32; for a NOR+tail run it walks [nor][verify nor][tail raw][verify
 * tail] while Bars lays out raw [0,D) then verify [D,2D) - the remap()
 * below folds one into the other exactly (full-eMMC and tail-only runs
 * already coincide, remap is identity). capture.txt has no bytes on the C
 * walk ("bytes-sized, ignored" in cap32.c), so the catalogue slice never
 * advances - the C's step narration (verbatim in status) carries it. The
 * forensics export runs BEFORE the raw legs (export_to_usb at lane start,
 * under state CAPTURE with a zero cursor); its task exists from the latch
 * and is honestly narrated by the status line, not by a bar that already
 * finished - no cursor covers it. */
struct RealEngine {
    state: i32,
    rows: Vec<RowData>,
    status: String,
    result: String,
    sperm: i32,               // the C's session permille (its own bar)
    sess_done: u64, sess_total: u64,
    step: i32, step_total: i32,
    // latched once per capture from the snapshot's real numbers:
    latched: bool,
    files: Vec<(String, u64)>,
    cum: Vec<u64>,
    bars: Bars,
    task_of: Vec<u8>,
    cur: usize,
    walk: u64,
    case: u8,                 // 1 = identity remap, 2 = NOR+tail interleaved
    nor: u64, tail: u64, data: u64,
    capture_at: u32,
}

impl RealEngine {
    fn new() -> RealEngine {
        RealEngine {
            state: 1, rows: Vec::new(),
            status: "scanning the unit...".into(), result: String::new(),
            sperm: 0, sess_done: 0, sess_total: 0, step: 0, step_total: 0,
            latched: false, files: Vec::new(), cum: Vec::new(),
            bars: Bars::default(), task_of: Vec::new(),
            cur: 0, walk: 0, case: 1, nor: 0, tail: 0, data: 0, capture_at: 0,
        }
    }

    fn tick(&mut self) {
        let mut s: CSnap = unsafe { core::mem::zeroed() };
        unsafe { spui_eng_poll(&mut s) };

        self.state = s.state;
        self.status = cstr(&s.status);
        self.result = cstr(&s.result);
        self.sperm = s.sperm;
        self.sess_done = s.sess_done;
        self.sess_total = s.sess_total;
        // the C's step/total: census during scan, file steps during capture
        self.step = if s.total > 0 { s.step.clamp(1, s.total) } else { 0 };
        self.step_total = s.total.max(0);

        self.rows.clear();
        for i in 0..5 {
            self.rows.push(RowData {
                label: cstr(&s.row_text[i]),
                checked: s.row_checked[i] != 0,
                available: s.row_available[i] != 0,
                note: String::new(),   // C carries the tag inside the row line
            });
        }

        if s.state == m::SP_ST_CAPTURE && s.sess_total > 0 && !self.latched {
            self.latch(&s);
        }
        if self.latched {
            if self.capture_at == 0 { self.capture_at = now(); }
            self.walk = self.remap(s.sess_done);
            self.cur = self.cum.iter().position(|&c| self.walk < c)
                .unwrap_or(self.cum.len());
        }
    }

    /// Build the walk/Bars ONCE from what the C DECIDED to run (post subsume
    /// + trim mask, DRF1 oracle, census geometry, live harvest size). The
    /// cursor cannot exist before this data exists, so this latch point is
    /// race-free by construction.
    fn latch(&mut self, s: &CSnap) {
        let mask = s.picker_mask;
        let plan = s.plan;
        let nor = if plan == m::SPUI_PLAN_CAP32 { s.nor_bytes } else { 0 };
        let bps = if s.dsk_bps == 0 { 512 } else { s.dsk_bps };
        self.files = roster_g(mask, plan, nor, s.dsk_sectors, bps, s.fore_bytes);
        let (bars, task_of) = bars_from_roster(&self.files);
        self.bars = bars;
        self.task_of = task_of;
        self.cum = Vec::new();
        let mut run = 0u64;
        for (_, b) in self.files.iter() { run += b; self.cum.push(run); }
        self.data = self.bars.data_total();
        self.nor = nor;
        self.tail = m::spui_tail_range(s.dsk_sectors, bps).map(|(_, b)| b).unwrap_or(0);
        // the interleaved leg only exists exactly when the C queued it
        // (capture.c: tail && !emmc puts sess_extra = 2*tail on the run)
        self.case = if plan == m::SPUI_PLAN_CAP32
            && mask & row_b(m::SP_ROW_TAIL) != 0
            && mask & row_b(m::SP_ROW_EMMC) == 0 { 2 } else { 1 };
        self.latched = true;
        log(&format!("[ui] plan: mask {:#07x}, {} walked, {} tasks",
                     mask, self.files.len(), self.bars.n_tasks()));
    }

    /// C walk coordinate -> Bars coordinate (see the layout note above)
    fn remap(&self, sd: u64) -> u64 {
        if self.case != 2 {
            return sd.min(2 * self.data);
        }
        let (n, t, d) = (self.nor, self.tail, self.data);
        if sd < n { sd }                                  // nor raw
        else if sd < 2 * n { d + (sd - n) }               // verify of the raw leg
        else if sd < 2 * n + t { n + (sd - 2 * n) }       // tail raw
        else { (d + n + (sd - 2 * n - t)).min(2 * d) }    // verify of the tail
    }

    fn cur_band_lane(&self) -> (u8, usize) {
        if self.task_of.is_empty() { return (BAND_DATA, 0) }
        let e = if self.cur < self.task_of.len() { self.task_of[self.cur] } else { (BAND_CATALOG << 4) as u8 };
        ((e >> 4) as u8, (e & 0xF) as usize)
    }

    fn task_perm(&self) -> i32 {
        if self.bars.empty() { return 0 }
        let (band, lane) = self.cur_band_lane();
        let t = self.bars.task_index(band, lane);
        self.bars.task_perm(t, self.walk)
    }

    /* ---- input: every tap is forwarded; the C is the only authority ------- */
    fn start(&mut self) { unsafe { spui_eng_request_start() } }
    fn toggle(&mut self, row: i32) { unsafe { spui_eng_toggle(row) } }
    fn cancel(&mut self) {
        if self.state == m::SP_ST_CAPTURE { unsafe { spui_eng_abort_capture() } }
        else { unsafe { spui_eng_cancel() } }
    }
    fn again(&mut self) {
        // ONE CAPTURE PER PROCESS (SJ car finding): the field tool's worker
        // returns after a run and resets its ~30 census accumulators only by
        // process exit; re-running it in-process saw the volumes selftest
        // counter warm (g_usb_selftest_ok 1->2) and correctly refused the
        // second run. A safe in-process re-run needs every static reset -
        // a real risk of a silent mis-capture - so the real engine is honest:
        // a new capture means reopen the app (exactly how the field ran it).
        // The Done page normally shows CLOSE (not New run) on the real engine
        // and the app ends there; this stays as the honest backstop in case
        // any other route ever lands here.
        self.result = String::from("One capture per open - close SensusProbe and open it again to run once more");
        log("[ui] New run reached on the real engine - reopening required (one capture per process)");
    }

    fn state(&self) -> i32 { self.state }
    fn shown_step(&self) -> (i32, i32) { (self.step, self.step_total as i32) }
    fn session_perm(&self) -> i32 { self.sperm }
    fn eta(&self) -> i32 {
        if self.state == m::SP_ST_CAPTURE && self.sess_total > 0 && self.capture_at != 0 {
            m::spui_eta_minutes(self.sess_done, self.sess_total,
                                (now().wrapping_sub(self.capture_at) / 1000) as u64)
        } else { -1 }
    }
}

/* ---- which engine this app instance speaks ---------------------------------
 * Real is the default (this IS the field port). The escape: 'mock' in
 * SensusprobeUi-engine.txt at a stick root (spui_eng_select, Moon Probe
 * doctrine) - the simulator plants that file in its scene roots (E4). */
enum Backend { Mock(Engine), Real(RealEngine) }

impl Backend {
    fn tick(&mut self) { match self { Self::Mock(e) => e.tick(), Self::Real(r) => r.tick() } }
    fn start(&mut self) { match self { Self::Mock(e) => e.start(), Self::Real(r) => r.start() } }
    fn cancel(&mut self) { match self { Self::Mock(e) => e.cancel(), Self::Real(r) => r.cancel() } }
    fn again(&mut self) { match self { Self::Mock(e) => e.again(), Self::Real(r) => r.again() } }
    fn toggle(&mut self, row: i32) {
        match self { Self::Mock(e) => e.toggle(row as usize), Self::Real(r) => r.toggle(row) }
    }
    fn state(&self) -> i32 { match self { Self::Mock(e) => e.state, Self::Real(r) => r.state() } }
    fn rows(&self) -> &Vec<RowData> { match self { Self::Mock(e) => &e.rows, Self::Real(r) => &r.rows } }
    fn status(&self) -> &str { match self { Self::Mock(e) => &e.status, Self::Real(r) => &r.status } }
    fn result(&self) -> &str { match self { Self::Mock(e) => &e.result, Self::Real(r) => &r.result } }
    fn shown_step(&self) -> (i32, i32) { match self { Self::Mock(e) => e.shown_step(), Self::Real(r) => r.shown_step() } }
    fn session_perm(&self) -> i32 { match self { Self::Mock(e) => e.session_perm(), Self::Real(r) => r.session_perm() } }
    fn task_perm(&self) -> i32 { match self { Self::Mock(e) => e.task_perm(), Self::Real(r) => r.task_perm() } }
    fn eta(&self) -> i32 { match self { Self::Mock(e) => e.eta(), Self::Real(r) => r.eta() } }
}

/* ---- the GUI-thread slot + the push-only-if-changed sync into Slint ---- */

struct Cache {
    state: i32, step: i32, total: i32, sperm: i32, fperm: i32, eta: i32,
    status: String, run_task: String, run_session: String, result: String,
    rows: Vec<(String, bool, bool, String)>,
}

struct AppEngine { eng: RefCell<Backend>, view: RefCell<Cache>, model: Rc<VecModel<SpRow>> }
struct Slot(RefCell<Option<Rc<AppEngine>>>);
unsafe impl Sync for Slot {} // one thread only, as everywhere in shell.rs
static SLOT: Slot = Slot(RefCell::new(None));
fn engine() -> Option<Rc<AppEngine>> { SLOT.0.borrow().clone() }

fn sync(ui: &Main) {
    let Some(app) = engine() else { return };
    let e = app.eng.borrow();
    let s = ui.global::<State>();
    let v = &mut *app.view.borrow_mut();
    if v.state != e.state() { s.set_state(e.state()); v.state = e.state(); }
    let (step, total) = e.shown_step();   // mock: walk clamp; real: the C's step/total
    if v.step != step || v.total != total {
        s.set_step(step);
        s.set_total(total);
        v.step = step; v.total = total;
    }
    let sp = e.session_perm();            // real: the C's own permille
    let fp = e.task_perm();               // the lower bar is the current TASK
    let eta = e.eta();
    if v.sperm != sp { s.set_session_perm(sp); v.sperm = sp; }
    if v.fperm != fp { s.set_file_perm(fp); v.fperm = fp; }
    if v.eta != eta { s.set_eta(eta); v.eta = eta; }
    let status = e.status();
    let result = e.result();
    if v.status != status {
        // split the verbatim C two-line narration into (task, session) so the
        // run screen can seat each line at its own bar; the whole line stays
        // in State.status untouched (the seam, and every look test, is unchanged)
        let nl = status.find('\n').unwrap_or(status.len());
        let (task, session) = status.split_at(nl);
        let session = session.strip_prefix('\n').unwrap_or(session);
        s.set_run_task(SharedString::from(task));       v.run_task = String::from(task);
        s.set_run_session(SharedString::from(session)); v.run_session = String::from(session);
        s.set_status(SharedString::from(status)); v.status = String::from(status);
    }
    if v.result != result { s.set_result(SharedString::from(result)); v.result = String::from(result); }
    for (i, r) in e.rows().iter().enumerate() {
        let now = (r.label.clone(), r.checked, r.available, r.note.clone());
        if v.rows.get(i) != Some(&now) {
            let sr = SpRow {
                label: SharedString::from(r.label.as_str()),
                checked: r.checked,
                available: r.available,
                note: SharedString::from(r.note.as_str()),
            };
            // real starts with no rows (census fills them) - append, don't index
            if i < app.model.row_count() { app.model.set_row_data(i, sr) } else { app.model.push(sr) }
            if v.rows.len() == i { v.rows.push(now); } else { v.rows[i] = now; }
        }
    }
}

extern "C" {
    /// engine/port/canary.c: goldens of the vendored pure capture core (the
    /// same byte-grammar the desktop host_test and the QZ run produced).
    /// Returns failed checks, 0 = good; *checks = number run.
    fn spui_engine_selftest(checks: *mut i32) -> i32;

    /* engine/engine_bridge.c + the vendored probe_thread behind it. The
     * struct mirror below is the byte-identical layout of engine/spui_snap.h
     * (repr C, i8 for char; the u64 tail aligns to 8 on both sides). */
    fn spui_eng_select() -> i32;          // stick file: 1 = mock forced
    fn spui_eng_start_thread();
    fn spui_eng_toggle(row: i32);         // C gates state + availability
    fn spui_eng_request_start();
    fn spui_eng_abort_capture();
    fn spui_eng_cancel();
    fn spui_eng_poll(snap: *mut CSnap);

    /* host/host.cpp: the app's own Close. Flushes the log to the sticks and
     * posts WM_QUIT; Qt ends its loop, the host epilogue runs (shell->end(),
     * guard_clear). An onFrame watchdog there ends the process if the message
     * is ever ignored, so the button always lands. */
    fn host_quit();
}

const SPUI_LABELW: usize = 96;

/* mirrors engine/spui_snap.h byte-for-byte; the Rust side reads a subset by
 * design (fperm/running/avail_mask live in the struct for C-side honesty) */
#[allow(dead_code)]
#[repr(C)]
struct CSnap {
    state: i32,
    step: i32, total: i32,
    sperm: i32, fperm: i32,
    avail_mask: i32,
    picker_mask: i32,
    row_checked: [i32; 5],
    row_available: [i32; 5],
    row_text: [[i8; SPUI_LABELW]; 5],
    status: [i8; 256],
    result: [i8; 256],
    running: i32,
    plan: i32,
    dsk_sectors: u32, dsk_bps: u32,
    nor_bytes: u64,
    fore_bytes: u64,
    sess_done: u64,
    sess_total: u64,
}

fn cstr(a: &[i8]) -> String {
    let mut v = Vec::new();
    for &c in a {
        if c == 0 { break }
        v.push(c as u8);
    }
    String::from_utf8_lossy(&v).into_owned()
}

/// The canary runs on EVERY start, both backends: pure logic, safe in the
/// simulator, and it vouches for THIS binary. A nonzero return means the
/// vendored C was mis-ported or the toolchain changed its meaning - better a
/// loud abort at startup than a silent mis-capture in the car.
fn canary() {
    let mut checks: i32 = 0;
    let fails = unsafe { spui_engine_selftest(&mut checks) };
    log(&format!("[engine] core selftest {}/{} checks", checks - fails, checks));
    assert_eq!(fails, 0, "engine canary: {fails}/{checks} checks failed");
}

/// Runs only from AppHooks::start (GUI thread, before the first frame).
pub fn init(ui: &Main) {
    canary();   // both backends: the canary vouches for the vendored C core
    /* select codes (engine_bridge.c): 0 real, 1 stick-mock, 2 mock by
     * SIMULATOR tell (the sim has no registry/toolhelp/storemgr - the C
     * census would stop at the first unimplemented import), 3 stick-real
     * (what the realsim scene plants to override the tell) */
    let sel = unsafe { spui_eng_select() };
    let real = sel == 0 || sel == 3;
    if real { unsafe { spui_eng_start_thread() }; }  // the C census worker
    let app = Rc::new(AppEngine { eng: RefCell::new(if real {
        Backend::Real(RealEngine::new())
    } else {
        Backend::Mock(Engine::new())
    }), view: RefCell::new(Cache {
        state: -1, step: -1, total: -1, sperm: -1, fperm: -1, eta: -99,
        status: String::new(), run_task: String::new(), run_session: String::new(),
        result: String::new(), rows: Vec::new(),
    }), model: Rc::new(VecModel::default()) });
    {
        let e = app.eng.borrow();
        for r in e.rows().iter() {
            app.model.push(SpRow {
                label: SharedString::from(r.label.as_str()), checked: r.checked,
                available: r.available, note: SharedString::from(r.note.as_str()),
            });
        }
    }
    ui.global::<State>().set_rows(ModelRc::from(app.model.clone()));
    // the honesty lines (done page, tile glance) speak per engine kind -
    // the backend never changes during a run, so this is set exactly once
    ui.global::<State>().set_mock(!real);
    *SLOT.0.borrow_mut() = Some(app);
    match sel {
        1 => log("[engine] mock: QZ fixture (DSK0 6560MiB, tail 1312MiB, NOR 12MiB) - FORCED by SensusprobeUi-engine.txt"),
        2 => log("[engine] mock: QZ fixture (DSK0 6560MiB, tail 1312MiB, NOR 12MiB) - simulator tell, the sim carries no census imports"),
        3 => log("[engine] real FORCED by SensusprobeUi-engine.txt - the simulator tell is overridden (realsim)"),
        _ => log("[engine] real: vendored QZ-proven capture engine, census worker up"),
    }

    let w = ui.as_weak();
    ui.global::<State>().on_toggle_row(move |i| {
        let (Some(ui), Some(app)) = (w.upgrade(), engine()) else { return };
        log(&format!("[ui] toggle row {}", i)); // field breadcrumb (SA logged no input at all)
        app.eng.borrow_mut().toggle(i);         // mock gates locally; the C gates fail-visible
        sync(&ui);
    });
    let w = ui.as_weak();
    ui.global::<State>().on_start(move || {
        let (Some(ui), Some(app)) = (w.upgrade(), engine()) else { return };
        log("[ui] START tapped");
        app.eng.borrow_mut().start();
        sync(&ui);
    });
    let w = ui.as_weak();
    ui.global::<State>().on_cancel(move || {
        let (Some(ui), Some(app)) = (w.upgrade(), engine()) else { return };
        log("[ui] CANCEL tapped");
        app.eng.borrow_mut().cancel();
        sync(&ui);
    });
    let w = ui.as_weak();
    ui.global::<State>().on_again(move || {
        let (Some(ui), Some(app)) = (w.upgrade(), engine()) else { return };
        log("[ui] New run tapped");
        app.eng.borrow_mut().again();
        sync(&ui);
    });
    // the Done page shows this instead of New run on the real engine: one
    // capture per open, so the way out is the app ending for good (the unit
    // has no per-app close; without this the tester had to be told to
    // "reopen" an app they could never close - user ask 2027-01-01)
    ui.global::<State>().on_close(move || {
        log("[ui] Close tapped - the app ends; a new capture needs a fresh open");
        unsafe { host_quit() }   // returns if Qt keeps running the loop; the host watchdog then ends it
    });
    sync(ui);
}

/* ---- tile vs full ----
The flow removed its Open step (user review): lib.rs asks the shell for the
full surface on the early tile placements. This watchdog stamps the last
placement; if full has not been granted 2.5 s later, the tile grows the Open
fallback back - a refusal must not strand the user without any door.
SEEN_FULL (SD field run): once the unit has presented full, later tile
placements are the user leaving - asking again fought the shell's collapse
and needed a restart. The watchdog still offers the manual door. */
static PLACED_AT: AtomicU32 = AtomicU32::new(0);
static SEEN_FULL: AtomicBool = AtomicBool::new(false);
pub fn note_placement() { PLACED_AT.store(now(), Relaxed); }
pub fn note_full() { SEEN_FULL.store(true, Relaxed); }
pub fn full_seen() -> bool { SEEN_FULL.load(Relaxed) }

pub fn tick(ui: &Main) {
    let at = PLACED_AT.load(Relaxed);
    let stuck = at != 0 && !ui.global::<App>().get_full() && now().wrapping_sub(at) >= 2500;
    let s = ui.global::<State>();
    if s.get_tile_stuck() != stuck { s.set_tile_stuck(stuck); }
    let Some(app) = engine() else { return };
    app.eng.borrow_mut().tick();
    sync(ui);
}
