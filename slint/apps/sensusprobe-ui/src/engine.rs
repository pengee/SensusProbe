// SPDX-License-Identifier: GPL-3.0-only
//! THE SEAM. Today: a deterministic mock that replays the QZ car's session
//! shapes (fixture geometry below). Later, the ported C capture engine speaks
//! through the same fields - the Snapshot contract is state.slint + these
//! narration strings, nothing else may cross. All of this runs on the GUI
//! thread (shell.rs rule); the real engine will add a worker behind `poll`.
//!
//! Fixture = the 2026-12-27 QZ field run: DSK0 13434880 sectors x 512,
//! tail from LBA 10747904, NOR DRF1 device 12582912 B, parts of 256 MiB.
//! The mock is deliberately honest about shape: subsume at START, CANCEL only
//! at file boundaries, verify pass counted into the session, capture.txt only
//! from a cap32 plan (the integrity rule), fail-visible unavailable rows.

use alloc::{format, rc::Rc, string::String, vec, vec::Vec};
use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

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
    // task bars (UI contract, user 2026-12-31): session = all selected targets,
    // file-perm = the CURRENT TASK - verify pass and capture.txt are work OF the
    // tasks, not extra tasks. verify reads exactly what was captured, so each
    // task's cost is 2 x its capture (+ the catalogue to the last one) and a
    // single-task run shows both bars identical at every tick.
    // cheap export lanes (forensics) are tasks of their own bytes: they ride
    // after capture.txt in the walk and never claim a verify slice
    tasks: Vec<(u64, u64, bool)>, // per task in walk order: (bytes, total cost, is raw lane)
    task_of: Vec<i32>,      // per file: task index, -1 verify pass, -2 capture.txt
    cap_total: u64,         // raw capture bytes only (the verify pass reads exactly these)
    raw_last: usize,        // last raw task: carries the catalogue slice
    cat: u64,               // capture.txt bytes in the walk, 0 when absent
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
            tasks: Vec::new(), task_of: Vec::new(), cap_total: 0, raw_last: 0, cat: 0,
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
        // group the walked files into the user's tasks: raw lanes by their first
        // file's name, the forensics export as its own task; the trailing
        // verify/catalogue belong to the RAW tasks they cover, proportionally -
        // verify == capture bytes, so raw cost = 2 x capture (+ catalogue to the
        // last raw); the export lane is just its own bytes, walked last
        self.tasks.clear(); self.task_of.clear(); self.cap_total = 0;
        self.raw_last = 0; self.cat = 0;
        let mut slots = ["", "", "", ""]; let mut caps = [0u64; 4];
        for (n, b) in self.files.iter() {
            let key = if n.starts_with("nor-") { "nor" } else if n.starts_with("emmc-") { "emmc" }
                else if n.starts_with("swdl-") { "swdl" } else if n.starts_with("forensics") { "foren" } else { "" };
            if key.is_empty() { self.task_of.push(if n == "verify pass" { -1 } else { -2 }); continue; }
            let mut idx = 0;
            while idx < 4 && !slots[idx].is_empty() && slots[idx] != key { idx += 1; }
            slots[idx] = key; caps[idx] += b;
            self.task_of.push(idx as i32);
        }
        self.cat = if self.files.iter().any(|(n, _)| n == "capture.txt") { 4096 } else { 0 };
        let raw_last = (0..4).rev().find(|&i| !slots[i].is_empty() && slots[i] != "foren");
        for i in 0..4 {
            if slots[i].is_empty() { continue }
            if slots[i] == "foren" { self.tasks.push((caps[i], caps[i], false)); continue }
            self.cap_total += caps[i];
            let share = if Some(i) == raw_last { self.cat } else { 0 };
            self.tasks.push((caps[i], caps[i] * 2 + share, true));   // capture + its share of verify
        }
        self.raw_last = self.tasks.iter().filter(|(_, _, r)| *r).count().saturating_sub(1);
        // what the run DECIDED to walk, in the log (field question SG run: the
        // per-file narration is screen-only verbatim C, so the stick log could
        // not say whether SWDL was walked - mask bits are the picker rows,
        // 0 NOR, 1 eMMC, 2 tail, 3 keys, 4 forensics, after subsume + trim)
        log(&format!("[ui] plan: mask {:#07x}, {} walked, {} tasks", kept, self.files.len(), self.tasks.len()));
    }

    /// the task bar for the current walk position. Walk layout: raw capture
    /// [0, R), verify [R, 2R) shared by raw tasks proportionally, catalogue
    /// [2R, 2R+cat) on the last raw task, forensics export last of all - so a
    /// NOR-only run keeps both bars identical, while NOR + forensics closes
    /// the NOR slice at the catalogue and then walks the export task.
    fn task_perm(&self) -> i32 {
        if self.tasks.is_empty() { return 0 }
        let ti = self.cur_task();
        let (cap, cost, raw) = self.tasks[ti];
        let walk = self.sess_done;
        let mut done = if raw {
            let start: u64 = self.tasks[..ti].iter().filter(|(_, _, r)| *r).map(|(c, _, _)| *c).sum();
            let captured = walk.saturating_sub(start).min(cap);
            let verify = walk.saturating_sub(self.cap_total).min(self.cap_total);
            let mut d = captured;
            if self.cap_total > 0 { d += ((verify as u128 * cap as u128) / self.cap_total as u128) as u64; }
            if ti == self.raw_last { d += walk.saturating_sub(self.cap_total * 2).min(self.cat); }
            d
        } else {
            walk.saturating_sub(self.cap_total * 2 + self.cat).min(cap) // the export lane, walked last
        };
        done = done.min(cost);
        m::spui_permille(done, cost)
    }

    /// which task the bar shows: the walked file's own, or - during the trailing
    /// verify/catalogue - the last raw task (all raw slices advance, their
    /// per-mille equal); the export file names its own task
    fn cur_task(&self) -> usize {
        if self.files.is_empty() { return 0 }
        let t = if self.cur < self.task_of.len() { self.task_of[self.cur] } else { -1 };
        if t >= 0 { t as usize } else { self.raw_last }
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
fn roster(mask: i32, plan: i32) -> Vec<(String, u64)> {
    let mut files: Vec<(String, u64)> = Vec::new();
    let emmc = SECTORS as u64 * BPS as u64;
    let tail = m::spui_tail_range(SECTORS, BPS).map(|(_, b)| b).unwrap_or(0);
    if plan == m::SPUI_PLAN_CAP32 {
        if mask & row_b(m::SP_ROW_NOR) != 0 { files.push(("nor-full.bin".into(), NOR_BYTES)); }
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
    if mask & row_b(m::SP_ROW_FORE) != 0 { files.push(("forensics export".into(), FOREN_BYTES)); }
    files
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

/* ---- the GUI-thread slot + the push-only-if-changed sync into Slint ---- */

struct Cache {
    state: i32, step: i32, total: i32, sperm: i32, fperm: i32, eta: i32,
    status: String, result: String,
    rows: Vec<(String, bool, bool, String)>,
}

struct AppEngine { eng: RefCell<Engine>, view: RefCell<Cache>, model: Rc<VecModel<SpRow>> }
struct Slot(RefCell<Option<Rc<AppEngine>>>);
unsafe impl Sync for Slot {} // one thread only, as everywhere in shell.rs
static SLOT: Slot = Slot(RefCell::new(None));
fn engine() -> Option<Rc<AppEngine>> { SLOT.0.borrow().clone() }

fn sync(ui: &Main) {
    let Some(app) = engine() else { return };
    let e = app.eng.borrow();
    let s = ui.global::<State>();
    let v = &mut *app.view.borrow_mut();
    if v.state != e.state { s.set_state(e.state); v.state = e.state; }
    let step = (e.cur as i32 + 1).min(e.step_total as i32); // same clamp as narrate()
    if v.step != step || v.total != e.step_total as i32 {
        s.set_step(step);
        s.set_total(e.step_total as i32);
        v.step = step; v.total = e.step_total as i32;
    }
    let sp = m::spui_permille(e.sess_done, e.sess_total);
    let fp = e.task_perm();   // the lower bar is the current TASK (see task bars note above)
    let eta = if e.phase == Phase::Capture {
        m::spui_eta_minutes(e.sess_done, e.sess_total, (e.elapsed() / 1000) as u64)
    } else { -1 };
    if v.sperm != sp { s.set_session_perm(sp); v.sperm = sp; }
    if v.fperm != fp { s.set_file_perm(fp); v.fperm = fp; }
    if v.eta != eta { s.set_eta(eta); v.eta = eta; }
    if v.status != e.status { s.set_status(SharedString::from(e.status.as_str())); v.status = e.status.clone(); }
    if v.result != e.result { s.set_result(SharedString::from(e.result.as_str())); v.result = e.result.clone(); }
    for (i, r) in e.rows.iter().enumerate() {
        let now = (r.label.clone(), r.checked, r.available, r.note.clone());
        if v.rows.get(i) != Some(&now) {
            app.model.set_row_data(i, SpRow {
                label: SharedString::from(r.label.as_str()),
                checked: r.checked,
                available: r.available,
                note: SharedString::from(r.note.as_str()),
            });
            if v.rows.len() == i { v.rows.push(now); } else { v.rows[i] = now; }
        }
    }
}

/// Runs only from AppHooks::start (GUI thread, before the first frame).
pub fn init(ui: &Main) {
    let app = Rc::new(AppEngine { eng: RefCell::new(Engine::new()), view: RefCell::new(Cache {
        state: -1, step: -1, total: -1, sperm: -1, fperm: -1, eta: -99,
        status: String::new(), result: String::new(), rows: Vec::new(),
    }), model: Rc::new(VecModel::default()) });
    {
        let e = app.eng.borrow();
        for r in e.rows.iter() {
            app.model.push(SpRow {
                label: SharedString::from(r.label.as_str()), checked: r.checked,
                available: r.available, note: SharedString::from(r.note.as_str()),
            });
        }
    }
    ui.global::<State>().set_rows(ModelRc::from(app.model.clone()));
    *SLOT.0.borrow_mut() = Some(app);
    log("[engine] mock: QZ fixture (DSK0 6560MiB, tail 1312MiB, NOR 12MiB)");

    let w = ui.as_weak();
    ui.global::<State>().on_toggle_row(move |i| {
        let (Some(ui), Some(app)) = (w.upgrade(), engine()) else { return };
        log(&format!("[ui] toggle row {}", i)); // field breadcrumb (SA logged no input at all)
        let idx = i as usize;
        {
            let mut e = app.eng.borrow_mut();
            if idx < e.rows.len() && e.rows[idx].available && e.state == m::SP_ST_TARGETS {
                let on = !e.rows[idx].checked;
                e.set_checked(idx, on);
            }
        }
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
