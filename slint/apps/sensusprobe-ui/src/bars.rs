// SPDX-License-Identifier: GPL-3.0-only
//! THE BAR CONTRACT, one implementation for both engines (user, 2026-12-31):
//! the session bar is the overall progress of ALL selected targets - the time
//! until every task completes; the task bar is the progress of the CURRENT
//! TASK. A single task means the two bars are identical at every tick; with
//! two tasks one fills while the other walks. Verify and the catalogue are
//! work OF the raw tasks (verify reads exactly what was captured, so a raw
//! task's cost is 2 x its bytes and the verify pass advances every slice
//! proportionally); the export lane (forensics) is a task of its own bytes.
//!
//! Walk layout, one line: raw [0, D), verify [D, 2D), catalogue [2D, 2D+cat),
//! export last. The mock builds Bars from its fixture roster; the C bridge
//! reports (band, lane, walk) and Rust computes both bars here - the contract
//! can never drift between the two backends. u128 for the proportional term:
//! 6.5 GiB x 6.5 GiB would wrap u64. Core-only (alloc) so tests/unit.rs runs it.

use crate::model::spui_permille;
use alloc::vec::Vec;

/// Which span of the walk the engine is in; the bridge maps its record list to this.
pub const BAND_DATA: u8 = 0;    // reading the raw lanes
pub const BAND_VERIFY: u8 = 1;  // re-reading them back
pub const BAND_CATALOG: u8 = 2; // capture.txt
pub const BAND_EXPORT: u8 = 3;  // the export lane (forensics), after everything

#[derive(Default)]
pub struct Bars {
    /// raw lanes in walk order (NOR, eMMC, SWDL tail - subsumed lanes absent)
    pub caps: Vec<u64>,
    /// capture.txt bytes in the walk, 0 when the plan never emits it
    pub cat: u64,
    /// export-lane bytes, walked last; 0 when its row was not checked
    pub export: u64,
}

impl Bars {
    pub fn data_total(&self) -> u64 {
        self.caps.iter().sum()
    }
    pub fn empty(&self) -> bool {
        self.caps.is_empty() && self.export == 0
    }
    /// the session denominator: data + the equal verify pass + catalogue + export.
    /// The mock's sess_total (its file sum) must equal this; tests/unit.rs asserts
    /// it so the two denominators can never drift. The real engine uses this directly.
    #[allow(dead_code)]
    pub fn total(&self) -> u64 {
        2 * self.data_total() + self.cat + self.export
    }
    pub fn n_tasks(&self) -> usize {
        self.caps.len() + if self.export > 0 { 1 } else { 0 }
    }
    /// which task the bar shows: the walked lane's own during data, the export
    /// lane at the end, and during verify/catalogue the LAST raw task - all
    /// raw slices advance there and their per-mille stay equal
    pub fn task_index(&self, band: u8, data_lane: usize) -> usize {
        match band {
            BAND_EXPORT if self.export > 0 => self.caps.len(),
            BAND_VERIFY | BAND_CATALOG => self.caps.len().saturating_sub(1),
            _ => data_lane.min(self.caps.len().saturating_sub(1)),
        }
    }
    /// per-mille of one task at a walk position (the layout above)
    pub fn task_perm(&self, task: usize, walk: u64) -> i32 {
        let d = self.data_total();
        if task < self.caps.len() {
            let cap = self.caps[task];
            let start: u64 = self.caps[..task].iter().sum();
            let captured = walk.saturating_sub(start).min(cap);
            let verify = walk.saturating_sub(d).min(d);
            let mut done = captured;
            if d > 0 {
                done += ((verify as u128 * cap as u128) / d as u128) as u64;
            }
            let last = task == self.caps.len() - 1;
            if last {
                done += walk.saturating_sub(d * 2).min(self.cat);
            }
            let cost = cap * 2 + if last { self.cat } else { 0 };
            spui_permille(done.min(cost), cost)
        } else {
            // the export lane: its own bytes, walked last; no verify doubling
            let base = d * 2 + self.cat;
            spui_permille(walk.saturating_sub(base).min(self.export), self.export)
        }
    }
}
