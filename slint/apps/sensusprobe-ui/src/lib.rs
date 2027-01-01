// SPDX-License-Identifier: GPL-3.0-only
//! What the app does: it hosts the capture engine (src/engine.rs - mock today,
//! the ported C capture lane later) behind the State global. How it gets onto
//! the screen is shell.rs; files and threads are unit.rs; neither is changed.
#![no_std]
extern crate alloc;
use alloc::format;
slint::include_modules!();
mod bars;
mod engine;
mod model;
mod shell;
mod status;
#[allow(dead_code)] mod unit;

pub struct AppHooks;
impl shell::Hooks for AppHooks {
    fn start(ui: &Main) {
        engine::init(ui);
    }
    fn placed(ui: &Main, _x: i32, _y: i32, w: u32, h: u32) {
        if w == 0 || h == 0 { return }                      // the hide placement
        engine::note_placement();
        if ui.global::<App>().get_full() { engine::note_full(); return }
        // the Open step is gone (user review): the app asks for the full surface
        // itself - but only until the unit has shown us full ONCE. The SD field
        // run: after the finished run the shell collapsed the app and every
        // re-ask bounced tile<->full until the unit needed a restart. A collapse
        // is the user leaving: honour it; the engine's watchdog grows the Open
        // fallback back, so returning to the app stays one deliberate tap.
        if engine::full_seen() { return }
        static ATTEMPTS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        let n = ATTEMPTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        if n <= 3 {
            shell::log(&format!("[ui] auto-open attempt {n}"));
            ui.global::<App>().invoke_open_full();
        }
    }
    fn tick(ui: &Main) {
        engine::tick(ui);
    }
}
