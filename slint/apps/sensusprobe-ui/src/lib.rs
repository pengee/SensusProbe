// SPDX-License-Identifier: GPL-3.0-only
//! What the app does: it hosts the capture engine (src/engine.rs - mock today,
//! the ported C capture lane later) behind the State global. How it gets onto
//! the screen is shell.rs; files and threads are unit.rs; neither is changed.
#![no_std]
extern crate alloc;
slint::include_modules!();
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
    fn tick(ui: &Main) {
        engine::tick(ui);
    }
}
