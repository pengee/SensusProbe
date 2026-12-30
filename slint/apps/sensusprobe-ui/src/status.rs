// SPDX-License-Identifier: MIT
//! The engine's narrator: exact ports of the shipped app's status-line wording
//! (capture.c cap_progress / cap_file_progress). The strings are golden-tested
//! (tests/unit.rs) - they must keep matching the C until the real engine speaks
//! for itself, at which point the same goldens become the parity check.

use alloc::{format, string::String};

/// C: -1 -> "ETA ...", >=999 -> "ETA >16h", else "ETA ~N min".
pub fn eta_text(eta: i32) -> String {
    if eta < 0 {
        String::from("ETA ...")
    } else if eta >= 999 {
        String::from("ETA >16h")
    } else {
        format!("ETA ~{} min", eta)
    }
}

/// The RD two-line form: `what` is the shipped `c->what`, e.g. "12/27: emmc-011.bin".
/// Per-mille values are rendered as whole percent (integer /10), as the C does.
pub fn capture_line(what: &str, fp: i32, sp: i32, eta: i32) -> String {
    format!(
        "capturing {} {}%\nsession {}%  {}",
        what,
        fp / 10,
        sp / 10,
        eta_text(eta)
    )
}

/// Port of probe.c fmt_hsize: whole MiB / KiB / B, no CRT printf.
pub fn fmt_hsize(b: u64) -> String {
    if b >= 0x100000 {
        format!("{}MiB", b / 0x100000)
    } else if b >= 0x400 {
        format!("{}KiB", b / 0x400)
    } else {
        format!("{}B", b)
    }
}
