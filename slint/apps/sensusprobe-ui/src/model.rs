// SPDX-License-Identifier: MIT
//! Pure picker/capture model, ported 1:1 from the shipped app's src/sp.h
//! (branch master, SensusProbe). Same names so the host locks stay greppable on
//! both sides: tests/unit.rs mirrors tools/host_test.c::test_ui_model case for
//! case. No Slint, no std: compiles into the no_std app AND under `rustc --test`
//! on a PC (ihu_look.rust). The provenance comments carried over on purpose -
//! these numbers are field evidence (QY dead arrows, QZ START, RA/RB/RC), not
//! taste. Geometry is device px on the 768x1024 surface, y from the tile top.
#![allow(dead_code)] // the tap oracle and geometry stay ported: greppable reference
                     // for the band placement lock and for FfiEngine remapped taps,
                     // and tests/unit.rs runs every one of them.

pub const SPUI_ROWS: i32 = 5;
pub const SPUI_VISIBLE: i32 = SPUI_ROWS; // QZ: all rows visible, scroll retired (QY dead-arrow finding)
pub const SPUI_ROW_H: i32 = 44; // RA: 54->44 lifts the buttons into the proven touch band
pub const SPUI_LIST_TOP: i32 = 224;
pub const SPUI_BTN_Y: i32 = SPUI_LIST_TOP + SPUI_VISIBLE * SPUI_ROW_H + 8; // 452
pub const SPUI_BTN_H: i32 = 90; // RA: 72->90 buys back the area the digitizer eats at the bottom edge
pub const SPUI_TEXTW: i32 = 96;
pub const SPUI_HIT_X0: i32 = 24;
pub const SPUI_HIT_X1: i32 = 744;

// picker rows, all default-checked when deliverable
pub const SP_ROW_NOR: i32 = 0; // DRF1 -> nor-full.bin
pub const SP_ROW_EMMC: i32 = 1; // DSK0 -> emmc-NNN.bin
pub const SP_ROW_TAIL: i32 = 2; // SWDL tail (byte-subset of EMMC)
pub const SP_ROW_KEYS: i32 = 3; // nor.c key walk -> sensusprobe
pub const SP_ROW_FORE: i32 = 4; // forensics -> sensusprobe

pub const SPUI_H_NONE: i32 = 0;
pub const SPUI_H_ROW: i32 = 1;
pub const SPUI_H_START: i32 = 4;
pub const SPUI_H_CANCEL: i32 = 5;

// RC (RB field): ONE control per screen - the picker band is START, the same
// band while running is CANCEL. The wide band doubles the proven target; an
// accidental START needs two taps on two screens, which is the honest confirm.
pub const SPUI_B_ONE_X0: i32 = 192;
pub const SPUI_B_ONE_X1: i32 = 744;

// cfg cap= modes
pub const SPUI_CAP_OFF: i32 = 0;
pub const SPUI_CAP_AUTO: i32 = 1;
pub const SPUI_CAP_PICK: i32 = 2;

// g_probe_state values beyond the legacy 0 idle / 1 running / 2 done / 3 cancelled
pub const SP_ST_TARGETS: i32 = 4;
pub const SP_ST_CAPTURE: i32 = 5;

// raw-capture engine choice after subsumption
pub const SPUI_PLAN_NONE: i32 = 0;
pub const SPUI_PLAN_CAP32: i32 = 1; // sls13n closed set
pub const SPUI_PLAN_TAIL: i32 = 2; // sensusprobe custom range

// spui_state_next events
pub const SPUI_EV_SCAN_DONE: i32 = 0;
pub const SPUI_EV_START: i32 = 1;
pub const SPUI_EV_CANCEL: i32 = 2;
pub const SPUI_EV_CAP_DONE: i32 = 3;

pub const SPTAIL_START_LBA: u32 = 10747904; // handoff_32_constants E6: MBR hole[1]
pub const SPUI_CHUNK: u32 = 0x40000; // 256 KiB

pub const fn row_b(row: i32) -> i32 {
    1 << row
}

pub const SP_ROW_RAWMASK: i32 = row_b(SP_ROW_NOR) | row_b(SP_ROW_EMMC) | row_b(SP_ROW_TAIL);

pub fn spui_scroll_clamp(scroll: i32, nrows: i32) -> i32 {
    let mut max = nrows - SPUI_VISIBLE;
    if max < 0 {
        max = 0;
    }
    if scroll < 0 {
        return 0;
    }
    if scroll > max {
        return max;
    }
    scroll
}

/// tap -> (what, row). Row is the absolute row index for SPUI_H_ROW, else -1.
/// `running` = capture/harvest in progress: the same button band is CANCEL (RC).
pub fn spui_hit(x: i32, y: i32, scroll: i32, tile_top: i32, running: bool) -> (i32, i32) {
    if x < SPUI_HIT_X0 || x > SPUI_HIT_X1 {
        return (SPUI_H_NONE, -1);
    }
    let sy = y - tile_top;
    if sy >= SPUI_LIST_TOP && sy < SPUI_LIST_TOP + SPUI_VISIBLE * SPUI_ROW_H {
        let row = spui_scroll_clamp(scroll, SPUI_ROWS) + (sy - SPUI_LIST_TOP) / SPUI_ROW_H;
        return (SPUI_H_ROW, row);
    }
    if sy >= SPUI_BTN_Y && sy < SPUI_BTN_Y + SPUI_BTN_H && x >= SPUI_B_ONE_X0 && x <= SPUI_B_ONE_X1
    {
        return (if running { SPUI_H_CANCEL } else { SPUI_H_START }, -1);
    }
    (SPUI_H_NONE, -1)
}

pub fn spui_toggle(mask: i32, row: i32) -> i32 {
    if row < 0 || row >= SPUI_ROWS {
        return mask;
    }
    mask ^ row_b(row)
}

/// The SWDL tail row is byte-subsumed by the full eMMC row: when both are
/// checked, capture eMMC only - tail visibly un-checks at START (the corrected
/// mask is written back before any IO).
pub fn spui_subsume(mask: i32) -> i32 {
    if (mask & row_b(SP_ROW_EMMC)) != 0 && (mask & row_b(SP_ROW_TAIL)) != 0 {
        mask & !row_b(SP_ROW_TAIL)
    } else {
        mask
    }
}

pub fn spui_plan(mask: i32) -> i32 {
    let mask = spui_subsume(mask);
    if (mask & (row_b(SP_ROW_NOR) | row_b(SP_ROW_EMMC))) != 0 {
        SPUI_PLAN_CAP32
    } else if (mask & row_b(SP_ROW_TAIL)) != 0 {
        SPUI_PLAN_TAIL
    } else {
        SPUI_PLAN_NONE
    }
}

/// INTEGRITY RULE: capture.txt (the sls13n completeness marker) comes only
/// from a complete cap32 run over checked NOR/eMMC rows. A tail-only selection
/// is a custom range and must NEVER produce capture.txt. Never a partial picture.
pub fn spui_emits_catalog(mask: i32) -> bool {
    spui_plan(mask) == SPUI_PLAN_CAP32
}

/// SWDL tail custom range [SPTAIL_START_LBA, total_sectors) on DSK0.
/// 3.2: 10747904..13434880 = 1312 MiB. A device ending at/before the region
/// start refuses (None).
pub fn spui_tail_range(total_sectors: u32, bps: u32) -> Option<(u64, u64)> {
    let bps = if bps == 0 { 512 } else { bps } as u64;
    if (total_sectors as u64) <= SPTAIL_START_LBA as u64 {
        return None;
    }
    Some((
        SPTAIL_START_LBA as u64 * bps,
        (total_sectors as u64 - SPTAIL_START_LBA as u64) * bps,
    ))
}

pub fn spui_chunk_count(bytes: u64, chunk: u32) -> u32 {
    if chunk == 0 {
        return 0;
    }
    ((bytes + chunk as u64 - 1) / chunk as u64) as u32
}

/// per-mille progress: 0..1000, total 0 -> 0
pub fn spui_permille(done: u64, total: u64) -> i32 {
    if total == 0 {
        return 0;
    }
    if done >= total {
        return 1000;
    }
    ((done * 1000) / total) as i32
}

/// ETA minutes from the session rate so far: -1 = not computable yet,
/// 999 = beyond display range (">16 h"). Raw rate, no smoothing - honest on
/// this bus (sleep/resume changes speed mid-run; the number just follows reality).
pub fn spui_eta_minutes(done: u64, total: u64, elapsed_s: u64) -> i32 {
    if done == 0 || total == 0 || done >= total {
        return -1;
    }
    let mut est = (elapsed_s * (total - done) + done - 1) / done; // ceil s
    est = (est + 59) / 60;
    if est > 999 {
        999
    } else {
        est as i32
    }
}

/// Free-space gate at START: total + 2 MiB margin (the same one cap32_space_ok
/// re-checks). Raw rows walk in DRAW order; a row whose cumulative footprint
/// no longer fits is dropped (visible '!space'). Export rows (keys/forensics)
/// are never space-trimmed. Returns (kept mask, dropped bits).
pub fn spui_space_trim(row_bytes: &[u64; SPUI_ROWS as usize], mask: i32, free_bytes: u64) -> (i32, i32) {
    const MARGIN: u64 = 0x200000; // CAP32_FREE_MARGIN
    const ORDER: [i32; 3] = [SP_ROW_NOR, SP_ROW_EMMC, SP_ROW_TAIL];
    let mut used = 0u64;
    let mut keep = 0i32;
    let mut dropped = 0i32;
    for &r in ORDER.iter() {
        if (mask & row_b(r)) == 0 {
            continue;
        }
        if used + row_bytes[r as usize] + MARGIN <= free_bytes {
            used += row_bytes[r as usize];
            keep |= row_b(r);
        } else {
            dropped |= row_b(r);
        }
    }
    ((mask & !SP_ROW_RAWMASK) | keep, dropped)
}

/// Pure machine transition (the host-tested spec of probe_thread):
/// st in {1, SP_ST_TARGETS, SP_ST_CAPTURE}, cap_mode SPUI_CAP_*, mask = picker selection.
pub fn spui_state_next(st: i32, ev: i32, cap_mode: i32, mask: i32) -> i32 {
    // if/else on purpose: a bare const identifier in a `match` pattern is a
    // fresh binding in Rust, not the constant - the C switch is NOT copyable.
    if ev == SPUI_EV_SCAN_DONE {
        if st != 1 {
            return st;
        }
        if cap_mode == SPUI_CAP_OFF {
            2 // today's flow: inline export
        } else if cap_mode == SPUI_CAP_AUTO {
            SP_ST_CAPTURE
        } else {
            SP_ST_TARGETS
        }
    } else if ev == SPUI_EV_START {
        if st != SP_ST_TARGETS {
            return st;
        }
        if spui_plan(mask) == SPUI_PLAN_NONE
            && (mask & (row_b(SP_ROW_KEYS) | row_b(SP_ROW_FORE))) == 0
        {
            return SP_ST_TARGETS; // nothing selected: stay
        }
        SP_ST_CAPTURE
    } else if ev == SPUI_EV_CANCEL {
        if st == 1 || st == SP_ST_TARGETS || st == SP_ST_CAPTURE {
            3
        } else {
            st
        }
    } else if ev == SPUI_EV_CAP_DONE {
        if st == SP_ST_CAPTURE {
            2
        } else {
            st
        }
    } else {
        st
    }
}
