// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! The measurement loop.
//!
//! Every timed region runs with local IRQs disabled (saved and restored per
//! window, since `kruntime` enables interrupts before `main()`), so no
//! preemption or timer tick perturbs a measurement. Results are emitted on the
//! console as one parseable `BENCH ...` line per benchmark; nothing is printed
//! inside a timed region.

use karch::{restore_irq, save_irq_and_disable};
use khal::time;

use crate::{BENCHMARKS, Benchmark, isb};

/// Number of samples for the read-latency calibration.
const CALIB_SAMPLES: u32 = 1000;

/// Run every registered benchmark and emit one result line each.
///
/// Output (one line per benchmark):
/// `BENCH name=<> cat=<> iters=<> run_ticks=<> ctrl_ticks=<> net_ticks=<> net_ns=<> per_op_mticks=<>`
/// where `per_op_mticks = net_ticks * 1000 / iters` (milli-ticks per op, integer
/// to avoid floating point in the kernel; divide by 1000 then by `timer_freq_hz`
/// off-box for seconds).
pub fn run_all() {
    print_meta();
    calibrate();

    for b in BENCHMARKS.iter() {
        run_one(b);
    }

    kprintln!("BENCH-DONE count={}", BENCHMARKS.len());
}

/// Emit the guest-known run context. The host run procedure records the rest
/// (pKVM on/off, crosvm command line, pinning, memory size, kernel commit).
fn print_meta() {
    kprintln!(
        "BENCH-META platform={} arch={} cpu_num={} timer_freq_hz={} commit={} build_time={}",
        kbuild_config::PLATFORM,
        kbuild_config::ARCH,
        kbuild_config::CPU_NUM,
        time::freq(),
        option_env!("KBUILD_GIT_COMMIT").unwrap_or("unknown"),
        option_env!("KBUILD_BUILD_TIME").unwrap_or("unknown"),
    );
}

/// Measure the cost of two back-to-back counter reads (the measurement noise
/// floor). Its differential between regular and protected VM should be ~0; the
/// absolute minimum characterizes counter resolution and read latency.
fn calibrate() {
    let flags = save_irq_and_disable();
    let mut min = u64::MAX;
    for _ in 0..CALIB_SAMPLES {
        isb();
        let a = time::now_ticks();
        isb();
        let b = time::now_ticks();
        let d = b.wrapping_sub(a);
        if d < min {
            min = d;
        }
    }
    restore_irq(flags);
    kprintln!("BENCH-CALIB read_delta_min_ticks={}", min);
}

/// Time a single function over `iters` iterations with IRQs disabled and the
/// timed region bounded by instruction barriers.
fn measure(f: fn(u64), iters: u64) -> u64 {
    let flags = save_irq_and_disable();
    isb();
    let t0 = time::now_ticks();
    f(iters);
    isb();
    let t1 = time::now_ticks();
    restore_irq(flags);
    t1.wrapping_sub(t0)
}

fn run_one(b: &Benchmark) {
    (b.init)();
    let run_ticks = measure(b.run, b.iters);
    let ctrl_ticks = measure(b.control, b.iters);
    (b.cleanup)();

    // Signed delta on purpose: control can exceed run for ~0-cost operations
    // (e.g. `idle`), and a saturating 0 would hide that measurement noise. Raw
    // run/ctrl ticks are printed too, so off-box analysis can recompute freely.
    let net_ticks: i64 = run_ticks as i64 - ctrl_ticks as i64;
    let net_ns: i64 = ticks_to_ns_signed(net_ticks);
    let per_op_mticks: i64 = if b.iters > 0 {
        net_ticks * 1000 / b.iters as i64
    } else {
        0
    };

    kprintln!(
        "BENCH name={} cat={} iters={} run_ticks={} ctrl_ticks={} net_ticks={} net_ns={} per_op_mticks={}",
        b.name,
        b.category,
        b.iters,
        run_ticks,
        ctrl_ticks,
        net_ticks,
        net_ns,
        per_op_mticks,
    );
}

/// Convert a signed tick delta to nanoseconds, preserving sign (`khal::time::t2ns`
/// only accepts unsigned ticks).
fn ticks_to_ns_signed(ticks: i64) -> i64 {
    if ticks >= 0 {
        time::t2ns(ticks as u64) as i64
    } else {
        -(time::t2ns((-ticks) as u64) as i64)
    }
}
