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
        "BENCH-META platform={} arch={} cpu_num={} timer_freq_hz={}",
        kbuild_config::PLATFORM,
        kbuild_config::ARCH,
        kbuild_config::CPU_NUM,
        time::freq(),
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

    let net = run_ticks.saturating_sub(ctrl_ticks);
    let per_op_mticks = if b.iters > 0 {
        net.saturating_mul(1000) / b.iters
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
        net,
        time::t2ns(net),
        per_op_mticks,
    );
}
