// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Minimal in-kernel micro-benchmark harness for x-kernel.
//!
//! Inspired by the HyperBench paper: instead of running a benchmark suite *on
//! top of* a guest OS, the kernel *is* the benchmark. Each [`Benchmark`]
//! exercises one virtualization-sensitive operation; the harness times a `run`
//! loop and an identical `control` loop (minus the operation) and reports the
//! per-operation cost as `(run - control) / iters`, cancelling loop and timing
//! overhead.
//!
//! Because x-kernel cannot run bare-metal, the intended metric is not
//! guest-vs-native but a differential between two crosvm modes of the *same*
//! binary: `pKVM tax = cycles(protected VM) / cycles(regular VM) - 1` per
//! micro-event. The harness only needs to emit clean per-event numbers; the
//! ratio is computed off-box from two runs.
//!
//! Phase 1 ships only the [`idle`] validation benchmark plus a read-latency
//! calibration. The real pKVM-sensitive suite (stage-2 faults, MMIO traps, HVC,
//! and — once SMP is restored — IPI) is layered on later simply by registering
//! more [`Benchmark`] descriptors into [`BENCHMARKS`].

#![no_std]

#[macro_use]
extern crate klogger;

mod idle;
pub mod runner;

/// `linkme` aliases: one name to declare the registry, one to register into it.
pub use linkme::{
    distributed_slice as benchmark_registry, distributed_slice as register_benchmark,
};

/// A single micro-benchmark descriptor (the HyperBench `benchmark_t` analog).
///
/// `run` and `control` must be identical except that `control` omits the single
/// virtualization-sensitive operation under test, so that subtracting their
/// measured times isolates that operation's cost.
#[derive(Clone, Copy)]
pub struct Benchmark {
    /// Short benchmark name, e.g. `"idle"`.
    pub name: &'static str,
    /// Category, e.g. `"idle"`, `"memory"`, `"io"`, `"exception"`.
    pub category: &'static str,
    /// Prepare runtime state. Called once before measurement.
    pub init: fn(),
    /// The measured loop: performs the sensitive operation `iters` times.
    pub run: fn(u64),
    /// The control loop: identical to `run` minus the sensitive operation.
    pub control: fn(u64),
    /// Tear down state. Called once after measurement.
    pub cleanup: fn(),
    /// Iteration count, chosen large enough to amortize measurement noise.
    pub iters: u64,
}

/// Registry of all benchmarks, populated at link time via `linkme`.
///
/// The matching `linkme_BENCHMARKS` / `linkm2_BENCHMARKS` output sections must be
/// kept by the linker script (see `boot/kernel-boot/linker.lds.S`), or the
/// registered descriptors would be garbage-collected.
#[benchmark_registry]
pub static BENCHMARKS: [Benchmark];

/// A no-op `init`/`cleanup` for benchmarks that need no setup or teardown.
pub fn noop() {}

/// AArch64 instruction synchronization barrier, used to bound a timed region so
/// the counter reads are not speculated or reordered around the measured work.
#[inline(always)]
pub(crate) fn isb() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `isb` is an unprivileged barrier with no operands and no effect
    // beyond instruction-stream ordering; always valid to execute.
    unsafe {
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));
    }
}
