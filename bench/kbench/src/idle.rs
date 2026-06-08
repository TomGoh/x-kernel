// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! The `idle` validation benchmark.

use core::hint::black_box;

use crate::{BENCHMARKS, Benchmark, noop, register_benchmark};

/// `idle`: `run` and `control` are the *same* empty loop, so the subtracted
/// per-operation result is ~0. This is a measurement gate — it proves the
/// harness's control subtraction and barriers cancel loop/timing overhead — and
/// is explicitly *not* a pKVM-overhead figure (its differential should be ~0).
#[register_benchmark(BENCHMARKS)]
static IDLE: Benchmark = Benchmark {
    name: "idle",
    category: "idle",
    init: noop,
    run: idle_loop,
    control: idle_loop,
    cleanup: noop,
    iters: 1_000_000,
};

fn idle_loop(iters: u64) {
    let mut i = 0u64;
    while i < iters {
        black_box(i);
        i = i.wrapping_add(1);
    }
}
