// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Floating-point/SIMD operations for AArch64.

use aarch64_cpu::{
    asm::barrier,
    registers::{CPACR_EL1, CNTKCTL_EL1, Writeable},
};

/// Enable FP/SIMD instructions by setting the `FPEN` field in `CPACR_EL1`.
/// Also enable EL0 access to the virtual counter timer (CNTVCT_EL0) so that
/// userspace libc (musl) can read the timer directly via MRS instruction
/// for clock_gettime() fast path.
#[inline]
pub fn enable_fp() {
    CPACR_EL1.write(CPACR_EL1::FPEN::TrapNothing);
    // Allow EL0 to read CNTVCT_EL0 (virtual counter) and CNTFRQ_EL0 (frequency).
    // Without this, musl's clock_gettime() triggers a trap when it uses
    // MRS to read the virtual timer count.
    CNTKCTL_EL1.write(CNTKCTL_EL1::EL0VCTEN::SET + CNTKCTL_EL1::EL0PCTEN::SET);
    barrier::isb(barrier::SY);
}
