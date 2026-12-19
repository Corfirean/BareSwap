// SPDX-License-Identifier: MIT OR Apache-2.0

//! AMD-V (SVM) plumbing.
//!
//! Stage 1 deliverable is a *documented skeleton*: CPU feature detection
//! and the known-good pieces of the SVM ABI. The actual
//! `VMRUN`/`VMLOAD`/`VMMCALL` flow lands in stage 2 inside QEMU.
//!
//! References:
//! * AMD APM Vol. 2, Ch. 15 "SVM" (VMCB layout, instruction semantics).
//! * AMD APM Vol. 2, Table 15-11 (VMEXIT codes).
//!
//! SAFETY: functions in this module execute privileged virtualization
//! instructions. They must only run in ring 0 with SVM enabled by the
//! firmware, and only on CPUs where [`svm_supported`] reported support.

/// CPUID leaf that must be present for any AMD extended features.
pub const CPUID_LEAF_AMDAWARE: u32 = 0x8000_0000;
/// CPUID leaf reporting SVM capability (EDX bits).
pub const CPUID_LEAF_SVM: u32 = 0x8000_000A;

/// SVM capability bits in CPUID leaf 0x8000000A EDX.
pub mod svm_cpuid_edx {
    /// SVM supported.
    pub const SVM: u32 = 1 << 0;
    /// Nested paging (NPT) supported.
    pub const NPT: u32 = 1 << 2;
    /// LBR virtualization.
    pub const LBRV: u32 = 1 << 3;
}

/// Decoded SVM features (pure function of the CPUID EDX value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvmFeatures {
    /// SVM is available.
    pub svm: bool,
    /// Nested page tables are available.
    pub npt: bool,
}

/// Decode CPUID leaf 0x8000000A EDX.
#[must_use]
pub const fn decode_svm_features(edx: u32) -> SvmFeatures {
    SvmFeatures {
        svm: edx & svm_cpuid_edx::SVM != 0,
        npt: edx & svm_cpuid_edx::NPT != 0,
    }
}

/// Run CPUID leaf `leaf`, returning `(eax, ebx, ecx, edx)`.
#[cfg(target_arch = "x86_64")]
#[inline]
#[must_use]
pub fn cpuid(leaf: u32) -> (u32, u32, u32, u32) {
    let r = core::arch::x86_64::__cpuid(leaf);
    (r.eax, r.ebx, r.ecx, r.edx)
}

/// Query SVM support from real hardware.
#[cfg(target_arch = "x86_64")]
#[must_use]
pub fn svm_supported() -> SvmFeatures {
    let (max_leaf, _, _, _) = cpuid(0x8000_0000);
    if max_leaf < CPUID_LEAF_SVM {
        return SvmFeatures {
            svm: false,
            npt: false,
        };
    }
    let (_, _, _, edx) = cpuid(CPUID_LEAF_SVM);
    decode_svm_features(edx)
}

/// SVM support probe for non-x86_64 hosts (always "unsupported").
#[cfg(not(target_arch = "x86_64"))]
#[must_use]
pub const fn svm_supported() -> SvmFeatures {
    SvmFeatures {
        svm: false,
        npt: false,
    }
}

/// VMCB state-save area offsets we touch in stage 2.
///
/// Offsets are from AMD APM Vol. 2, Figure 15-8 (state save area). Each is
/// a 16-bit selector or 64-bit register field at the given offset.
pub mod vmcb_state {
    /// Offset of the ES selector (2 bytes).
    pub const ES_SEL: u64 = 0x0000;
    /// Offset of the CS selector (2 bytes).
    pub const CS_SEL: u64 = 0x0010;
    /// Offset of the SS selector (2 bytes).
    pub const SS_SEL: u64 = 0x0020;
    /// Offset of the DS selector (2 bytes).
    pub const DS_SEL: u64 = 0x0030;
    /// Offset of RSP (8 bytes).
    pub const RSP: u64 = 0x0080;
    /// Offset of RIP (8 bytes).
    pub const RIP: u64 = 0x0110;
}

/// VMEXIT reason codes (VMCB offset 0x00, low byte).
///
/// TODO(stage-2): fill the full table from AMD APM Vol. 2 Table 15-11 and
/// validate every value against QEMU's `target/i386/svm.c` before relying
/// on it. Only codes we are confident about today are listed.
pub mod exit_codes {
    /// Guest executed `vmmcall`.
    pub const VMCALL: u8 = 0x61;
    /// Guest executed `hlt` (intercepted). TODO(stage-2): verify value.
    pub const HLT: u8 = 0x6C;
}

/// VMCALL from guest to hypervisor.
///
/// # Safety
/// Executes `vmmcall`; only valid while running as a guest under our own
/// hypervisor. Never call from the host OS.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmmcall() {
    // SAFETY: guarded by the `amdsvm` feature; callers must be in guest
    // mode with SVM active.
    unsafe {
        core::arch::asm!("vmmcall", options(nostack, nomem));
    }
}

/// VMRUN: enter guest mode with the VMCB at physical address `vmcb_pa`.
///
/// # Safety
/// Ring 0 + SVM enabled + fully valid VMCB. Unspecified behavior otherwise.
///
/// TODO(stage-2): validate VMCB control/state fields before the first VMRUN.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmrun(vmcb_pa: u64) {
    // SAFETY: see above.
    unsafe {
        core::arch::asm!("vmrun [{}]", in(reg) vmcb_pa, options(nostack, nomem));
    }
}

/// VMLOAD: load segment/state registers from the VMCB at `vmcb_pa`.
///
/// # Safety
/// Ring 0 + SVM enabled.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmload(vmcb_pa: u64) {
    // SAFETY: see [`vmrun`].
    unsafe {
        core::arch::asm!("vmload [{}]", in(reg) vmcb_pa, options(nostack, nomem));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_features() {
        let f = decode_svm_features(svm_cpuid_edx::SVM | svm_cpuid_edx::NPT);
        assert!(f.svm);
        assert!(f.npt);
        let f = decode_svm_features(0);
        assert!(!f.svm);
        assert!(!f.npt);
    }

    #[test]
    fn svm_leaf_constant() {
        assert_eq!(CPUID_LEAF_SVM, 0x8000_000A);
        assert_eq!(CPUID_LEAF_AMDAWARE, 0x8000_0000);
    }
}
