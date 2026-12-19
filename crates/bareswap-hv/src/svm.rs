// SPDX-License-Identifier: MIT OR Apache-2.0

//! AMD-V (SVM) plumbing.
//!
//! Stage 1 deliverable is a *documented skeleton*: CPU feature detection
//! and the known-good pieces of the SVM ABI. The actual
//! `VMRUN`/`VMLOAD`/`VMMCALL` flow lands in stage 2 inside QEMU.
//!
//! References:
//! * AMD APM Vol. 2, Ch. 15 "SVM" (VMCB layout, instruction semantics).
//! * AMD APM Vol. 2, Appendix C (SVM intercept exit codes).
//!
//! SAFETY: functions in this module execute privileged virtualization
//! instructions. They must only run in ring 0 with SVM enabled by the
//! firmware, and only on CPUs where [`svm_supported`] reported support.

/// Extended CPUID leaf reporting the maximum extended leaf.
pub const CPUID_LEAF_AMDAWARE: u32 = 0x8000_0000;
/// Extended CPUID leaf reporting SVM availability in ECX bit 2.
pub const CPUID_LEAF_EXT_FEATURES: u32 = 0x8000_0001;
/// CPUID leaf reporting SVM revision and sub-features in EDX.
pub const CPUID_LEAF_SVM: u32 = 0x8000_000A;

/// Extended feature bits in CPUID leaf 0x80000001 ECX.
pub mod ext_cpuid_ecx {
    /// Secure Virtual Machine (AMD-V / SVM) supported.
    pub const SVM: u32 = 1 << 2;
}

/// SVM capability bits in CPUID leaf 0x8000000A EDX (AMD APM Vol. 2 §15.4).
pub mod svm_cpuid_edx {
    /// Nested paging (NPT) supported.
    pub const NPT: u32 = 1 << 0;
    /// LBR virtualization.
    pub const LBRV: u32 = 1 << 1;
    /// SVM lock (VM_CR.LOCK support).
    pub const SVML: u32 = 1 << 2;
    /// Next-RIP save on VMEXIT.
    pub const NRIPS: u32 = 1 << 3;
}

/// Decoded SVM features (pure function of CPUID leaves 0x80000001 and 0x8000000A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvmFeatures {
    /// SVM is available (`0x80000001:ECX[2]`).
    pub svm: bool,
    /// Nested page tables are available (`0x8000000A:EDX[0]`).
    pub npt: bool,
    /// Next-RIP save is available (`0x8000000A:EDX[3]`).
    pub nrips: bool,
}

/// Decode CPUID leaf 0x80000001 ECX and leaf 0x8000000A EDX.
#[must_use]
pub const fn decode_svm_features(ext_ecx: u32, svm_edx: u32) -> SvmFeatures {
    if ext_ecx & ext_cpuid_ecx::SVM == 0 {
        return SvmFeatures {
            svm: false,
            npt: false,
            nrips: false,
        };
    }
    SvmFeatures {
        svm: true,
        npt: svm_edx & svm_cpuid_edx::NPT != 0,
        nrips: svm_edx & svm_cpuid_edx::NRIPS != 0,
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
///
/// Checks the `"AuthenticAMD"` vendor string, CPUID `0x8000_0001:ECX[2]`, and
/// (when available) CPUID `0x8000_000A:EDX`.
///
/// TODO(stage-2): also check `MSR_VM_CR` (`0xC001_0114`) bit 4 (`SVMDIS`) to
/// detect when firmware has disabled SVM in BIOS setup.
#[cfg(target_arch = "x86_64")]
#[must_use]
pub fn svm_supported() -> SvmFeatures {
    let (_, ebx, ecx, edx) = cpuid(0);
    // "AuthenticAMD" packed in EBX, EDX, ECX (little-endian).
    let is_amd = ebx == 0x6874_7541 && edx == 0x6974_6E65 && ecx == 0x444D_4163;
    if !is_amd {
        return SvmFeatures {
            svm: false,
            npt: false,
            nrips: false,
        };
    }

    let (max_leaf, _, _, _) = cpuid(CPUID_LEAF_AMDAWARE);
    if max_leaf < CPUID_LEAF_EXT_FEATURES {
        return SvmFeatures {
            svm: false,
            npt: false,
            nrips: false,
        };
    }

    let (_, _, ext_ecx, _) = cpuid(CPUID_LEAF_EXT_FEATURES);
    let svm_edx = if max_leaf >= CPUID_LEAF_SVM {
        cpuid(CPUID_LEAF_SVM).3
    } else {
        0
    };
    decode_svm_features(ext_ecx, svm_edx)
}

/// SVM support probe for non-x86_64 hosts (always "unsupported").
#[cfg(not(target_arch = "x86_64"))]
#[must_use]
pub const fn svm_supported() -> SvmFeatures {
    SvmFeatures {
        svm: false,
        npt: false,
        nrips: false,
    }
}

/// Offset of the 64-bit `EXITCODE` field inside the VMCB control area.
pub const VMCB_EXITCODE_OFFSET: u64 = 0x0070;

/// Start offset of the VMCB state-save area from the beginning of the VMCB.
pub const VMCB_STATE_SAVE_OFFSET: u64 = 0x0400;

/// VMCB state-save area offsets relative to [`VMCB_STATE_SAVE_OFFSET`].
///
/// Offsets are from AMD APM Vol. 2, Table B-2 (VMCB Layout, State Save Area).
pub mod vmcb_state {
    /// Offset of the ES selector (2 bytes).
    pub const ES_SEL: u64 = 0x0000;
    /// Offset of the CS selector (2 bytes).
    pub const CS_SEL: u64 = 0x0010;
    /// Offset of the SS selector (2 bytes).
    pub const SS_SEL: u64 = 0x0020;
    /// Offset of the DS selector (2 bytes).
    pub const DS_SEL: u64 = 0x0030;
    /// Offset of the IDTR descriptor (16 bytes).
    pub const IDTR: u64 = 0x0080;
    /// Offset of RIP (8 bytes).
    pub const RIP: u64 = 0x0178;
    /// Offset of RSP (8 bytes).
    pub const RSP: u64 = 0x01D8;
    /// Offset of RAX (8 bytes).
    pub const RAX: u64 = 0x01F8;
}

/// 64-bit VMEXIT reason codes stored at VMCB offset [`VMCB_EXITCODE_OFFSET`]
/// (`0x070`, AMD APM Vol. 2, Appendix C).
pub mod exit_codes {
    /// Physical NMI intercepted.
    pub const NMI: u64 = 0x61;
    /// Guest executed `hlt`.
    pub const HLT: u64 = 0x78;
    /// Guest executed an intercepted port I/O instruction (`in`/`out`/`ins`/`outs`).
    pub const IOIO: u64 = 0x7B;
    /// Guest executed `rdmsr`/`wrmsr`.
    pub const MSR: u64 = 0x7C;
    /// Guest executed `vmmcall`.
    pub const VMMCALL: u64 = 0x81;
    /// Nested page fault.
    pub const NPF: u64 = 0x400;
    /// Invalid guest state / VMCB consistency check failure (`-1i64`).
    pub const INVALID: u64 = u64::MAX;
}

/// VMMCALL from guest to hypervisor.
///
/// # Safety
/// Executes `vmmcall`; only valid while running as a guest under our own
/// hypervisor. Never call from the host OS.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmmcall() {
    // SAFETY: guarded by the `amdsvm` feature; callers must be in guest
    // mode with SVM active. `nomem` is intentionally omitted because the
    // hypervisor may update shared guest memory before resuming.
    unsafe {
        core::arch::asm!("vmmcall", options(nostack));
    }
}

/// VMRUN: enter guest mode with the VMCB at physical address `vmcb_pa`.
///
/// # Safety
/// Ring 0 + SVM enabled + fully valid 4 KiB-aligned VMCB.
///
/// TODO(stage-2): wrap `vmrun` in a full assembly trampoline that saves and
/// restores all host/guest GPRs (`rbx`..`r15`), `vmsave`/`vmload`, and clears
/// GIF (`clgi`/`stgi`) before executing against a real guest.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmrun(vmcb_pa: u64) {
    // SAFETY: see above; `vmrun` reads the VMCB physical address from `rax`.
    // `nomem` is omitted because the guest freely mutates memory.
    unsafe {
        core::arch::asm!("vmrun", in("rax") vmcb_pa, options(nostack));
    }
}

/// VMLOAD: load additional guest/host state registers from the VMCB at `vmcb_pa`.
///
/// # Safety
/// Ring 0 + SVM enabled + valid 4 KiB-aligned VMCB physical address.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmload(vmcb_pa: u64) {
    // SAFETY: `vmload` reads the VMCB physical address from `rax`.
    unsafe {
        core::arch::asm!("vmload", in("rax") vmcb_pa, options(nostack));
    }
}

/// VMSAVE: save additional guest/host state registers to the VMCB at `vmcb_pa`.
///
/// # Safety
/// Ring 0 + SVM enabled + valid 4 KiB-aligned VMCB physical address.
#[cfg(feature = "amdsvm")]
pub unsafe fn vmsave(vmcb_pa: u64) {
    // SAFETY: `vmsave` reads the VMCB physical address from `rax`.
    unsafe {
        core::arch::asm!("vmsave", in("rax") vmcb_pa, options(nostack));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_features_checks_ext_svm_gate() {
        let f = decode_svm_features(
            ext_cpuid_ecx::SVM,
            svm_cpuid_edx::NPT | svm_cpuid_edx::NRIPS,
        );
        assert!(f.svm);
        assert!(f.npt);
        assert!(f.nrips);

        // Even if 0x8000000A bits are set, missing 0x80000001:ECX[2] masks them off.
        let disabled = decode_svm_features(0, svm_cpuid_edx::NPT | svm_cpuid_edx::NRIPS);
        assert!(!disabled.svm);
        assert!(!disabled.npt);
        assert!(!disabled.nrips);
    }

    #[test]
    fn constants_match_amd_apm() {
        assert_eq!(CPUID_LEAF_AMDAWARE, 0x8000_0000);
        assert_eq!(CPUID_LEAF_EXT_FEATURES, 0x8000_0001);
        assert_eq!(CPUID_LEAF_SVM, 0x8000_000A);
        assert_eq!(ext_cpuid_ecx::SVM, 1 << 2);
        assert_eq!(svm_cpuid_edx::NPT, 1 << 0);
        assert_eq!(svm_cpuid_edx::LBRV, 1 << 1);
        assert_eq!(svm_cpuid_edx::SVML, 1 << 2);
        assert_eq!(svm_cpuid_edx::NRIPS, 1 << 3);

        assert_eq!(VMCB_EXITCODE_OFFSET, 0x0070);
        assert_eq!(VMCB_STATE_SAVE_OFFSET, 0x0400);
        assert_eq!(vmcb_state::IDTR, 0x0080);
        assert_eq!(vmcb_state::RIP, 0x0178);
        assert_eq!(vmcb_state::RSP, 0x01D8);
        assert_eq!(vmcb_state::RAX, 0x01F8);

        assert_eq!(exit_codes::NMI, 0x61);
        assert_eq!(exit_codes::HLT, 0x78);
        assert_eq!(exit_codes::VMMCALL, 0x81);
        assert_eq!(exit_codes::NPF, 0x400);
        assert_eq!(exit_codes::INVALID, u64::MAX);
    }
}
