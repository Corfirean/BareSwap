// SPDX-License-Identifier: MIT OR Apache-2.0

//! AMD-V (SVM) plumbing.
//!
//! Stage 1 delivered CPU feature detection and verified constants. Stage 2
//! adds the 4 KiB [`Vmcb`] layout builder, [`GuestRegs`], host state capture,
//! SVM enable (`EFER.SVME` + `MSR_VM_HSAVE_PA`), and a register-preserving
//! `VMRUN` assembly trampoline (`vmrun_with_regs`).
//!
//! References:
//! * AMD APM Vol. 2, Ch. 15 "SVM" (VMCB layout, instruction semantics).
//! * AMD APM Vol. 2, Table B-1 / B-2 (VMCB control and state-save areas).
//! * AMD APM Vol. 2, Appendix C (SVM intercept exit codes).
//!
//! SAFETY: privileged virtualization functions must only run in ring 0 with
//! SVM enabled by firmware, and only on CPUs where [`svm_supported`] reports
//! support.

/// Extended CPUID leaf reporting the maximum extended leaf.
pub const CPUID_LEAF_AMDAWARE: u32 = 0x8000_0000;
/// Extended CPUID leaf reporting SVM availability in ECX bit 2.
pub const CPUID_LEAF_EXT_FEATURES: u32 = 0x8000_0001;
/// CPUID leaf reporting SVM revision and sub-features in EDX.
pub const CPUID_LEAF_SVM: u32 = 0x8000_000A;
/// Standard hypervisor vendor CPUID leaf (`0x4000_0000`).
pub const CPUID_LEAF_HV_VENDOR: u32 = 0x4000_0000;
/// BareSwap hypervisor slot/mailbox discovery leaf (`0x4000_0001`).
pub const CPUID_LEAF_HV_INFO: u32 = 0x4000_0001;
/// CPUID leaf `0x0000_0001` ECX bit 31: running under a hypervisor.
pub const CPUID_HYPERVISOR_PRESENT: u32 = 1 << 31;

/// BareSwap 12-byte hypervisor signature `"BareSwapHV\0\0"` in `EBX:ECX:EDX`.
pub const HV_VENDOR_EBX: u32 = u32::from_le_bytes(*b"Bare");
/// Second 4 bytes of `"BareSwapHV\0\0"`.
pub const HV_VENDOR_ECX: u32 = u32::from_le_bytes(*b"Swap");
/// Third 4 bytes of `"BareSwapHV\0\0"`.
pub const HV_VENDOR_EDX: u32 = u32::from_le_bytes(*b"HV\0\0");

/// Four 32-bit registers returned by a `CPUID` query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuidResult {
    /// `EAX` register value.
    pub eax: u32,
    /// `EBX` register value.
    pub ebx: u32,
    /// `ECX` register value.
    pub ecx: u32,
    /// `EDX` register value.
    pub edx: u32,
}

/// Pure hypervisor `CPUID` filter for guest OSes.
///
/// - Leaf `0x0000_0001`: sets `ECX[31]` (`HYPERVISOR_PRESENT`).
/// - Leaf `0x4000_0000`: returns max HV leaf `0x4000_0001` and `"BareSwapHV\0\0"`.
/// - Leaf `0x4000_0001`: returns `(PROTOCOL_VERSION, active_slot, shared_pa_lo, shared_pa_hi)`.
/// - Leaf `0x8000_0001`: masks out `ECX[2]` (`SVM`) so guests do not attempt nested SVM.
/// - All other leaves pass through `host`.
#[must_use]
pub const fn filter_cpuid(
    leaf: u32,
    _subleaf: u32,
    host: CpuidResult,
    active_slot: u32,
    shared_page_pa: u64,
) -> CpuidResult {
    match leaf {
        0x0000_0001 => CpuidResult {
            ecx: host.ecx | CPUID_HYPERVISOR_PRESENT,
            ..host
        },
        CPUID_LEAF_HV_VENDOR => CpuidResult {
            eax: CPUID_LEAF_HV_INFO,
            ebx: HV_VENDOR_EBX,
            ecx: HV_VENDOR_ECX,
            edx: HV_VENDOR_EDX,
        },
        CPUID_LEAF_HV_INFO => CpuidResult {
            eax: bareswap_protocol::PROTOCOL_VERSION,
            ebx: active_slot,
            ecx: shared_page_pa as u32,
            edx: (shared_page_pa >> 32) as u32,
        },
        CPUID_LEAF_EXT_FEATURES => CpuidResult {
            ecx: host.ecx & !ext_cpuid_ecx::SVM,
            ..host
        },
        // HV-21: hide AMD SVM capability leaf 0x8000_000A from guests.
        CPUID_LEAF_SVM => CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        },
        // NEW-10: hide Spectre MSR bits (IBRS=14, STIBP=15, STIBP_ALWAYS_ON=17, SSBD=24)
        // whose MSR (IA32_SPEC_CTRL=0x48) is not per-slot virtualized; keep IBPB=12
        // since WRMSR(IA32_PRED_CMD=0x49) passes directly to hardware in MSRPM.
        0x8000_0008 => CpuidResult {
            ebx: host.ebx & !((1 << 14) | (1 << 15) | (1 << 17) | (1 << 24)),
            ..host
        },
        _ => host,
    }
}

/// SVM-related and architectural MSR addresses and bit definitions (AMD APM Vol. 2 §15.30).
pub mod msr {
    /// Time Stamp Counter.
    pub const IA32_TSC: u32 = 0x0000_0010;
    /// Local APIC base physical address and enable flags.
    pub const IA32_APIC_BASE: u32 = 0x0000_001B;
    /// Indirect Branch Prediction Command (IBPB = bit 0, HV-13).
    pub const IA32_PRED_CMD: u32 = 0x0000_0049;
    /// SYSENTER CS selector.
    pub const IA32_SYSENTER_CS: u32 = 0x0000_0174;
    /// SYSENTER ESP.
    pub const IA32_SYSENTER_ESP: u32 = 0x0000_0175;
    /// SYSENTER EIP.
    pub const IA32_SYSENTER_EIP: u32 = 0x0000_0176;
    /// Page Attribute Table.
    pub const IA32_PAT: u32 = 0x0000_0277;

    /// Extended Feature Enable Register.
    pub const EFER: u32 = 0xC000_0080;
    /// SYSCALL target CS/SS.
    pub const STAR: u32 = 0xC000_0081;
    /// SYSCALL 64-bit target RIP.
    pub const LSTAR: u32 = 0xC000_0082;
    /// SYSCALL compat-mode target RIP.
    pub const CSTAR: u32 = 0xC000_0083;
    /// SYSCALL RFLAGS mask.
    pub const SFMASK: u32 = 0xC000_0084;
    /// 64-bit FS segment base.
    pub const FS_BASE: u32 = 0xC000_0100;
    /// 64-bit GS segment base.
    pub const GS_BASE: u32 = 0xC000_0101;
    /// Swapped GS base (`swapgs`).
    pub const KERNEL_GS_BASE: u32 = 0xC000_0102;
    /// Auxiliary TSC value (`rdtscp`).
    pub const TSC_AUX: u32 = 0xC000_0103;

    /// AMD System Configuration MSR (host-only, must stay trapped).
    pub const SYSCFG: u32 = 0xC001_0010;
    /// AMD Hardware Configuration MSR (host-only, must stay trapped).
    pub const HWCR: u32 = 0xC001_0015;
    /// AMD Top of Memory below 4 GiB (host-only, must stay trapped).
    pub const TOP_MEM: u32 = 0xC001_001A;
    /// AMD Top of Memory above 4 GiB (host-only, must stay trapped).
    pub const TOP_MEM2: u32 = 0xC001_001D;
    /// SVM Control Register.
    pub const VM_CR: u32 = 0xC001_0114;
    /// Physical address of the 4 KiB host state-save area.
    pub const VM_HSAVE_PA: u32 = 0xC001_0117;

    /// `EFER.SVME` (bit 12): enables AMD SVM instructions.
    pub const EFER_SVME: u64 = 1 << 12;
    /// `VM_CR.SVMDIS` (bit 4): when set, SVM is disabled in firmware.
    pub const VM_CR_SVMDIS: u64 = 1 << 4;
    /// `IA32_PRED_CMD.IBPB` (bit 0): Indirect Branch Prediction Barrier.
    pub const PRED_CMD_IBPB: u64 = 1 << 0;
}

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
    /// SVM lock (`VM_CR.LOCK` support).
    pub const SVML: u32 = 1 << 2;
    /// Next-RIP save on VMEXIT.
    pub const NRIPS: u32 = 1 << 3;
}

/// Maximum logical CPUs tracked in static `no_std` SMP tables (Stage 4).
pub const MAX_SMP_CPUS: usize = 32;
/// Number of 4 KiB SVM backing pages required per logical CPU
/// (`HSAVE`, `host_vmcb`, `slot1_vmcb`, `slot2_vmcb`).
pub const PAGES_PER_CPU: usize = 4;

/// Per-CPU physical addresses of SVM backing pages for SMP bring-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerCpuPages {
    /// Zero-based logical CPU index (`0` = BSP).
    pub cpu_index: u32,
    /// 4 KiB `MSR_VM_HSAVE_PA` page for this CPU.
    pub hsave_pa: u64,
    /// 4 KiB host `VMSAVE`/`VMLOAD` VMCB for this CPU.
    pub host_vmcb_pa: u64,
    /// 4 KiB Slot 1 guest VMCB for this CPU.
    pub vmcb1_pa: u64,
    /// 4 KiB Slot 2 guest VMCB for this CPU.
    pub vmcb2_pa: u64,
}

/// Partition a contiguous `num_cpus * PAGES_PER_CPU * 4096` backing buffer
/// starting at `base_pa` into per-CPU SVM page descriptors.
#[must_use]
pub fn partition_per_cpu_pages(
    base_pa: u64,
    num_cpus: usize,
    out: &mut [PerCpuPages],
) -> Option<usize> {
    if num_cpus == 0 || num_cpus > out.len() || base_pa == 0 || !base_pa.is_multiple_of(4096) {
        return None;
    }
    let stride = (PAGES_PER_CPU as u64) * 4096;
    for (i, slot) in out.iter_mut().enumerate().take(num_cpus) {
        let cpu_base = base_pa.checked_add((i as u64).checked_mul(stride)?)?;
        *slot = PerCpuPages {
            cpu_index: i as u32,
            hsave_pa: cpu_base,
            host_vmcb_pa: cpu_base + 4096,
            vmcb1_pa: cpu_base + 2 * 4096,
            vmcb2_pa: cpu_base + 3 * 4096,
        };
    }
    Some(num_cpus)
}

/// Decode the logical CPU count from AMD `CPUID 0x0000_0001:EBX[23:16]` and
/// `CPUID 0x8000_0008:ECX[7:0] + 1` (AMD APM Vol. 3).
#[must_use]
pub const fn decode_amd_logical_cpus(leaf1_ebx: u32, leaf8000_0008_ecx: u32) -> u32 {
    let ext_nc = (leaf8000_0008_ecx & 0xFF) + 1;
    let legacy = (leaf1_ebx >> 16) & 0xFF;
    if ext_nc > 1 {
        ext_nc
    } else if legacy > 0 {
        legacy
    } else {
        1
    }
}

/// Query the host logical CPU count via CPUID.
#[cfg(target_arch = "x86_64")]
#[must_use]
pub fn detect_logical_cpus() -> u32 {
    let (_, ebx1, _, _) = cpuid(0x0000_0001);
    let (max_ext, _, _, _) = cpuid(CPUID_LEAF_AMDAWARE);
    let ecx8 = if max_ext >= 0x8000_0008 {
        cpuid(0x8000_0008).2
    } else {
        0
    };
    decode_amd_logical_cpus(ebx1, ecx8)
}

/// Logical CPU count fallback for non-x86_64 hosts.
#[cfg(not(target_arch = "x86_64"))]
#[must_use]
pub const fn detect_logical_cpus() -> u32 {
    1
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

/// Run CPUID `(leaf, subleaf)` returning a [`CpuidResult`].
#[cfg(target_arch = "x86_64")]
#[inline]
#[must_use]
pub fn cpuid_count(leaf: u32, subleaf: u32) -> CpuidResult {
    let r = core::arch::x86_64::__cpuid_count(leaf, subleaf);
    CpuidResult {
        eax: r.eax,
        ebx: r.ebx,
        ecx: r.ecx,
        edx: r.edx,
    }
}

/// Query SVM support from real hardware.
///
/// Checks the `"AuthenticAMD"` vendor string, CPUID `0x8000_0001:ECX[2]`, and
/// (when available) CPUID `0x8000_000A:EDX`.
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

/// Default x86-64 PAT value (WB / WT / UC- / UC repeated).
pub const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;

/// VMCB control-area offsets and intercept bits (AMD APM Vol. 2, Table B-1).
pub mod vmcb_ctrl {
    /// Intercept vector 3 (`u32`, miscellaneous instructions 1).
    pub const INTERCEPT_MISC1: usize = 0x000C;
    /// Intercept vector 4 (`u32`, miscellaneous instructions 2).
    pub const INTERCEPT_MISC2: usize = 0x0010;
    /// Physical address of the 12 KiB I/O Permission Map (`u64`).
    pub const IOPM_BASE_PA: usize = 0x0040;
    /// Physical address of the 8 KiB MSR Permission Map (`u64`).
    pub const MSRPM_BASE_PA: usize = 0x0048;
    /// Guest ASID (`u32`, must be non-zero).
    pub const GUEST_ASID: usize = 0x0058;
    /// TLB control (`u32`).
    pub const TLB_CONTROL: usize = 0x005C;
    /// Virtual interrupt control (`u64`, AMD APM Vol. 2 Table B-1).
    pub const V_INTR_CTRL: usize = 0x0060;
    /// 64-bit exit reason code.
    pub const EXITCODE: usize = 0x0070;
    /// 64-bit exit information 1.
    pub const EXITINFO1: usize = 0x0078;
    /// 64-bit exit information 2.
    pub const EXITINFO2: usize = 0x0080;
    /// Nested paging enable (`u64`, bit 0).
    pub const NP_ENABLE: usize = 0x0090;
    /// Event injection (`u64`, AMD APM Vol. 2 §15.20).
    pub const EVENTINJ: usize = 0x00A8;
    /// Nested page table CR3 (`u64`, physical address of guest's NPT PML4).
    pub const N_CR3: usize = 0x00B0;
    /// Next sequential RIP saved on VMEXIT (when `NRIPS` is supported).
    pub const NRIP: usize = 0x00C8;
    /// Decode Assists: number of valid guest instruction bytes (`u8`, 0..=15, NEW-12).
    pub const NUM_GUEST_INSTR_BYTES: usize = 0x00D0;
    /// Decode Assists: up to 15 fetched guest instruction bytes (`0x0D1..=0x0DF`, NEW-12).
    pub const GUEST_INSTR_BYTES: usize = 0x00D1;

    /// `INTERCEPT_MISC1` bit 0: intercept physical external interrupts (`INTR`, HV-11).
    pub const INTERCEPT_INTR: u32 = 1 << 0;
    /// `INTERCEPT_MISC1` bit 1: intercept physical `NMI` (preemptive NMI watchdog, NEW-14).
    pub const INTERCEPT_NMI: u32 = 1 << 1;
    /// `INTERCEPT_MISC1` bit 18: intercept `cpuid`.
    pub const INTERCEPT_CPUID: u32 = 1 << 18;
    /// `INTERCEPT_MISC1` bit 24: intercept `hlt`.
    pub const INTERCEPT_HLT: u32 = 1 << 24;
    /// `INTERCEPT_MISC1` bit 26: intercept `invlpga` (HV-03).
    pub const INTERCEPT_INVLPGA: u32 = 1 << 26;
    /// `INTERCEPT_MISC1` bit 27: intercept port I/O via `IOPM`.
    pub const INTERCEPT_IOIO: u32 = 1 << 27;
    /// `INTERCEPT_MISC1` bit 28: intercept `rdmsr`/`wrmsr` via `MSRPM`.
    pub const INTERCEPT_MSR: u32 = 1 << 28;
    /// `INTERCEPT_MISC1` bit 31: intercept guest triple-fault `SHUTDOWN`.
    pub const INTERCEPT_SHUTDOWN: u32 = 1 << 31;
    /// `INTERCEPT_MISC2` bit 0: intercept `vmrun` (required by AMD SVM).
    pub const INTERCEPT_VMRUN: u32 = 1 << 0;
    /// `INTERCEPT_MISC2` bit 1: intercept `vmmcall`.
    pub const INTERCEPT_VMMCALL: u32 = 1 << 1;
    /// `INTERCEPT_MISC2` bit 2: intercept `vmload` (HV-03 / CVE-2021-3656 class).
    pub const INTERCEPT_VMLOAD: u32 = 1 << 2;
    /// `INTERCEPT_MISC2` bit 3: intercept `vmsave` (HV-03 / CVE-2021-3656 class).
    pub const INTERCEPT_VMSAVE: u32 = 1 << 3;
    /// `INTERCEPT_MISC2` bit 4: intercept `stgi` (HV-03).
    pub const INTERCEPT_STGI: u32 = 1 << 4;
    /// `INTERCEPT_MISC2` bit 5: intercept `clgi` (HV-03).
    pub const INTERCEPT_CLGI: u32 = 1 << 5;
    /// `INTERCEPT_MISC2` bit 6: intercept `skinit` (HV-03).
    pub const INTERCEPT_SKINIT: u32 = 1 << 6;
    /// All privileged SVM instructions intercepted in `INTERCEPT_MISC2`.
    pub const INTERCEPT_ALL_SVM_MISC2: u32 = INTERCEPT_VMRUN
        | INTERCEPT_VMMCALL
        | INTERCEPT_VMLOAD
        | INTERCEPT_VMSAVE
        | INTERCEPT_STGI
        | INTERCEPT_CLGI
        | INTERCEPT_SKINIT;

    /// `V_INTR_CTRL` bit 24: `V_INTR_MASKING` (virtualizes guest `RFLAGS.IF` so
    /// physical `INTR` preempts even a `CLI` busy-loop guest, HV-11).
    pub const V_INTR_MASKING: u64 = 1 << 24;
    /// `NP_ENABLE` bit 0: enable AMD Nested Paging (NPT).
    pub const NP_ENABLE_BIT: u64 = 1 << 0;
    /// `TLB_CONTROL`: flush entire TLB on next `VMRUN`.
    pub const TLB_FLUSH_ALL: u32 = 1;
    /// `TLB_CONTROL`: flush this guest's ASID on next `VMRUN`.
    pub const TLB_FLUSH_ASID: u32 = 3;

    /// `EVENTINJ` bit 31: injection valid.
    pub const EVENTINJ_VALID: u64 = 1 << 31;
    /// `EVENTINJ` bit 11: error code valid (bits 63:32).
    pub const EVENTINJ_ERR_VALID: u64 = 1 << 11;
    /// `EVENTINJ` type field (bits 10:8): hardware exception (`3`).
    pub const EVENTINJ_TYPE_EXCEPTION: u64 = 3 << 8;
    /// `EVENTINJ` type field (bits 10:8): NMI (`2`).
    pub const EVENTINJ_TYPE_NMI: u64 = 2 << 8;
    /// `EVENTINJ` type field (bits 10:8): external interrupt (`0`).
    pub const EVENTINJ_TYPE_INTR: u64 = 0 << 8;
}

/// VMCB state-save area offsets relative to [`VMCB_STATE_SAVE_OFFSET`].
///
/// Offsets are from AMD APM Vol. 2, Table B-2 (VMCB Layout, State Save Area).
pub mod vmcb_state {
    /// Offset of the ES segment descriptor (16 bytes).
    pub const ES_SEL: u64 = 0x0000;
    /// Offset of the CS segment descriptor (16 bytes).
    pub const CS_SEL: u64 = 0x0010;
    /// Offset of the SS segment descriptor (16 bytes).
    pub const SS_SEL: u64 = 0x0020;
    /// Offset of the DS segment descriptor (16 bytes).
    pub const DS_SEL: u64 = 0x0030;
    /// Offset of the GDTR descriptor (16 bytes).
    pub const GDTR: u64 = 0x0060;
    /// Offset of the IDTR descriptor (16 bytes).
    pub const IDTR: u64 = 0x0080;
    /// Offset of CPL (1 byte).
    pub const CPL: u64 = 0x00CB;
    /// Offset of guest EFER (8 bytes).
    pub const EFER: u64 = 0x00D0;
    /// Offset of guest CR4 (8 bytes).
    pub const CR4: u64 = 0x0148;
    /// Offset of guest CR3 (8 bytes).
    pub const CR3: u64 = 0x0150;
    /// Offset of guest CR0 (8 bytes).
    pub const CR0: u64 = 0x0158;
    /// Offset of guest DR7 (8 bytes).
    pub const DR7: u64 = 0x0160;
    /// Offset of guest DR6 (8 bytes).
    pub const DR6: u64 = 0x0168;
    /// Offset of guest RFLAGS (8 bytes).
    pub const RFLAGS: u64 = 0x0170;
    /// Offset of RIP (8 bytes).
    pub const RIP: u64 = 0x0178;
    /// Offset of RSP (8 bytes).
    pub const RSP: u64 = 0x01D8;
    /// Offset of RAX (8 bytes).
    pub const RAX: u64 = 0x01F8;
    /// Offset of guest PAT (8 bytes).
    pub const G_PAT: u64 = 0x0268;
}

/// 64-bit VMEXIT reason codes stored at VMCB offset [`VMCB_EXITCODE_OFFSET`]
/// (`0x070`, AMD APM Vol. 2, Appendix C).
pub mod exit_codes {
    /// Physical external interrupt (`INTR`) intercepted (HV-11 preemptive watchdog).
    pub const INTR: u64 = 0x60;
    /// Physical NMI intercepted.
    pub const NMI: u64 = 0x61;
    /// Guest executed `cpuid`.
    pub const CPUID: u64 = 0x72;
    /// Guest executed `hlt`.
    pub const HLT: u64 = 0x78;
    /// Guest executed `invlpga`.
    pub const INVLPGA: u64 = 0x7A;
    /// Guest executed an intercepted port I/O instruction (`in`/`out`/`ins`/`outs`).
    pub const IOIO: u64 = 0x7B;
    /// Guest executed `rdmsr`/`wrmsr`.
    pub const MSR: u64 = 0x7C;
    /// Guest triple fault / shutdown.
    pub const SHUTDOWN: u64 = 0x7F;
    /// Guest executed `vmrun`.
    pub const VMRUN: u64 = 0x80;
    /// Guest executed `vmmcall`.
    pub const VMMCALL: u64 = 0x81;
    /// Guest executed `vmload`.
    pub const VMLOAD: u64 = 0x82;
    /// Guest executed `vmsave`.
    pub const VMSAVE: u64 = 0x83;
    /// Guest executed `stgi`.
    pub const STGI: u64 = 0x84;
    /// Guest executed `clgi`.
    pub const CLGI: u64 = 0x85;
    /// Guest executed `skinit`.
    pub const SKINIT: u64 = 0x86;
    /// Nested page fault.
    pub const NPF: u64 = 0x400;
    /// Invalid guest state / VMCB consistency check failure (`-1i64`).
    pub const INVALID: u64 = u64::MAX;

    /// Returns `true` if `code` is a forbidden nested-SVM instruction intercept
    /// that must inject `#UD` into the guest (HV-03).
    #[must_use]
    pub const fn is_forbidden_svm_instr(code: u64) -> bool {
        matches!(
            code,
            INVLPGA | VMRUN | VMLOAD | VMSAVE | STGI | CLGI | SKINIT
        )
    }
}

/// 4 KiB-aligned Virtual Machine Control Block (VMCB).
#[repr(C, align(4096))]
pub struct Vmcb {
    /// Raw VMCB bytes (control area `0x000..0x400`, state save `0x400..0x1000`).
    pub bytes: [u8; 4096],
}

const _: () = assert!(core::mem::size_of::<Vmcb>() == 4096);
const _: () = assert!(core::mem::align_of::<Vmcb>() == 4096);

impl Vmcb {
    /// Create a zeroed VMCB.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self { bytes: [0; 4096] }
    }

    /// Zero all bytes of this VMCB in place.
    pub fn zero(&mut self) {
        self.bytes.fill(0);
    }

    /// Write a `u8` at byte offset `off`.
    pub fn write_u8(&mut self, off: usize, val: u8) {
        self.bytes[off] = val;
    }

    /// Write a little-endian `u16` at byte offset `off`.
    pub fn write_u16(&mut self, off: usize, val: u16) {
        self.bytes[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    /// Write a little-endian `u32` at byte offset `off`.
    pub fn write_u32(&mut self, off: usize, val: u32) {
        self.bytes[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    /// Write a little-endian `u64` at byte offset `off`.
    pub fn write_u64(&mut self, off: usize, val: u64) {
        self.bytes[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    /// Read a little-endian `u64` at byte offset `off`.
    #[must_use]
    pub fn read_u64(&self, off: usize) -> u64 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.bytes[off..off + 8]);
        u64::from_le_bytes(buf)
    }

    /// Write a 16-byte VMCB segment/descriptor entry at `state_off` (relative
    /// to [`VMCB_STATE_SAVE_OFFSET`]).
    pub fn write_segment(&mut self, state_off: u64, sel: u16, attrib: u16, limit: u32, base: u64) {
        let off = (VMCB_STATE_SAVE_OFFSET + state_off) as usize;
        self.write_u16(off, sel);
        self.write_u16(off + 2, attrib);
        self.write_u32(off + 4, limit);
        self.write_u64(off + 8, base);
    }

    /// Read guest CPL (`0..=3`) from VMCB state-save area (HV-16).
    #[must_use]
    pub const fn cpl(&self) -> u8 {
        self.bytes[(VMCB_STATE_SAVE_OFFSET + vmcb_state::CPL) as usize] & 0x03
    }

    /// Read the 64-bit `EXITCODE` field.
    #[must_use]
    pub fn exitcode(&self) -> u64 {
        self.read_u64(vmcb_ctrl::EXITCODE)
    }

    /// Read the 64-bit `EXITINFO1` field.
    #[must_use]
    pub fn exitinfo1(&self) -> u64 {
        self.read_u64(vmcb_ctrl::EXITINFO1)
    }

    /// Read the 64-bit `EXITINFO2` field.
    #[must_use]
    pub fn exitinfo2(&self) -> u64 {
        self.read_u64(vmcb_ctrl::EXITINFO2)
    }

    /// Read the 64-bit `NRIP` field.
    #[must_use]
    pub fn nrip(&self) -> u64 {
        self.read_u64(vmcb_ctrl::NRIP)
    }

    /// Borrow guest instruction bytes captured by AMD SVM Decode Assists
    /// (`VMCB + 0x0D0..=0x0DF`, NEW-12). Returns an empty slice if Decode
    /// Assists is unavailable or did not populate bytes for this exit.
    #[must_use]
    pub fn guest_instr_bytes(&self) -> &[u8] {
        let len = (self.bytes[vmcb_ctrl::NUM_GUEST_INSTR_BYTES] as usize).min(15);
        &self.bytes[vmcb_ctrl::GUEST_INSTR_BYTES..vmcb_ctrl::GUEST_INSTR_BYTES + len]
    }

    /// Read guest `CR3`.
    #[must_use]
    pub fn cr3(&self) -> u64 {
        self.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::CR3) as usize)
    }

    /// Read guest `RIP`.
    #[must_use]
    pub fn rip(&self) -> u64 {
        self.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RIP) as usize)
    }

    /// Write guest `RIP`.
    pub fn set_rip(&mut self, rip: u64) {
        self.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RIP) as usize, rip);
    }

    /// Read guest `EFER`.
    #[must_use]
    pub fn efer(&self) -> u64 {
        self.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::EFER) as usize)
    }

    /// Read guest `CR0`.
    #[must_use]
    pub fn cr0(&self) -> u64 {
        self.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::CR0) as usize)
    }

    /// Write guest `EFER`.
    pub fn set_efer(&mut self, efer: u64) {
        self.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::EFER) as usize, efer);
    }

    /// Read guest `RAX`.
    #[must_use]
    pub fn rax(&self) -> u64 {
        self.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RAX) as usize)
    }

    /// Write guest `RAX`.
    pub fn set_rax(&mut self, rax: u64) {
        self.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RAX) as usize, rax);
    }

    /// Set the guest ASID (must be non-zero).
    pub fn set_guest_asid(&mut self, asid: u32) {
        self.write_u32(vmcb_ctrl::GUEST_ASID, asid);
    }

    /// Set `TLB_CONTROL` for the next `VMRUN`.
    pub fn set_tlb_control(&mut self, ctrl: u32) {
        self.write_u32(vmcb_ctrl::TLB_CONTROL, ctrl);
    }

    /// Enable Nested Paging (NPT) pointing at the PML4 physical address `n_cr3`.
    pub fn enable_npt(&mut self, n_cr3: u64) {
        self.write_u64(vmcb_ctrl::NP_ENABLE, vmcb_ctrl::NP_ENABLE_BIT);
        self.write_u64(vmcb_ctrl::N_CR3, n_cr3);
    }

    /// Enable port I/O interception using the 12 KiB [`Iopm`] at `iopm_pa`.
    pub fn enable_iopm(&mut self, iopm_pa: u64) {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(
            &self.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4],
        );
        let misc1 = u32::from_le_bytes(buf) | vmcb_ctrl::INTERCEPT_IOIO;
        self.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
        self.write_u64(vmcb_ctrl::IOPM_BASE_PA, iopm_pa);
    }

    /// Enable MSR interception using the 8 KiB [`Msrpm`] at `msrpm_pa`.
    pub fn enable_msrpm(&mut self, msrpm_pa: u64) {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(
            &self.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4],
        );
        let misc1 = u32::from_le_bytes(buf) | vmcb_ctrl::INTERCEPT_MSR;
        self.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
        self.write_u64(vmcb_ctrl::MSRPM_BASE_PA, msrpm_pa);
    }

    /// Enable `INTERCEPT_NMI` so a periodic LAPIC NMI watchdog timer preempts
    /// even a `CLI`-hung guest via `VMEXIT_NMI (0x61)` without interfering
    /// with guest PIC/APIC IRQs (NEW-14 / HV-11).
    pub fn enable_nmi_intercept(&mut self) {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(
            &self.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4],
        );
        let misc1 = u32::from_le_bytes(buf) | vmcb_ctrl::INTERCEPT_NMI;
        self.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
    }

    /// Stop intercepting `HLT`, so an idle guest really halts until its next
    /// interrupt instead of exiting to the hypervisor on every idle loop.
    pub fn disable_hlt_intercept(&mut self) {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(
            &self.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4],
        );
        let misc1 = u32::from_le_bytes(buf) & !vmcb_ctrl::INTERCEPT_HLT;
        self.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
    }

    /// Enable `INTERCEPT_INTR` without `V_INTR_MASKING` so physical external
    /// interrupts (such as the hypervisor's periodic LAPIC watchdog timer on
    /// vector `0xEE`) always trigger `VMEXIT_INTR` even while host `RFLAGS.IF == 0`
    /// and regardless of guest `IF` (NEW-14 / HV-11).
    pub fn enable_intr_intercept(&mut self) {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(
            &self.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4],
        );
        let misc1 = u32::from_le_bytes(buf) | vmcb_ctrl::INTERCEPT_INTR;
        self.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
    }

    /// Enable preemptive physical `INTR` interception with `V_INTR_MASKING`
    /// so a periodic LAPIC timer interrupt forces a `VMEXIT_INTR` even if the
    /// guest executes `CLI; jmp $` (HV-11).
    pub fn enable_preemptive_intr_intercept(&mut self) {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(
            &self.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4],
        );
        let misc1 = u32::from_le_bytes(buf) | vmcb_ctrl::INTERCEPT_INTR;
        self.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
        let v_intr = self.read_u64(vmcb_ctrl::V_INTR_CTRL) | vmcb_ctrl::V_INTR_MASKING;
        self.write_u64(vmcb_ctrl::V_INTR_CTRL, v_intr);
    }

    /// Inject a hardware exception (e.g., `#UD` = 6, `#GP` = 13, `#PF` = 14)
    /// into the guest on the next `VMRUN` (AMD APM Vol. 2 §15.20).
    pub fn inject_exception(&mut self, vector: u8, error_code: Option<u32>) {
        let mut val =
            u64::from(vector) | vmcb_ctrl::EVENTINJ_TYPE_EXCEPTION | vmcb_ctrl::EVENTINJ_VALID;
        if let Some(err) = error_code {
            val |= vmcb_ctrl::EVENTINJ_ERR_VALID | (u64::from(err) << 32);
        }
        self.write_u64(vmcb_ctrl::EVENTINJ, val);
    }

    /// Inject an external maskable interrupt vector into the guest on the next
    /// `VMRUN`.
    pub fn inject_interrupt(&mut self, vector: u8) {
        let val = u64::from(vector) | vmcb_ctrl::EVENTINJ_TYPE_INTR | vmcb_ctrl::EVENTINJ_VALID;
        self.write_u64(vmcb_ctrl::EVENTINJ, val);
    }

    /// Inject an NMI into the guest on the next `VMRUN` (reflects a platform
    /// NMI that was not generated by the hypervisor watchdog, HV-11).
    pub fn inject_nmi(&mut self) {
        let val = 2u64 | vmcb_ctrl::EVENTINJ_TYPE_NMI | vmcb_ctrl::EVENTINJ_VALID;
        self.write_u64(vmcb_ctrl::EVENTINJ, val);
    }

    /// Clear any pending `EVENTINJ`.
    pub fn clear_event_injection(&mut self) {
        self.write_u64(vmcb_ctrl::EVENTINJ, 0);
    }

    /// Write guest `CR3`.
    pub fn set_cr3(&mut self, cr3: u64) {
        self.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::CR3) as usize, cr3);
    }

    /// Write guest `RSP`.
    pub fn set_rsp(&mut self, rsp: u64) {
        self.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RSP) as usize, rsp);
    }

    /// Write the guest `PAT` (`G_PAT`) used for guest translations under NPT.
    pub fn set_g_pat(&mut self, pat: u64) {
        self.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::G_PAT) as usize, pat);
    }

    /// Read guest `RSP`.
    #[must_use]
    pub fn rsp(&self) -> u64 {
        self.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RSP) as usize)
    }
}

/// 12 KiB (3 contiguous 4 KiB pages) AMD SVM I/O Permission Map (`IOPM`).
///
/// One bit per I/O port (`0x0000..=0xFFFF`). Setting a bit intercepts guest
/// accesses to that port with `VMEXIT_IOIO (0x7B)`.
#[repr(C, align(4096))]
pub struct Iopm {
    /// Raw IOPM bitmap bytes (12 KiB covers all 65,536 I/O ports plus tail).
    pub bytes: [u8; 12_288],
}

const _: () = assert!(core::mem::size_of::<Iopm>() == 12_288);
const _: () = assert!(core::mem::align_of::<Iopm>() == 4096);

impl Iopm {
    /// Create a zeroed IOPM (no ports intercepted).
    #[must_use]
    pub const fn zeroed() -> Self {
        Self { bytes: [0; 12_288] }
    }

    /// Clear all port intercept bits.
    pub fn zero(&mut self) {
        self.bytes.fill(0);
    }

    /// Intercept accesses to `port`.
    pub fn set_port(&mut self, port: u16) {
        let idx = (port as usize) / 8;
        let bit = (port as usize) % 8;
        self.bytes[idx] |= 1 << bit;
    }

    /// Allow direct guest accesses to `port`.
    pub fn clear_port(&mut self, port: u16) {
        let idx = (port as usize) / 8;
        let bit = (port as usize) % 8;
        self.bytes[idx] &= !(1 << bit);
    }

    /// `true` if accesses to `port` are intercepted.
    #[must_use]
    pub const fn is_intercepted(&self, port: u16) -> bool {
        let idx = (port as usize) / 8;
        let bit = (port as usize) % 8;
        self.bytes[idx] & (1 << bit) != 0
    }
}

/// Decoded `VMEXIT_IOIO` (`0x7B`) metadata from `EXITINFO1` / `EXITINFO2`
/// (AMD APM Vol. 2 §15.10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoioExitInfo {
    /// I/O port number accessed by the guest.
    pub port: u16,
    /// `true` for `IN`/`INS`, `false` for `OUT`/`OUTS`.
    pub is_read: bool,
    /// `true` for string I/O (`INS`/`OUTS`).
    pub is_string: bool,
    /// `true` when `REP` prefix was present.
    pub is_rep: bool,
    /// Operand width in bytes (`1`, `2`, or `4`).
    pub access_bytes: u8,
    /// Next sequential RIP stored in `EXITINFO2`.
    pub next_rip: u64,
}

impl IoioExitInfo {
    /// Decode `EXITINFO1` and `EXITINFO2` for a `VMEXIT_IOIO` exit.
    #[must_use]
    pub const fn decode(exitinfo1: u64, exitinfo2: u64) -> Self {
        let is_read = exitinfo1 & (1 << 0) != 0;
        let is_string = exitinfo1 & (1 << 2) != 0;
        let is_rep = exitinfo1 & (1 << 3) != 0;
        let access_bytes = if exitinfo1 & (1 << 6) != 0 {
            4
        } else if exitinfo1 & (1 << 5) != 0 {
            2
        } else {
            1
        };
        let port = ((exitinfo1 >> 16) & 0xFFFF) as u16;
        Self {
            port,
            is_read,
            is_string,
            is_rep,
            access_bytes,
            next_rip: exitinfo2,
        }
    }
}

/// 8 KiB AMD SVM MSR Permission Map (`MSRPM`, AMD APM Vol. 2 §15.11).
///
/// Covers three 2 KiB ranges (2 bits per MSR: bit 0 = `RDMSR`, bit 1 = `WRMSR`):
/// - `0x0000_0000..=0x0000_1FFF` -> bytes `0x0000..0x0800`
/// - `0xC000_0000..=0xC000_1FFF` -> bytes `0x0800..0x1000`
/// - `0xC001_0000..=0xC001_1FFF` -> bytes `0x1000..0x1800`
/// - `0x1800..0x2000` reserved.
#[repr(C, align(4096))]
pub struct Msrpm {
    /// Raw 8 KiB bitmap.
    pub bytes: [u8; 2 * 4096],
}

const _: () = assert!(core::mem::size_of::<Msrpm>() == 2 * 4096);
const _: () = assert!(core::mem::align_of::<Msrpm>() == 4096);

impl Msrpm {
    /// Create a zeroed MSRPM (no MSRs intercepted).
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; 2 * 4096],
        }
    }

    /// Create a default-deny MSRPM (all MSR reads and writes intercepted, HV-09).
    #[must_use]
    pub const fn intercept_all() -> Self {
        Self {
            bytes: [0xFF; 2 * 4096],
        }
    }

    /// Zero all bytes in place.
    pub fn zero(&mut self) {
        self.bytes.fill(0);
    }

    /// Set all bytes to `0xFF` (intercept every MSR read and write, HV-09).
    pub fn fill_intercept_all(&mut self) {
        self.bytes.fill(0xFF);
    }

    /// Configure a default-deny MSRPM that allows only safe architectural
    /// per-thread/syscall MSRs directly while keeping host-sensitive MSRs
    /// (`EFER`, `VM_CR`, `VM_HSAVE_PA`, `SYSCFG`, `HWCR`, `TOP_MEM`, `TOP_MEM2`,
    /// `IA32_APIC_BASE`, `IA32_TSC` writes, etc.) trapped (HV-09).
    pub fn allow_safe_guest_msrs(&mut self) {
        self.fill_intercept_all();
        const SAFE_RW_MSRS: &[u32] = &[
            msr::IA32_SYSENTER_CS,
            msr::IA32_SYSENTER_ESP,
            msr::IA32_SYSENTER_EIP,
            msr::IA32_PAT,
            msr::STAR,
            msr::LSTAR,
            msr::CSTAR,
            msr::SFMASK,
            msr::FS_BASE,
            msr::GS_BASE,
            msr::KERNEL_GS_BASE,
            msr::TSC_AUX,
        ];
        for &id in SAFE_RW_MSRS {
            self.set_intercept(id, false, false);
        }
        // HV-09: allow fast guest RDMSR(IA32_TSC) but trap WRMSR so a guest
        // cannot clobber the host CPU's Time Stamp Counter.
        self.set_intercept(msr::IA32_TSC, false, true);
        // NEW-10: allow direct guest WRMSR(IA32_PRED_CMD=0x49) so guest IBPB
        // executes directly on hardware without VMEXIT (read stays trapped).
        self.set_intercept(msr::IA32_PRED_CMD, true, false);
    }

    /// Configure an MSRPM tailored for single-OS real-OS Blue-Pill mode (NEW-13 / HV-09):
    /// allows standard architectural/OS MSRs (`MCG_CAP`, `PATCH_LEVEL`, `x2APIC`,
    /// `SPEC_CTRL`, `PRED_CMD`, `MTRR`, `PERF`) and safe reads of `SYSCFG`/`TOP_MEM`/
    /// `TOP_MEM2`/`HWCR`/`MMIO_CFG_BASE` natively so Windows/Linux boot without `#GP`
    /// storms, while trapping all SVM MSRs (`EFER`, `VM_CR`, `VM_HSAVE_PA`) and all
    /// writes to memory-routing / platform-control MSRs (`SYSCFG`, `HWCR`, `IORR0..1`,
    /// `TOP_MEM`, `TOP_MEM2`, `MMIO_CFG_BASE`, `SMM_ADDR`, `SMM_MASK`, `IA32_TSC`).
    pub fn allow_real_os_msrs(&mut self) {
        self.zero();
        // SVM & EFER: trap both read and write
        self.set_intercept(msr::EFER, true, true);
        self.set_intercept(msr::VM_CR, true, true);
        self.set_intercept(msr::VM_HSAVE_PA, true, true);
        // Platform / memory-routing MSRs: allow native RDMSR, trap WRMSR (HV-09)
        const WRITE_ONLY_TRAP_MSRS: &[u32] = &[
            msr::IA32_TSC,
            msr::SYSCFG,
            msr::HWCR,
            0xC001_0016, // IORR_BASE0
            0xC001_0017, // IORR_MASK0
            0xC001_0018, // IORR_BASE1
            0xC001_0019, // IORR_MASK1
            msr::TOP_MEM,
            msr::TOP_MEM2,
            0xC001_0058, // MMIO_CFG_BASE
            0xC001_0112, // SMM_ADDR
            0xC001_0113, // SMM_MASK
        ];
        for &id in WRITE_ONLY_TRAP_MSRS {
            self.set_intercept(id, false, true);
        }
    }

    /// Map an MSR address to `(byte_offset, bit_shift)` inside `bytes`.
    const fn bit_location(msr_id: u32) -> Option<(usize, u8)> {
        let (base_byte, idx) = match msr_id {
            0x0000_0000..=0x0000_1FFF => (0x0000usize, msr_id as usize),
            0xC000_0000..=0xC000_1FFF => (0x0800usize, (msr_id - 0xC000_0000) as usize),
            0xC001_0000..=0xC001_1FFF => (0x1000usize, (msr_id - 0xC001_0000) as usize),
            _ => return None,
        };
        let bit_idx = idx * 2;
        Some((base_byte + (bit_idx / 8), (bit_idx % 8) as u8))
    }

    /// Configure `RDMSR`/`WRMSR` intercept bits for `msr_id`.
    ///
    /// Returns `false` if `msr_id` lies outside the three AMD MSRPM ranges.
    pub fn set_intercept(&mut self, msr_id: u32, read: bool, write: bool) -> bool {
        let Some((byte, shift)) = Self::bit_location(msr_id) else {
            return false;
        };
        self.bytes[byte] &= !(0b11 << shift);
        let bits = u8::from(read) | (u8::from(write) << 1);
        self.bytes[byte] |= bits << shift;
        true
    }

    /// Query `(read_intercepted, write_intercepted)` for `msr_id`.
    #[must_use]
    pub const fn is_intercepted(&self, msr_id: u32) -> (bool, bool) {
        let Some((byte, shift)) = Self::bit_location(msr_id) else {
            return (true, true);
        };
        let bits = (self.bytes[byte] >> shift) & 0b11;
        ((bits & 1) != 0, (bits & 2) != 0)
    }
}

/// Pure hypervisor decision for an intercepted `RDMSR`/`WRMSR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsrAction {
    /// Return `u64` in `EDX:EAX` for a `RDMSR`.
    ReturnValue(u64),
    /// Update VMCB `EFER` to the given value (with `EFER.SVME` preserved).
    UpdateEfer(u64),
    /// Silently ignore a `WRMSR` to a host-owned SVM MSR.
    IgnoreWrite,
    /// Inject `#GP(0)` into the guest (invalid/reserved MSR bits or disallowed write).
    InjectGp,
    /// Not a virtualized SVM MSR; caller may pass through or inject `#GP`.
    Passthrough,
}

/// Mask of always-supported AMD64 `EFER` bits (SCE=0, LME=8, LMA=10, NXE=11,
/// SVME=12). Optional bits (`LMSLE`, `FFXSR`, `TCE`) are rejected unless CPUID
/// support is verified so `VMRUN` never fails with `INVALID` (HV-10).
const EFER_VALID_MASK: u64 = 0x0000_0000_0000_1D01;
/// `EFER.LME` (bit 8): cannot be toggled while `CR0.PG == 1` (HV-10).
const EFER_LME: u64 = 1 << 8;
/// Read-only `EFER.LMA` (bit 10); guest writes to LMA are ignored.
const EFER_LMA: u64 = 1 << 10;
/// `CR0.PG` (bit 31): paging enabled.
const CR0_PG: u64 = 1 << 31;

/// Virtualize `EFER`, `VM_CR`, `VM_HSAVE_PA`, and trapped guest MSRs under
/// default-deny `MSRPM` (HV-09, HV-10).
///
/// - Rejects reserved `EFER` bits and toggling `EFER.LME` while `CR0.PG == 1`.
/// - Emulates safe architectural read-only MSRs (`IA32_APIC_BASE`, `MTRR_CAP`,
///   `MTRR_DEF_TYPE`, `IA32_MISC_ENABLE`, `IA32_TSC` write ignore) so Linux/Windows
///   boot cleanly under default-deny `MSRPM`.
/// - Returns `MsrAction::InjectGp` for all other trapped MSRs (default-deny).
#[must_use]
pub const fn emulate_msr_with_cr0(
    msr_id: u32,
    is_write: bool,
    write_val: u64,
    guest_efer: u64,
    guest_cr0: u64,
) -> MsrAction {
    match (msr_id, is_write) {
        (msr::EFER, false) => MsrAction::ReturnValue(guest_efer & !msr::EFER_SVME),
        (msr::EFER, true) => {
            if write_val & !EFER_VALID_MASK != 0 {
                MsrAction::InjectGp
            } else if (guest_cr0 & CR0_PG) != 0 && ((write_val ^ guest_efer) & EFER_LME) != 0 {
                // HV-10: changing EFER.LME while CR0.PG=1 is architecturally #GP(0).
                MsrAction::InjectGp
            } else {
                let sanitized = (write_val & !EFER_LMA) | (guest_efer & EFER_LMA) | msr::EFER_SVME;
                MsrAction::UpdateEfer(sanitized)
            }
        }
        (msr::VM_CR, false) => MsrAction::ReturnValue(msr::VM_CR_SVMDIS),
        (msr::VM_HSAVE_PA, false) => MsrAction::ReturnValue(0),
        (msr::VM_CR | msr::VM_HSAVE_PA, true) => MsrAction::IgnoreWrite,
        // HV-09: ignore guest writes to IA32_TSC (protects host TSC).
        (msr::IA32_TSC, true) => MsrAction::IgnoreWrite,
        // NEW-10: accept guest IBPB writes to write-only IA32_PRED_CMD (0x49).
        (msr::IA32_PRED_CMD, true) => MsrAction::IgnoreWrite,
        // Safe virtualized architectural MSRs needed during OS boot under default-deny MSRPM:
        (msr::IA32_APIC_BASE, false) => MsrAction::ReturnValue(0xFEE0_0900),
        (msr::IA32_APIC_BASE, true) => MsrAction::IgnoreWrite,
        // IA32_MTRRCAP (0xFE), IA32_MISC_ENABLE (0x1A0), MTRR_DEF_TYPE (0x2FF)
        (0x00FE | 0x01A0 | 0x02FF, false) => MsrAction::ReturnValue(0),
        (0x01A0 | 0x02FF, true) => MsrAction::IgnoreWrite,
        // MTRR fixed/variable ranges (0x200..=0x26F)
        (0x0200..=0x026F, false) => MsrAction::ReturnValue(0),
        (0x0200..=0x026F, true) => MsrAction::IgnoreWrite,
        // Default-deny (HV-09): all other trapped MSRs inject #GP(0).
        _ => MsrAction::InjectGp,
    }
}

/// Outcome of a real-OS (REAL mode) write to a write-trapped platform MSR (HV-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformMsrWrite {
    /// Not one of the write-trapped platform MSRs.
    NotPlatform,
    /// Drop the write (the OS keeps running; the value stays unchanged).
    Ignore,
    /// Write this sanitized value to the hardware MSR.
    Write(u64),
}

/// `SYSCFG` bits a real OS may toggle: `MtrrFixDramModEn` (bit 19), which the
/// Linux AMD MTRR code sets around fixed-range MTRR updates.
pub const SYSCFG_OS_WRITABLE: u64 = 1 << 19;
/// `HWCR` bits a real OS may toggle: `IRPerfEn` (bit 30, instructions-retired
/// counter enabled by Linux).
pub const HWCR_OS_WRITABLE: u64 = 1 << 30;

/// Decide a REAL-mode write to a platform / memory-routing MSR (HV-09).
///
/// Writes are never answered with `#GP` (Windows does not expect it): only
/// the benign bits in [`SYSCFG_OS_WRITABLE`] / [`HWCR_OS_WRITABLE`] are
/// applied, every other bit keeps its `current` hardware value. Writes to
/// `IORR*`, `TOP_MEM*`, `MMIO_CFG_BASE`, `SMM_ADDR/MASK` and `TSC` are
/// dropped because they could reroute memory the hypervisor relies on.
#[must_use]
pub const fn real_os_platform_msr_write(
    msr_id: u32,
    requested: u64,
    current: u64,
) -> PlatformMsrWrite {
    let allowed = match msr_id {
        msr::SYSCFG => SYSCFG_OS_WRITABLE,
        msr::HWCR => HWCR_OS_WRITABLE,
        msr::IA32_TSC
        | 0xC001_0016..=0xC001_0019
        | msr::TOP_MEM
        | msr::TOP_MEM2
        | 0xC001_0058
        | 0xC001_0112
        | 0xC001_0113 => return PlatformMsrWrite::Ignore,
        _ => return PlatformMsrWrite::NotPlatform,
    };
    let new = (current & !allowed) | (requested & allowed);
    if new == current {
        PlatformMsrWrite::Ignore
    } else {
        PlatformMsrWrite::Write(new)
    }
}

/// Convenience wrapper for [`emulate_msr_with_cr0`] when `CR0` is not supplied.
#[must_use]
pub const fn emulate_msr(
    msr_id: u32,
    is_write: bool,
    write_val: u64,
    guest_efer: u64,
) -> MsrAction {
    emulate_msr_with_cr0(msr_id, is_write, write_val, guest_efer, 0)
}

/// Guest general-purpose registers saved/restored around `vmrun` by
/// [`vmrun_with_regs`].
///
/// Guest `RAX` and `RSP` live in the [`Vmcb`] state-save area.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GuestRegs {
    /// Guest RBX (offset `0x00`).
    pub rbx: u64,
    /// Guest RCX (offset `0x08`).
    pub rcx: u64,
    /// Guest RDX (offset `0x10`).
    pub rdx: u64,
    /// Guest RSI (offset `0x18`).
    pub rsi: u64,
    /// Guest RDI (offset `0x20`).
    pub rdi: u64,
    /// Guest RBP (offset `0x28`).
    pub rbp: u64,
    /// Guest R8 (offset `0x30`).
    pub r8: u64,
    /// Guest R9 (offset `0x38`).
    pub r9: u64,
    /// Guest R10 (offset `0x40`).
    pub r10: u64,
    /// Guest R11 (offset `0x48`).
    pub r11: u64,
    /// Guest R12 (offset `0x50`).
    pub r12: u64,
    /// Guest R13 (offset `0x58`).
    pub r13: u64,
    /// Guest R14 (offset `0x60`).
    pub r14: u64,
    /// Guest R15 (offset `0x68`).
    pub r15: u64,
}

// Keep struct offsets locked to `bareswap_vmrun_trampoline`.
const _: () = assert!(core::mem::offset_of!(GuestRegs, rbx) == 0x00);
const _: () = assert!(core::mem::offset_of!(GuestRegs, rcx) == 0x08);
const _: () = assert!(core::mem::offset_of!(GuestRegs, rdx) == 0x10);
const _: () = assert!(core::mem::offset_of!(GuestRegs, rsi) == 0x18);
const _: () = assert!(core::mem::offset_of!(GuestRegs, rdi) == 0x20);
const _: () = assert!(core::mem::offset_of!(GuestRegs, rbp) == 0x28);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r8) == 0x30);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r9) == 0x38);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r10) == 0x40);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r11) == 0x48);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r12) == 0x50);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r13) == 0x58);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r14) == 0x60);
const _: () = assert!(core::mem::offset_of!(GuestRegs, r15) == 0x68);

/// Snapshot of host control/segment state used to seed a minimal long-mode guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostState {
    /// Host `CR0`.
    pub cr0: u64,
    /// Host `CR3` (shared identity-mapped page tables for stage-2 micro-guest).
    pub cr3: u64,
    /// Host `CR4`.
    pub cr4: u64,
    /// Host `EFER`.
    pub efer: u64,
    /// Host `GDTR` base address.
    pub gdtr_base: u64,
    /// Host `GDTR` limit.
    pub gdtr_limit: u16,
    /// Host `IDTR` base address.
    pub idtr_base: u64,
    /// Host `IDTR` limit.
    pub idtr_limit: u16,
    /// Host `CS` selector.
    pub cs: u16,
    /// Host `DS` selector.
    pub ds: u16,
    /// Host `ES` selector.
    pub es: u16,
    /// Host `SS` selector.
    pub ss: u16,
}

/// Errors returned when attempting to enable AMD SVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvmEnableError {
    /// CPU does not advertise `"AuthenticAMD"` + `0x8000_0001:ECX[2]`.
    Unsupported,
    /// Firmware locked SVM off via `VM_CR.SVMDIS`.
    DisabledInBios,
    /// `HSAVE` physical address was null or not 4 KiB-aligned.
    UnalignedHsave,
}

/// Stage-2.2 micro-guest machine code (14 bytes):
///
/// ```text
/// mov eax, 0x4253_5750  ; "BSWP" (protocol magic)
/// mov ebx, 0x1337_C0DE  ; MICRO_GUEST_RBX_MAGIC
/// vmmcall               ; VMEXIT_VMMCALL (0x81)
/// hlt                   ; VMEXIT_HLT (0x78)
/// ```
pub const MICRO_GUEST_CODE: [u8; 14] = [
    0xB8, 0x50, 0x57, 0x53, 0x42, // mov eax, 0x42535750
    0xBB, 0xDE, 0xC0, 0x37, 0x13, // mov ebx, 0x1337C0DE
    0x0F, 0x01, 0xD9, // vmmcall (3 bytes)
    0xF4, // hlt (1 byte)
];

/// Expected `RBX` value delivered by [`MICRO_GUEST_CODE`] on `VMMCALL`.
pub const MICRO_GUEST_RBX_MAGIC: u64 = 0x1337_C0DE;

/// Standard `PM1a_CNT_BLK` I/O port on QEMU Q35 (ICH9 LPC).
pub const QEMU_Q35_PM1A_CNT_PORT: u16 = 0x0604;

/// Default DSDT `\_S3` `SLP_TYP` value on QEMU Q35.
pub const QEMU_S3_SLP_TYP: u8 = 1;

/// Sentinel value written by [`SLOT1_GUEST_CODE`] into its private RAM page
/// to prove RAM preservation across a fake-S3 swap round-trip.
pub const SLOT1_SENTINEL: u32 = 0x1111_2222;

/// Stage-2.4/2.5 Slot 1 guest payload (64 bytes):
///
/// Expects `RDX = QEMU_Q35_PM1A_CNT_PORT` and `R8 = slot1_scratch_page`.
/// 1. Writes [`SLOT1_SENTINEL`] to `[r8]`.
/// 2. Requests swap to Slot 2 (`HYPERCALL_REQUEST_SWAP`) and writes
///    `SLP_EN | SLP_TYP(S3)` (`0x2400`) to `PM1a_CNT_BLK`.
/// 3. On resume from Slot 2, reloads `ECX = [r8]` and sends `HYPERCALL_HEARTBEAT`.
/// 4. Requests a second swap to Slot 2 (which hangs in the watchdog drill).
/// 5. On watchdog rollback, executes `HLT`.
pub const SLOT1_GUEST_CODE: [u8; 64] = [
    0x41, 0xC7, 0x00, 0x22, 0x22, 0x11, 0x11, // mov dword ptr [r8], 0x11112222
    0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2 (REQUEST_SWAP)
    0xBB, 0x02, 0x00, 0x00, 0x00, // mov ebx, 2 (target = slot 2)
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x00, 0x24, 0x00, 0x00, // mov eax, 0x2400 (S3 | SLP_EN)
    0x66, 0xEF, // out dx, ax
    0x41, 0x8B, 0x08, // mov ecx, dword ptr [r8]
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (HEARTBEAT)
    0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx, 1 (seq = 1)
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2 (REQUEST_SWAP)
    0xBB, 0x02, 0x00, 0x00, 0x00, // mov ebx, 2 (target = slot 2)
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x00, 0x24, 0x00, 0x00, // mov eax, 0x2400 (S3 | SLP_EN)
    0x66, 0xEF, // out dx, ax
    0xF4, // hlt (after watchdog rollback)
];

/// Stage-2.3/2.4/2.5 Slot 2 guest payload (39 bytes):
///
/// Expects `RDX = QEMU_Q35_PM1A_CNT_PORT` and `R9 = slot1_base` (forbidden).
/// 1. Sends `HYPERCALL_HEARTBEAT` (disarms boot wait -> `Watching`).
/// 2. Intentionally reads `[r9]` (Slot 1 RAM) to verify `#NPF` isolation.
/// 3. Requests swap back to Slot 1 and writes `0x2400` to `PM1a_CNT_BLK`.
/// 4. On second resume (watchdog rollback drill), loops on `HLT` with no
///    heartbeats until the hypervisor watchdog rolls back to Slot 1.
pub const SLOT2_GUEST_CODE: [u8; 39] = [
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (HEARTBEAT)
    0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx, 1 (seq = 1)
    0x0F, 0x01, 0xD9, // vmmcall
    0x49, 0x8B, 0x09, // mov rcx, qword ptr [r9] (triggers #NPF)
    0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2 (REQUEST_SWAP)
    0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx, 1 (target = slot 1)
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x00, 0x24, 0x00, 0x00, // mov eax, 0x2400 (S3 | SLP_EN)
    0x66, 0xEF, // out dx, ax
    0xF4, // hlt (hangs with no heartbeat)
    0xEB, 0xFD, // jmp -3 (back to hlt)
];

/// Slot 1 guest payload using `CPUID 0x4000_0000` discovery, `RDMSR EFER`
/// SVME-hiding probe, and the real 4 KiB `SharedPage` mailbox (120 bytes).
///
/// Expects `RDX = PM1a_CNT_BLK`, `R8 = slot1_scratch`, `R10 = slot1_shared_page`.
/// Leaves `R12D = EBX` from `CPUID 0x4000_0000` (`"Bare"`) and
/// `R13D = EAX` from `RDMSR(EFER)` (must have `LME|LMA` set and `SVME` clear).
pub const SLOT1_MAILBOX_CODE: [u8; 120] = [
    0x52, // push rdx (preserve PM1a_CNT_BLK across CPUID/RDMSR)
    0xB8, 0x00, 0x00, 0x00, 0x40, // mov eax, 0x40000000
    0x0F, 0xA2, // cpuid (intercepted -> "BareSwapHV\0\0")
    0x41, 0x89, 0xDC, // mov r12d, ebx
    0xB9, 0x80, 0x00, 0x00, 0xC0, // mov ecx, 0xC0000080 (MSR_EFER)
    0x0F, 0x32, // rdmsr (intercepted -> EFER with SVME hidden)
    0x41, 0x89, 0xC5, // mov r13d, eax
    0x5A, // pop rdx
    0x41, 0xC7, 0x00, 0x22, 0x22, 0x11, 0x11, // mov dword ptr [r8], 0x11112222
    0x41, 0xC7, 0x42, 0x48, 0x02, 0x00, 0x00, 0x00, // req.hypercall = REQUEST_SWAP
    0x41, 0xC7, 0x42, 0x4C, 0x02, 0x00, 0x00, 0x00, // req.target_os = 2
    0x41, 0xC7, 0x42, 0x54, 0x01, 0x00, 0x00, 0x00, // req.seq = 1
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x00, 0x24, 0x00, 0x00, // mov eax, 0x2400 (S3 | SLP_EN)
    0x66, 0xEF, // out dx, ax
    0x41, 0x8B, 0x08, // mov ecx, dword ptr [r8]
    0x41, 0xC7, 0x42, 0x48, 0x01, 0x00, 0x00, 0x00, // req.hypercall = HEARTBEAT
    0x41, 0xC7, 0x42, 0x54, 0x02, 0x00, 0x00, 0x00, // req.seq = 2
    0x0F, 0x01, 0xD9, // vmmcall
    0x41, 0xC7, 0x42, 0x48, 0x02, 0x00, 0x00, 0x00, // req.hypercall = REQUEST_SWAP
    0x41, 0xC7, 0x42, 0x4C, 0x02, 0x00, 0x00, 0x00, // req.target_os = 2
    0x41, 0xC7, 0x42, 0x54, 0x03, 0x00, 0x00, 0x00, // req.seq = 3
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x00, 0x24, 0x00, 0x00, // mov eax, 0x2400 (S3 | SLP_EN)
    0x66, 0xEF, // out dx, ax
    0xF4, // hlt (after watchdog rollback)
];

/// Slot 2 guest payload using the real 4 KiB `SharedPage` mailbox + PCIe ECAM
/// GPU-hiding probe (62 bytes).
///
/// Expects `RDX = PM1a_CNT_BLK`, `R9 = slot1_base`, `R10 = slot2_shared_page`,
/// `R11 = mcfg_base + Bdf(1,0,0).ecam_offset(0)`.
pub const SLOT2_MAILBOX_CODE: [u8; 62] = [
    0x41, 0xC7, 0x42, 0x48, 0x01, 0x00, 0x00, 0x00, // req.hypercall = HEARTBEAT
    0x41, 0xC7, 0x42, 0x54, 0x01, 0x00, 0x00, 0x00, // req.seq = 1
    0x0F, 0x01, 0xD9, // vmmcall
    0x49, 0x8B, 0x09, // mov rcx, qword ptr [r9]  (#NPF RAM isolation)
    0x41, 0x8B, 0x3B, // mov edi, dword ptr [r11] (#NPF PCIe GPU hide -> 0xFFFFFFFF)
    0x41, 0xC7, 0x42, 0x48, 0x02, 0x00, 0x00, 0x00, // req.hypercall = REQUEST_SWAP
    0x41, 0xC7, 0x42, 0x4C, 0x01, 0x00, 0x00, 0x00, // req.target_os = 1
    0x41, 0xC7, 0x42, 0x54, 0x02, 0x00, 0x00, 0x00, // req.seq = 2
    0x0F, 0x01, 0xD9, // vmmcall
    0xB8, 0x00, 0x24, 0x00, 0x00, // mov eax, 0x2400 (S3 | SLP_EN)
    0x66, 0xEF, // out dx, ax
    0xF4, // hlt (hangs with no heartbeat)
    0xEB, 0xFD, // jmp -3 (back to hlt)
];

/// Initialize a [`Vmcb`] for a minimal 64-bit ring-0 guest sharing the host's
/// identity-mapped page tables and descriptor tables.
///
/// Intercepts `VMRUN` (mandatory), `VMMCALL`, and `HLT`.
pub fn init_long_mode_vmcb(vmcb: &mut Vmcb, host: &HostState, guest_rip: u64, guest_rsp: u64) {
    vmcb.zero();

    // Control area: intercept all nested SVM instructions (HV-03).
    vmcb.write_u32(
        vmcb_ctrl::INTERCEPT_MISC1,
        vmcb_ctrl::INTERCEPT_CPUID
            | vmcb_ctrl::INTERCEPT_HLT
            | vmcb_ctrl::INTERCEPT_INVLPGA
            | vmcb_ctrl::INTERCEPT_SHUTDOWN,
    );
    vmcb.write_u32(
        vmcb_ctrl::INTERCEPT_MISC2,
        vmcb_ctrl::INTERCEPT_ALL_SVM_MISC2,
    );
    vmcb.write_u32(vmcb_ctrl::GUEST_ASID, 1);

    // State-save area: flat 64-bit code/data segments.
    vmcb.write_segment(vmcb_state::CS_SEL, host.cs, 0x029B, 0xFFFF_FFFF, 0);
    vmcb.write_segment(vmcb_state::SS_SEL, host.ss, 0x0093, 0xFFFF_FFFF, 0);
    vmcb.write_segment(vmcb_state::DS_SEL, host.ds, 0x0093, 0xFFFF_FFFF, 0);
    vmcb.write_segment(vmcb_state::ES_SEL, host.es, 0x0093, 0xFFFF_FFFF, 0);
    vmcb.write_segment(
        vmcb_state::GDTR,
        0,
        0,
        u32::from(host.gdtr_limit),
        host.gdtr_base,
    );
    vmcb.write_segment(
        vmcb_state::IDTR,
        0,
        0,
        u32::from(host.idtr_limit),
        host.idtr_base,
    );

    let ss = VMCB_STATE_SAVE_OFFSET as usize;
    vmcb.write_u8(ss + vmcb_state::CPL as usize, 0);
    vmcb.write_u64(ss + vmcb_state::EFER as usize, host.efer | msr::EFER_SVME);
    vmcb.write_u64(ss + vmcb_state::CR4 as usize, host.cr4);
    vmcb.write_u64(ss + vmcb_state::CR3 as usize, host.cr3);
    vmcb.write_u64(ss + vmcb_state::CR0 as usize, host.cr0);
    vmcb.write_u64(ss + vmcb_state::DR7 as usize, 0x0400);
    vmcb.write_u64(ss + vmcb_state::DR6 as usize, 0xFFFF_0FF0);
    vmcb.write_u64(ss + vmcb_state::RFLAGS as usize, 0x0002);
    vmcb.write_u64(ss + vmcb_state::RIP as usize, guest_rip);
    vmcb.write_u64(ss + vmcb_state::RSP as usize, guest_rsp);
    vmcb.write_u64(ss + vmcb_state::G_PAT as usize, DEFAULT_PAT);
}

/// Read a 64-bit model-specific register.
///
/// # Safety
/// Ring 0 only; `msr` must be a valid MSR on the current CPU.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: caller guarantees ring 0 and valid MSR address.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Write a 64-bit model-specific register.
///
/// # Safety
/// Ring 0 only; `msr` and `val` must be valid for the current CPU.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn wrmsr(msr: u32, val: u64) {
    let low = val as u32;
    let high = (val >> 32) as u32;
    // SAFETY: caller guarantees ring 0 and valid MSR/value.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
}

/// Disable maskable interrupts (`cli`).
///
/// # Safety
/// Ring 0 only.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn cli() {
    // SAFETY: caller guarantees ring 0.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
    }
}

/// Halt the CPU until the next interrupt (`hlt`).
///
/// # Safety
/// Ring 0 only.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn hlt() {
    // SAFETY: caller guarantees ring 0.
    unsafe {
        core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Capture the current host control registers, descriptor tables, and segments.
///
/// # Safety
/// Ring 0 on x86-64 in long mode.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub unsafe fn capture_host_state() -> HostState {
    #[repr(C, packed)]
    struct DescriptorTablePtr {
        limit: u16,
        base: u64,
    }

    let cr0: u64;
    let cr3: u64;
    let cr4: u64;
    let cs: u16;
    let ds: u16;
    let es: u16;
    let ss: u16;
    let mut gdtr = DescriptorTablePtr { limit: 0, base: 0 };
    let mut idtr = DescriptorTablePtr { limit: 0, base: 0 };

    // SAFETY: caller guarantees ring 0 in 64-bit long mode.
    let efer = unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, ds", out(reg) ds, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, es", out(reg) es, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags));
        core::arch::asm!("sgdt [{}]", in(reg) &mut gdtr, options(nostack, preserves_flags));
        core::arch::asm!("sidt [{}]", in(reg) &mut idtr, options(nostack, preserves_flags));
        rdmsr(msr::EFER)
    };

    HostState {
        cr0,
        cr3,
        cr4,
        efer,
        gdtr_base: gdtr.base,
        gdtr_limit: gdtr.limit,
        idtr_base: idtr.base,
        idtr_limit: idtr.limit,
        cs,
        ds,
        es,
        ss,
    }
}

/// Enable AMD SVM by checking `CPUID` and `VM_CR.SVMDIS`, setting
/// `EFER.SVME`, and programming `MSR_VM_HSAVE_PA`.
///
/// # Errors
/// Returns [`SvmEnableError`] if SVM is unsupported, disabled in firmware, or
/// `hsave_pa` is null/unaligned.
///
/// # Safety
/// Ring 0 only; `hsave_pa` must point to a valid, dedicated, zeroed 4 KiB
/// physical page that remains valid while SVM is active.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn enable_svm(hsave_pa: u64) -> Result<(), SvmEnableError> {
    if !svm_supported().svm {
        return Err(SvmEnableError::Unsupported);
    }
    if hsave_pa == 0 || !hsave_pa.is_multiple_of(4096) {
        return Err(SvmEnableError::UnalignedHsave);
    }
    // SAFETY: caller guarantees ring 0 and valid dedicated HSAVE page.
    unsafe {
        if rdmsr(msr::VM_CR) & msr::VM_CR_SVMDIS != 0 {
            return Err(SvmEnableError::DisabledInBios);
        }
        let efer = rdmsr(msr::EFER);
        if efer & msr::EFER_SVME == 0 {
            wrmsr(msr::EFER, efer | msr::EFER_SVME);
        }
        wrmsr(msr::VM_HSAVE_PA, hsave_pa);
    }
    Ok(())
}

/// VMMCALL from guest to hypervisor.
///
/// # Safety
/// Executes `vmmcall`; only valid while running as a guest under our own
/// hypervisor. Never call from the host OS.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn vmmcall() {
    // SAFETY: guarded by the `amdsvm` feature; callers must be in guest
    // mode with SVM active.
    unsafe {
        core::arch::asm!("vmmcall", options(nostack));
    }
}

/// VMLOAD: load additional guest/host state registers from the VMCB at `vmcb_pa`.
///
/// # Safety
/// Ring 0 + SVM enabled + valid 4 KiB-aligned VMCB physical address.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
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
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn vmsave(vmcb_pa: u64) {
    // SAFETY: `vmsave` reads the VMCB physical address from `rax`.
    unsafe {
        core::arch::asm!("vmsave", in("rax") vmcb_pa, options(nostack));
    }
}

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global bareswap_vmrun_trampoline",
    "bareswap_vmrun_trampoline:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rsi", // [rsp + 8] = *mut GuestRegs
    "push rdi", // [rsp + 0] = vmcb_pa
    "mov rax, rdi",
    "mov rbx, [rsi + 0x00]",
    "mov rcx, [rsi + 0x08]",
    "mov rdx, [rsi + 0x10]",
    "mov rdi, [rsi + 0x20]",
    "mov rbp, [rsi + 0x28]",
    "mov r8,  [rsi + 0x30]",
    "mov r9,  [rsi + 0x38]",
    "mov r10, [rsi + 0x40]",
    "mov r11, [rsi + 0x48]",
    "mov r12, [rsi + 0x50]",
    "mov r13, [rsi + 0x58]",
    "mov r14, [rsi + 0x60]",
    "mov r15, [rsi + 0x68]",
    "mov rsi, [rsi + 0x18]",
    "clgi",
    "vmrun",
    "mov rax, [rsp + 8]",
    "mov [rax + 0x00], rbx",
    "mov [rax + 0x08], rcx",
    "mov [rax + 0x10], rdx",
    "mov [rax + 0x18], rsi",
    "mov [rax + 0x20], rdi",
    "mov [rax + 0x28], rbp",
    "mov [rax + 0x30], r8",
    "mov [rax + 0x38], r9",
    "mov [rax + 0x40], r10",
    "mov [rax + 0x48], r11",
    "mov [rax + 0x50], r12",
    "mov [rax + 0x58], r13",
    "mov [rax + 0x60], r14",
    "mov [rax + 0x68], r15",
    "stgi",
    "add rsp, 16",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
);

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global bareswap_vmrun_full_trampoline",
    "bareswap_vmrun_full_trampoline:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rdx", // [rsp + 16] = *mut GuestRegs
    "push rsi", // [rsp + 8]  = host_vmcb_pa
    "push rdi", // [rsp + 0]  = guest_vmcb_pa
    "clgi",
    "mov rax, [rsp + 8]",
    "vmsave",
    "mov rax, [rsp + 0]",
    "vmload",
    "mov rsi, [rsp + 16]",
    "mov rbx, [rsi + 0x00]",
    "mov rcx, [rsi + 0x08]",
    "mov rdx, [rsi + 0x10]",
    "mov rdi, [rsi + 0x20]",
    "mov rbp, [rsi + 0x28]",
    "mov r8,  [rsi + 0x30]",
    "mov r9,  [rsi + 0x38]",
    "mov r10, [rsi + 0x40]",
    "mov r11, [rsi + 0x48]",
    "mov r12, [rsi + 0x50]",
    "mov r13, [rsi + 0x58]",
    "mov r14, [rsi + 0x60]",
    "mov r15, [rsi + 0x68]",
    "mov rsi, [rsi + 0x18]",
    "vmrun",
    "mov rax, [rsp + 16]",
    "mov [rax + 0x00], rbx",
    "mov [rax + 0x08], rcx",
    "mov [rax + 0x10], rdx",
    "mov [rax + 0x18], rsi",
    "mov [rax + 0x20], rdi",
    "mov [rax + 0x28], rbp",
    "mov [rax + 0x30], r8",
    "mov [rax + 0x38], r9",
    "mov [rax + 0x40], r10",
    "mov [rax + 0x48], r11",
    "mov [rax + 0x50], r12",
    "mov [rax + 0x58], r13",
    "mov [rax + 0x60], r14",
    "mov [rax + 0x68], r15",
    "mov rax, [rsp + 0]",
    "vmsave",
    "mov rax, [rsp + 8]",
    "vmload",
    "stgi",
    "add rsp, 24",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
);

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
unsafe extern "sysv64" {
    fn bareswap_vmrun_trampoline(vmcb_pa: u64, regs: *mut GuestRegs);
    fn bareswap_vmrun_full_trampoline(guest_vmcb_pa: u64, host_vmcb_pa: u64, regs: *mut GuestRegs);
}

/// Enter guest mode via `vmrun`, saving and restoring host callee-saved
/// registers and all guest GPRs in `regs`.
///
/// Guest `RAX` and `RSP` are transferred through the [`Vmcb`] state-save area.
///
/// # Safety
/// Ring 0, interrupts disabled (`cli`), SVM enabled via [`enable_svm`], and
/// `vmcb_pa` must point to a valid 4 KiB-aligned [`Vmcb`].
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn vmrun_with_regs(vmcb_pa: u64, regs: &mut GuestRegs) {
    // SAFETY: caller guarantees ring 0, IF=0, SVM enabled, and valid VMCB.
    unsafe {
        bareswap_vmrun_trampoline(vmcb_pa, regs);
    }
}

/// 16-byte-aligned 512-byte x87 FPU / SSE / XMM save area (`FXSAVE64`/`FXRSTOR64`).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FpuState(pub [u8; 512]);

const _: () = assert!(core::mem::size_of::<FpuState>() == 512);
const _: () = assert!(core::mem::align_of::<FpuState>() == 16);

impl FpuState {
    /// Zero-initialized save area (call [`fxsave`] to seed with valid FCW/MXCSR).
    #[must_use]
    pub const fn zeroed() -> Self {
        Self([0; 512])
    }
}

impl Default for FpuState {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Save x87 FPU / SSE / XMM registers into `state` (`fxsave64`).
///
/// # Safety
/// Ring 0 with `CR4.OSFXSR == 1` and `CR0.EM == 0, CR0.TS == 0`.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn fxsave(state: &mut FpuState) {
    // SAFETY: `FpuState` is 16-byte aligned and 512 bytes; caller guarantees SSE enabled.
    unsafe {
        core::arch::asm!(
            "fxsave64 [{}]",
            in(reg) state.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// Restore x87 FPU / SSE / XMM registers from `state` (`fxrstor64`).
///
/// # Safety
/// Ring 0 with `CR4.OSFXSR == 1` and valid `MXCSR` bits in `state`.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn fxrstor(state: &FpuState) {
    // SAFETY: `FpuState` is 16-byte aligned and 512 bytes; caller guarantees valid MXCSR.
    unsafe {
        core::arch::asm!(
            "fxrstor64 [{}]",
            in(reg) state.0.as_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// Size of the 64-byte-aligned XSAVE buffer in [`ExtendedCpuState`].
///
/// 2688 bytes accommodates legacy x87/SSE (512B), XSAVE header (64B),
/// AVX YMM_Hi128 (256B), and AVX-512 OPMASK/ZMM_Hi256/Hi16_ZMM (1856B),
/// covering Zen 4 / Ryzen 7 7700X full vector state (HV-13).
pub const XSAVE_AREA_BYTES: usize = 2688;

/// 64-byte-aligned extended CPU state saved/restored across OS slot switches (HV-13).
///
/// Captures:
/// - `xsave_area`: x87, SSE/XMM, AVX/YMM, and AVX-512/ZMM registers (via `XSAVE64`/`XRSTOR64`
///   when supported, falling back to `FXSAVE64`/`FXRSTOR64` on legacy CPUs).
/// - `xcr0`: Extended Control Register 0 (`XGETBV`/`XSETBV`).
/// - `dr`: Hardware breakpoint address registers `DR0..=DR3` (`DR6`/`DR7` are saved in VMCB).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct ExtendedCpuState {
    /// 64-byte-aligned `XSAVE64` / `FXSAVE64` buffer.
    pub xsave_area: [u8; XSAVE_AREA_BYTES],
    /// Guest `XCR0` value (minimum architectural value is `1` = x87).
    pub xcr0: u64,
    /// Hardware debug address registers `DR0`, `DR1`, `DR2`, `DR3`.
    pub dr: [u64; 4],
    /// `true` if this snapshot was captured with `XSAVE64` rather than `FXSAVE64`.
    pub use_xsave: bool,
}

const _: () = assert!(core::mem::align_of::<ExtendedCpuState>() == 64);

impl ExtendedCpuState {
    /// Zero-initialized extended state with architectural default `XCR0 = 1`.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            xsave_area: [0; XSAVE_AREA_BYTES],
            xcr0: 1,
            dr: [0; 4],
            use_xsave: false,
        }
    }
}

impl Default for ExtendedCpuState {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Returns `true` if `CPUID.01H:ECX` reports both `XSAVE` (bit 26) and
/// `OSXSAVE` (bit 27) active.
#[must_use]
pub const fn supports_xsave(cpuid1_ecx: u32) -> bool {
    const XSAVE_BIT: u32 = 1 << 26;
    const OSXSAVE_BIT: u32 = 1 << 27;
    (cpuid1_ecx & (XSAVE_BIT | OSXSAVE_BIT)) == (XSAVE_BIT | OSXSAVE_BIT)
}

/// Returns `true` if `CPUID.80000008H:EBX` reports AMD `IBPB` (bit 12) support (HV-13).
#[must_use]
pub const fn supports_ibpb(cpuid_80000008_ebx: u32) -> bool {
    (cpuid_80000008_ebx & (1 << 12)) != 0
}

/// Enable `CR4.OSXSAVE` (bit 18) on the host CPU if `CPUID.01H:ECX[26]` (`XSAVE`)
/// is supported and `CPUID.0DH:00H:EBX` fits within [`XSAVE_AREA_BYTES`] (HV-13).
///
/// Returns `true` if `XSAVE64`/`XRSTOR64` is active and safe to use.
///
/// # Safety
/// Ring 0 only.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn enable_host_osxsave() -> bool {
    const XSAVE_BIT: u32 = 1 << 26;
    const CR4_OSXSAVE: u64 = 1 << 18;
    if (cpuid_count(1, 0).ecx & XSAVE_BIT) == 0 {
        return false;
    }
    // SAFETY: ring 0 guaranteed by caller; CPUID confirmed XSAVE support.
    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags));
        cr4 |= CR4_OSXSAVE;
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
    let xsave_size = cpuid_count(0x0D, 0).ebx as usize;
    xsave_size > 0 && xsave_size <= XSAVE_AREA_BYTES
}

/// Save extended CPU state (`XSAVE64` or `FXSAVE64`, `XCR0`, and `DR0..=DR3`)
/// into `state` (HV-13).
///
/// # Safety
/// Ring 0 with `CR4.OSFXSR == 1`, `CR0.EM == 0`, `CR0.TS == 0`.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn save_extended_state(state: &mut ExtendedCpuState) {
    let cpuid1 = cpuid_count(1, 0);
    let xsave_size = if supports_xsave(cpuid1.ecx) {
        cpuid_count(0x0D, 0).ebx as usize
    } else {
        0
    };
    let has_xsave = xsave_size > 0 && xsave_size <= XSAVE_AREA_BYTES;
    state.use_xsave = has_xsave;

    // SAFETY: caller guarantees ring 0 and SSE/XSAVE enabled in CR4.
    unsafe {
        if has_xsave {
            let xcr0_lo: u32;
            let xcr0_hi: u32;
            core::arch::asm!(
                "xgetbv",
                in("ecx") 0u32,
                out("eax") xcr0_lo,
                out("edx") xcr0_hi,
                options(nostack, preserves_flags),
            );
            state.xcr0 = (u64::from(xcr0_hi) << 32) | u64::from(xcr0_lo);
            let ptr = state.xsave_area.as_mut_ptr();
            core::arch::asm!(
                "xsave64 [{ptr}]",
                ptr = in(reg) ptr,
                in("eax") xcr0_lo,
                in("edx") xcr0_hi,
                options(nostack, preserves_flags),
            );
        } else {
            state.xcr0 = 1;
            let ptr = state.xsave_area.as_mut_ptr();
            core::arch::asm!(
                "fxsave64 [{ptr}]",
                ptr = in(reg) ptr,
                options(nostack, preserves_flags),
            );
        }

        let (dr0, dr1, dr2, dr3): (u64, u64, u64, u64);
        core::arch::asm!("mov {}, dr0", out(reg) dr0, options(nostack, preserves_flags));
        core::arch::asm!("mov {}, dr1", out(reg) dr1, options(nostack, preserves_flags));
        core::arch::asm!("mov {}, dr2", out(reg) dr2, options(nostack, preserves_flags));
        core::arch::asm!("mov {}, dr3", out(reg) dr3, options(nostack, preserves_flags));
        state.dr = [dr0, dr1, dr2, dr3];
    }
}

/// Restore extended CPU state (`XCR0`, `XRSTOR64` or `FXRSTOR64`, and `DR0..=DR3`)
/// from `state` (HV-13).
///
/// # Safety
/// Ring 0 with `CR4.OSFXSR == 1` and `state` previously populated by [`save_extended_state`].
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn restore_extended_state(state: &ExtendedCpuState) {
    // SAFETY: caller guarantees ring 0 and valid previously saved state.
    unsafe {
        if state.use_xsave {
            let xcr0 = state.xcr0 | 1; // bit 0 (x87) must always be 1
            let xcr0_lo = xcr0 as u32;
            let xcr0_hi = (xcr0 >> 32) as u32;
            core::arch::asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") xcr0_lo,
                in("edx") xcr0_hi,
                options(nostack, preserves_flags),
            );
            let ptr = state.xsave_area.as_ptr();
            core::arch::asm!(
                "xrstor64 [{ptr}]",
                ptr = in(reg) ptr,
                in("eax") xcr0_lo,
                in("edx") xcr0_hi,
                options(nostack, preserves_flags),
            );
        } else {
            let ptr = state.xsave_area.as_ptr();
            core::arch::asm!(
                "fxrstor64 [{ptr}]",
                ptr = in(reg) ptr,
                options(nostack, preserves_flags),
            );
        }

        core::arch::asm!("mov dr0, {}", in(reg) state.dr[0], options(nostack, preserves_flags));
        core::arch::asm!("mov dr1, {}", in(reg) state.dr[1], options(nostack, preserves_flags));
        core::arch::asm!("mov dr2, {}", in(reg) state.dr[2], options(nostack, preserves_flags));
        core::arch::asm!("mov dr3, {}", in(reg) state.dr[3], options(nostack, preserves_flags));
    }
}

/// Local APIC MMIO register offsets for preemptive watchdog timer programming (HV-11).
pub const LAPIC_REG_EOI: u64 = 0x0B0;
/// Local APIC LVT Timer Register offset.
pub const LAPIC_REG_LVT_TIMER: u64 = 0x320;
/// Local APIC Timer Initial Count Register offset.
pub const LAPIC_REG_TIMER_INIT: u64 = 0x380;
/// Local APIC Timer Divide Configuration Register offset.
pub const LAPIC_REG_TIMER_DIV: u64 = 0x3E0;

/// Encode the Local APIC LVT Timer register for periodic mode (bit 17 = 1, unmasked)
/// delivering `vector` (HV-11).
#[must_use]
pub const fn lapic_lvt_timer_periodic(vector: u8) -> u32 {
    (1u32 << 17) | (vector as u32)
}

/// Encode the Local APIC LVT Timer register for periodic NMI delivery mode
/// (bit 17 = Periodic, bits 10:8 = `0b100` NMI, unmasked).
///
/// Only meaningful when nested under QEMU/KVM ([`WatchdogNmiSource::LapicTimerNested`]):
/// on real hardware bits 10:8 of the LVT Timer are reserved and no NMI is
/// generated (HV-11).
#[must_use]
pub const fn lapic_lvt_timer_periodic_nmi() -> u32 {
    (1u32 << 17) | (0b100u32 << 8)
}

/// Local APIC LVT Performance Counter register offset (`LVTPC`, HV-11).
pub const LAPIC_REG_LVT_PERF: u64 = 0x340;
/// LVT delivery mode `NMI` (bits 10:8 = `100b`). Valid for `LVTPC`, `LINT0/1`
/// and the thermal/CMCI entries, but **not** for the LVT Timer register, whose
/// bits 10:8 are reserved on real Intel and AMD hardware (HV-11).
pub const LAPIC_LVT_DM_NMI: u32 = 0b100 << 8;

/// AMD legacy core performance event-select register 0 (`PERF_CTL0`).
pub const MSR_AMD_PERF_CTL0: u32 = 0xC001_0000;
/// AMD legacy core performance counter register 0 (`PERF_CTR0`).
pub const MSR_AMD_PERF_CTR0: u32 = 0xC001_0004;
/// AMD extended alias of `PERF_CTL0` (`PerfCtrExtCore`).
pub const MSR_AMD_PERF_CTL0_EXT: u32 = 0xC001_0200;
/// AMD extended alias of `PERF_CTR0` (`PerfCtrExtCore`).
pub const MSR_AMD_PERF_CTR0_EXT: u32 = 0xC001_0201;
/// AMD `PerfMonV2` global counter control (`PerfCntrGlobalCtl`).
pub const MSR_AMD_PERF_GLOBAL_CTL: u32 = 0xC000_0301;
/// Width of AMD core performance counters (48 bits).
pub const AMD_PERF_CTR_BITS: u32 = 48;

/// Source used to generate the periodic watchdog NMI that preempts a hung
/// guest (HV-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogNmiSource {
    /// Bare metal: core performance counter 0 counting guest-only cycles,
    /// overflow delivered through `LVTPC` in NMI mode (same mechanism as the
    /// Linux hard-lockup detector).
    PerfCounter,
    /// Nested under another hypervisor (QEMU/KVM): the LVT Timer in NMI mode.
    /// Architecturally reserved, but QEMU and KVM honour the delivery-mode bits
    /// for every LVT entry, which keeps the QEMU test meaningful.
    LapicTimerNested,
    /// No usable source (x2APIC or no xAPIC MMIO base): watchdog runs only on
    /// natural VMEXITs.
    None,
}

/// Pick the watchdog NMI source from `CPUID.1:ECX[31]` (hypervisor present)
/// and whether the xAPIC MMIO window is usable (HV-11).
#[must_use]
pub const fn select_watchdog_nmi_source(
    running_nested: bool,
    xapic_mmio: bool,
) -> WatchdogNmiSource {
    if !xapic_mmio {
        WatchdogNmiSource::None
    } else if running_nested {
        WatchdogNmiSource::LapicTimerNested
    } else {
        WatchdogNmiSource::PerfCounter
    }
}

/// `PERF_CTL` value: event `0x76` (CPU clocks not halted), user + kernel,
/// APIC interrupt on overflow, enabled, **guest-only** (`HG_ONLY = 01b`, bit 40)
/// so the counter is frozen while the hypervisor itself runs (HV-11).
#[must_use]
pub const fn amd_perf_ctl_guest_cycles_nmi() -> u64 {
    0x76 | (1 << 16) | (1 << 17) | (1 << 20) | (1 << 22) | (1 << 40)
}

/// Counter preload so that the 48-bit counter overflows after `period`
/// events. `period` is clamped to `1..2^47` so bit 47 stays set until the
/// overflow, which [`perf_counter_overflowed`] relies on (HV-11).
#[must_use]
pub const fn perf_counter_preload(period: u64) -> u64 {
    let max = 1u64 << (AMD_PERF_CTR_BITS - 1);
    let p = if period == 0 {
        1
    } else if period >= max {
        max - 1
    } else {
        period
    };
    (1u64 << AMD_PERF_CTR_BITS) - p
}

/// `true` when a counter armed with [`perf_counter_preload`] has wrapped
/// (bit 47 cleared), i.e. the pending NMI came from the watchdog and not from
/// the platform (SERR, IOCHK, hardware error) (HV-11).
#[must_use]
pub const fn perf_counter_overflowed(raw: u64) -> bool {
    raw & (1u64 << (AMD_PERF_CTR_BITS - 1)) == 0
}

/// `CPUID.1:ECX[31]`: running under another hypervisor.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub fn running_under_hypervisor() -> bool {
    (cpuid_count(1, 0).ecx & (1 << 31)) != 0
}

/// `CPUID 0x8000_0022:EAX[0]` (`PerfMonV2`) when the leaf exists.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub fn cpu_has_perfmon_v2() -> bool {
    cpuid_count(0x8000_0000, 0).eax >= 0x8000_0022 && (cpuid_count(0x8000_0022, 0).eax & 1) != 0
}

/// Arm (or re-arm) core performance counter 0 as the watchdog NMI source:
/// guest-only unhalted cycles, overflow after `period_cycles`, delivered via
/// `LVTPC` in NMI mode (HV-11).
///
/// # Safety
/// Ring 0 on bare-metal AMD (never nested: an emulated PMU may `#GP`),
/// `lapic_base` is the identity-mapped xAPIC MMIO base, host IDT vector 2 is
/// installed, and guests cannot reach `PERF_CTL0/CTR0` (default-deny MSRPM).
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn arm_perf_counter_nmi_watchdog(lapic_base: u64, period_cycles: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        wrmsr(MSR_AMD_PERF_CTL0, 0);
        wrmsr(MSR_AMD_PERF_CTR0, perf_counter_preload(period_cycles));
        // The LVTPC entry is masked by some CPUs after each delivery: rewrite it.
        core::ptr::write_volatile(
            (lapic_base + LAPIC_REG_LVT_PERF) as *mut u32,
            LAPIC_LVT_DM_NMI,
        );
        if cpu_has_perfmon_v2() {
            let global = rdmsr(MSR_AMD_PERF_GLOBAL_CTL);
            wrmsr(MSR_AMD_PERF_GLOBAL_CTL, global | 1);
        }
        wrmsr(MSR_AMD_PERF_CTL0, amd_perf_ctl_guest_cycles_nmi());
    }
}

/// Read core performance counter 0 (see [`perf_counter_overflowed`]).
///
/// # Safety
/// Same as [`arm_perf_counter_nmi_watchdog`].
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub unsafe fn read_perf_counter0() -> u64 {
    // SAFETY: guaranteed by the caller.
    unsafe { rdmsr(MSR_AMD_PERF_CTR0) }
}

/// Encode the Local APIC Timer Divide Configuration Register value for a
/// power-of-two divisor (`1, 2, 4, 8, 16, 32, 64, 128`) (HV-11).
#[must_use]
pub const fn lapic_divide_config(divisor: u32) -> Option<u32> {
    match divisor {
        1 => Some(0x0B),
        2 => Some(0x00),
        4 => Some(0x01),
        8 => Some(0x02),
        16 => Some(0x03),
        32 => Some(0x08),
        64 => Some(0x09),
        128 => Some(0x0A),
        _ => None,
    }
}

/// Decode `IA32_APIC_BASE` MSR into the xAPIC MMIO base address when the APIC
/// is globally enabled (bit 11 = 1) and in xAPIC MMIO mode (bit 10 = 0).
#[must_use]
pub const fn decode_apic_base_xapic_mmio(apic_base_msr: u64) -> Option<u64> {
    let enabled = (apic_base_msr & (1 << 11)) != 0;
    let x2apic = (apic_base_msr & (1 << 10)) != 0;
    if enabled && !x2apic {
        let base = apic_base_msr & 0x000F_FFFF_FFFF_F000;
        if base != 0 { Some(base) } else { None }
    } else {
        None
    }
}

/// Check whether the host CPU supports 1 GiB pages (`CPUID 0x8000_0001:EDX[26]`, HV-01).
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub fn cpu_supports_1gib_pages() -> bool {
    (cpuid_count(CPUID_LEAF_EXT_FEATURES, 0).edx & (1 << 26)) != 0
}

/// Arm the Local APIC periodic timer in NMI delivery mode. Use only for
/// [`WatchdogNmiSource::LapicTimerNested`]; bare metal ignores the delivery
/// mode of the LVT Timer (HV-11).
///
/// # Safety
/// Ring 0, `lapic_base` must be the valid identity-mapped xAPIC MMIO base
/// obtained from [`decode_apic_base_xapic_mmio`], and host IDT vector 2 (NMI)
/// must point to a benign `iretq` handler on `IST1`.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn arm_lapic_periodic_nmi_timer(lapic_base: u64, divide_cfg: u32, initial_count: u32) {
    // SAFETY: caller guarantees valid identity-mapped xAPIC MMIO base and NMI IDT gate.
    unsafe {
        core::ptr::write_volatile((lapic_base + LAPIC_REG_TIMER_DIV) as *mut u32, divide_cfg);
        core::ptr::write_volatile(
            (lapic_base + LAPIC_REG_LVT_TIMER) as *mut u32,
            lapic_lvt_timer_periodic_nmi(),
        );
        core::ptr::write_volatile(
            (lapic_base + LAPIC_REG_TIMER_INIT) as *mut u32,
            initial_count,
        );
    }
}

/// Arm the Local APIC periodic timer in xAPIC MMIO mode so even a busy-looping
/// guest triggers periodic `VMEXIT_INTR` watchdog ticks (HV-11).
///
/// # Safety
/// Ring 0, `lapic_base` must be the valid identity-mapped xAPIC MMIO base
/// obtained from [`decode_apic_base_xapic_mmio`].
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn arm_lapic_periodic_timer(
    lapic_base: u64,
    vector: u8,
    divide_cfg: u32,
    initial_count: u32,
) {
    // SAFETY: caller guarantees valid identity-mapped xAPIC MMIO base.
    unsafe {
        core::ptr::write_volatile((lapic_base + LAPIC_REG_TIMER_DIV) as *mut u32, divide_cfg);
        core::ptr::write_volatile(
            (lapic_base + LAPIC_REG_LVT_TIMER) as *mut u32,
            lapic_lvt_timer_periodic(vector),
        );
        core::ptr::write_volatile(
            (lapic_base + LAPIC_REG_TIMER_INIT) as *mut u32,
            initial_count,
        );
    }
}

/// Acknowledge a Local APIC interrupt via MMIO EOI (`0x0B0`, HV-11).
///
/// # Safety
/// Ring 0, `lapic_base` must be a valid identity-mapped xAPIC MMIO base.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn lapic_eoi(lapic_base: u64) {
    // SAFETY: caller guarantees valid identity-mapped xAPIC MMIO base.
    unsafe {
        core::ptr::write_volatile((lapic_base + LAPIC_REG_EOI) as *mut u32, 0);
    }
}

/// Compute the 32-bit Local APIC Timer Initial Count register value for a
/// periodic watchdog tick of `interval_ms` milliseconds given the LAPIC bus
/// clock `bus_hz` and divider `divide_by` (1, 2, 4, 8, 16, 32, 64, or 128) (HV-11).
///
/// Returns `None` on invalid inputs (zero clock, zero divider, zero interval,
/// or overflow past `u32::MAX`).
#[must_use]
pub const fn compute_apic_timer_initial_count(
    bus_hz: u64,
    divide_by: u32,
    interval_ms: u64,
) -> Option<u32> {
    if bus_hz == 0 || divide_by == 0 || interval_ms == 0 {
        return None;
    }
    let Some(ticks_total) = (bus_hz as u128).checked_mul(interval_ms as u128) else {
        return None;
    };
    let denom = 1000u128 * (divide_by as u128);
    let count = ticks_total / denom;
    if count == 0 || count > u32::MAX as u128 {
        None
    } else {
        Some(count as u32)
    }
}

/// Trigger a full platform cold reset via ICH9/AMD FCH reset control port
/// `0x0CF9` (HV-12: fail-safe recovery instead of infinite `HLT` on fatal
/// guest `SHUTDOWN`/`INVALID` exits).
///
/// # Safety
/// Ring 0 only. Never returns.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn platform_reset_cf9() -> ! {
    // SAFETY: ring 0 guaranteed by caller; port 0xCF9 is standard PCI reset control.
    unsafe {
        core::arch::asm!(
            "mov dx, 0x0CF9",
            "mov al, 0x02",
            "out dx, al",
            "mov al, 0x06",
            "out dx, al",
            options(nostack, nomem, preserves_flags),
        );
    }
    loop {
        // SAFETY: fallback halt if reset takes a few cycles.
        unsafe { hlt() };
    }
}

/// Issue an AMD Indirect Branch Prediction Barrier (`IBPB`) on OS slot switch
/// if supported by the CPU (`CPUID.80000008H:EBX[12]`), preventing cross-OS
/// Spectre v2 branch-predictor leakage (HV-13).
///
/// # Safety
/// Ring 0 only.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn issue_ibpb() {
    let max_ext = cpuid_count(CPUID_LEAF_AMDAWARE, 0).eax;
    if max_ext >= 0x8000_0008 {
        let info = cpuid_count(0x8000_0008, 0);
        if supports_ibpb(info.ebx) {
            // SAFETY: CPUID confirmed IBPB support; ring 0 guaranteed by caller.
            unsafe {
                wrmsr(msr::IA32_PRED_CMD, msr::PRED_CMD_IBPB);
            }
        }
    }
}

/// Full AMD-V guest entry with `VMSAVE`/`VMLOAD` isolation of `FS`, `GS`,
/// `TR`, `LDTR`, `KERNEL_GS_BASE`, and `SYSCALL`/`SYSENTER` MSRs across
/// `guest_vmcb_pa` and `host_vmcb_pa` while `GIF=0`.
///
/// Required for real OS guests (Linux/Windows) so per-OS TLS, `swapgs`, and
/// syscall MSRs never leak between slots or into the hypervisor.
///
/// # Safety
/// Ring 0, interrupts disabled (`cli`), SVM enabled via [`enable_svm`], and
/// both `guest_vmcb_pa` and `host_vmcb_pa` must point to distinct valid
/// 4 KiB-aligned [`Vmcb`] pages (with `guest_vmcb_pa` seeded via [`vmsave`]
/// or explicit segment/MSR writes before first entry).
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn vmrun_full(guest_vmcb_pa: u64, host_vmcb_pa: u64, regs: &mut GuestRegs) {
    // SAFETY: caller guarantees ring 0, IF=0, SVM enabled, and distinct valid VMCBs.
    unsafe {
        bareswap_vmrun_full_trampoline(guest_vmcb_pa, host_vmcb_pa, regs);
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

        assert_eq!(msr::EFER, 0xC000_0080);
        assert_eq!(msr::VM_CR, 0xC001_0114);
        assert_eq!(msr::VM_HSAVE_PA, 0xC001_0117);

        assert_eq!(VMCB_EXITCODE_OFFSET, 0x0070);
        assert_eq!(VMCB_STATE_SAVE_OFFSET, 0x0400);
        assert_eq!(vmcb_state::GDTR, 0x0060);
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

    #[test]
    fn init_vmcb_sets_required_long_mode_fields() {
        let host = HostState {
            cr0: 0x8005_0033,
            cr3: 0x10_0000,
            cr4: 0x0000_0020,
            efer: 0x0000_0D00,
            gdtr_base: 0x20_0000,
            gdtr_limit: 0x3F,
            idtr_base: 0x21_0000,
            idtr_limit: 0xFF,
            cs: 0x38,
            ds: 0x30,
            es: 0x30,
            ss: 0x30,
        };
        let mut vmcb = Vmcb::zeroed();
        init_long_mode_vmcb(&mut vmcb, &host, 0x40_0000, 0x40_1000);

        assert_eq!(vmcb.rip(), 0x40_0000);
        assert_eq!(
            vmcb.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RSP) as usize),
            0x40_1000
        );
        assert_eq!(
            vmcb.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::EFER) as usize),
            host.efer | msr::EFER_SVME
        );
        assert_eq!(
            vmcb.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RFLAGS) as usize),
            0x0002
        );
        assert_eq!(vmcb.bytes[vmcb_ctrl::GUEST_ASID], 1);
    }

    #[test]
    fn vmcb_accessors_roundtrip() {
        let mut vmcb = Vmcb::zeroed();
        vmcb.set_rip(0x1234_5678_9ABC_DEF0);
        vmcb.set_rax(0xDEAD_BEEF_CAFE_BABE);
        vmcb.enable_npt(0x0002_0000);
        vmcb.enable_iopm(0x0003_0000);
        vmcb.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
        assert_eq!(vmcb.rip(), 0x1234_5678_9ABC_DEF0);
        assert_eq!(vmcb.rax(), 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(vmcb.read_u64(vmcb_ctrl::NP_ENABLE), 1);
        assert_eq!(vmcb.read_u64(vmcb_ctrl::N_CR3), 0x0002_0000);
        assert_eq!(vmcb.read_u64(vmcb_ctrl::IOPM_BASE_PA), 0x0003_0000);
    }

    #[test]
    fn iopm_sets_and_clears_ports() {
        let mut iopm = Iopm::zeroed();
        assert!(!iopm.is_intercepted(QEMU_Q35_PM1A_CNT_PORT));
        iopm.set_port(QEMU_Q35_PM1A_CNT_PORT);
        iopm.set_port(QEMU_Q35_PM1A_CNT_PORT + 1);
        assert!(iopm.is_intercepted(QEMU_Q35_PM1A_CNT_PORT));
        assert!(iopm.is_intercepted(QEMU_Q35_PM1A_CNT_PORT + 1));
        assert!(!iopm.is_intercepted(QEMU_Q35_PM1A_CNT_PORT + 2));
        iopm.clear_port(QEMU_Q35_PM1A_CNT_PORT);
        assert!(!iopm.is_intercepted(QEMU_Q35_PM1A_CNT_PORT));
    }

    #[test]
    fn ioio_exit_info_decodes_out_word_and_in_byte() {
        // 16-bit OUT to port 0x0604, next_rip = 0x10002.
        let info1 = (u64::from(0x0604u16) << 16) | (1 << 5);
        let decoded = IoioExitInfo::decode(info1, 0x1_0002);
        assert_eq!(decoded.port, 0x0604);
        assert!(!decoded.is_read);
        assert!(!decoded.is_string);
        assert_eq!(decoded.access_bytes, 2);
        assert_eq!(decoded.next_rip, 0x1_0002);

        // 8-bit IN from port 0x3FD.
        let in_info = (u64::from(0x03FDu16) << 16) | (1 << 4) | 1;
        let decoded_in = IoioExitInfo::decode(in_info, 0x2_0000);
        assert_eq!(decoded_in.port, 0x03FD);
        assert!(decoded_in.is_read);
        assert_eq!(decoded_in.access_bytes, 1);
    }

    #[test]
    fn filter_cpuid_exposes_hv_leaves_and_hides_svm() {
        let host_leaf1 = CpuidResult {
            eax: 0x00A6_0F12,
            ebx: 0,
            ecx: 0x1234_5678,
            edx: 0xABCD_0000,
        };
        let r1 = filter_cpuid(0x0000_0001, 0, host_leaf1, 1, 0x0007_8000);
        assert_ne!(r1.ecx & CPUID_HYPERVISOR_PRESENT, 0);
        assert_eq!(r1.eax, host_leaf1.eax);

        let vendor = filter_cpuid(CPUID_LEAF_HV_VENDOR, 0, CpuidResult::default(), 1, 0);
        assert_eq!(vendor.eax, CPUID_LEAF_HV_INFO);
        assert_eq!(vendor.ebx, HV_VENDOR_EBX);
        assert_eq!(vendor.ecx, HV_VENDOR_ECX);
        assert_eq!(vendor.edx, HV_VENDOR_EDX);

        let info = filter_cpuid(
            CPUID_LEAF_HV_INFO,
            0,
            CpuidResult::default(),
            2,
            0x0000_0001_0008_0000,
        );
        assert_eq!(info.eax, bareswap_protocol::PROTOCOL_VERSION);
        assert_eq!(info.ebx, 2);
        assert_eq!(info.ecx, 0x0008_0000);
        assert_eq!(info.edx, 1);

        let host_ext = CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: ext_cpuid_ecx::SVM | 0x20,
            edx: 0,
        };
        let ext = filter_cpuid(CPUID_LEAF_EXT_FEATURES, 0, host_ext, 1, 0);
        assert_eq!(ext.ecx & ext_cpuid_ecx::SVM, 0);
        assert_eq!(ext.ecx & 0x20, 0x20);
    }

    #[test]
    fn msrpm_sets_bits_and_emulates_efer_svme_hiding() {
        let mut msrpm = Msrpm::zeroed();
        assert_eq!(msrpm.is_intercepted(msr::EFER), (false, false));
        assert!(msrpm.set_intercept(msr::EFER, true, true));
        assert!(msrpm.set_intercept(msr::VM_CR, true, true));
        assert!(msrpm.set_intercept(msr::VM_HSAVE_PA, false, true));
        assert!(!msrpm.set_intercept(0xDEAD_BEEF, true, true));

        assert_eq!(msrpm.is_intercepted(msr::EFER), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::VM_CR), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::VM_HSAVE_PA), (false, true));

        let host_efer = 0x0D01 | msr::EFER_SVME;
        assert_eq!(
            emulate_msr(msr::EFER, false, 0, host_efer),
            MsrAction::ReturnValue(0x0D01)
        );
        assert_eq!(
            emulate_msr(msr::EFER, true, 0x0D01, host_efer),
            MsrAction::UpdateEfer(0x0D01 | msr::EFER_SVME)
        );
        assert_eq!(
            emulate_msr(msr::VM_CR, false, 0, host_efer),
            MsrAction::ReturnValue(msr::VM_CR_SVMDIS)
        );
        assert_eq!(
            emulate_msr(msr::VM_HSAVE_PA, true, 0x1234_0000, host_efer),
            MsrAction::IgnoreWrite
        );
    }

    #[test]
    fn eventinj_encodes_exceptions_and_interrupts() {
        let mut vmcb = Vmcb::zeroed();
        vmcb.inject_exception(13, Some(0)); // #GP(0)
        assert_eq!(
            vmcb.read_u64(vmcb_ctrl::EVENTINJ),
            13 | (3 << 8) | (1 << 11) | (1 << 31)
        );

        vmcb.inject_exception(6, None); // #UD (no error code)
        assert_eq!(vmcb.read_u64(vmcb_ctrl::EVENTINJ), 6 | (3 << 8) | (1 << 31));

        vmcb.inject_interrupt(0x20);
        assert_eq!(vmcb.read_u64(vmcb_ctrl::EVENTINJ), 0x20 | (1 << 31));

        vmcb.clear_event_injection();
        assert_eq!(vmcb.read_u64(vmcb_ctrl::EVENTINJ), 0);
    }

    #[test]
    fn smp_partition_and_cpu_count_decode() {
        assert_eq!(decode_amd_logical_cpus(16 << 16, 15), 16);
        assert_eq!(decode_amd_logical_cpus(4 << 16, 0), 4);
        assert_eq!(decode_amd_logical_cpus(0, 0), 1);

        let mut cpus = [PerCpuPages::default(); 4];
        assert_eq!(partition_per_cpu_pages(0x1000_0000, 4, &mut cpus), Some(4));
        assert_eq!(cpus[0].hsave_pa, 0x1000_0000);
        assert_eq!(cpus[0].vmcb2_pa, 0x1000_3000);
        assert_eq!(cpus[1].hsave_pa, 0x1000_4000);
        assert_eq!(cpus[3].vmcb2_pa, 0x1000_F000);
        assert_eq!(partition_per_cpu_pages(0x1000_0123, 2, &mut cpus), None);
        assert_eq!(partition_per_cpu_pages(0x1000_0000, 0, &mut cpus), None);
    }

    #[test]
    fn intercepts_all_svm_instructions_and_validates_efer_writes() {
        let host = HostState {
            cr0: 0x8005_0033,
            cr3: 0x1000,
            cr4: 0x6F8,
            efer: 0x1D01,
            gdtr_base: 0,
            gdtr_limit: 0,
            idtr_base: 0,
            idtr_limit: 0,
            cs: 0x38,
            ds: 0x30,
            es: 0x30,
            ss: 0x30,
        };
        let mut vmcb = Vmcb::zeroed();
        init_long_mode_vmcb(&mut vmcb, &host, 0x2000, 0x3000);
        let misc1 = u32::from_le_bytes(
            vmcb.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4]
                .try_into()
                .unwrap(),
        );
        let misc2 = u32::from_le_bytes(
            vmcb.bytes[vmcb_ctrl::INTERCEPT_MISC2..vmcb_ctrl::INTERCEPT_MISC2 + 4]
                .try_into()
                .unwrap(),
        );
        // HV-03: INVLPGA + VMLOAD/VMSAVE/STGI/CLGI/SKINIT must all be intercepted.
        assert_ne!(misc1 & vmcb_ctrl::INTERCEPT_INVLPGA, 0);
        assert_eq!(
            misc2 & vmcb_ctrl::INTERCEPT_ALL_SVM_MISC2,
            vmcb_ctrl::INTERCEPT_ALL_SVM_MISC2
        );
        assert!(exit_codes::is_forbidden_svm_instr(exit_codes::VMSAVE));
        assert!(exit_codes::is_forbidden_svm_instr(exit_codes::CLGI));
        assert!(!exit_codes::is_forbidden_svm_instr(exit_codes::VMMCALL));

        // HV-10: reserved EFER bits must inject #GP(0); valid writes keep LMA/SVME.
        assert_eq!(
            emulate_msr(msr::EFER, true, 0xFFFF_FFFF_0000_0000, 0x1D01),
            MsrAction::InjectGp
        );
        assert_eq!(
            emulate_msr(msr::EFER, true, 0x0901, 0x1D01),
            MsrAction::UpdateEfer(0x1D01)
        );
    }

    #[test]
    fn default_deny_msrpm_traps_host_msrs_and_allows_safe_guest_msrs() {
        let mut msrpm = Msrpm::intercept_all();
        assert_eq!(msrpm.is_intercepted(msr::EFER), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::FS_BASE), (true, true));

        msrpm.allow_safe_guest_msrs();
        // Safe guest MSRs pass through without VMEXIT.
        assert_eq!(msrpm.is_intercepted(msr::FS_BASE), (false, false));
        assert_eq!(msrpm.is_intercepted(msr::GS_BASE), (false, false));
        assert_eq!(msrpm.is_intercepted(msr::KERNEL_GS_BASE), (false, false));
        assert_eq!(msrpm.is_intercepted(msr::LSTAR), (false, false));
        assert_eq!(msrpm.is_intercepted(msr::IA32_PAT), (false, false));
        // HV-09: allow fast RDMSR(IA32_TSC), trap WRMSR; NEW-10: direct WRMSR(IA32_PRED_CMD).
        assert_eq!(msrpm.is_intercepted(msr::IA32_TSC), (false, true));
        assert_eq!(msrpm.is_intercepted(msr::IA32_PRED_CMD), (true, false));

        // NEW-10: STIBP_ALWAYS_ON (bit 17) + IBRS/STIBP/SSBD masked; IBPB (bit 12) kept.
        let ext8 = filter_cpuid(
            0x8000_0008,
            0,
            CpuidResult {
                eax: 0,
                ebx: (1 << 12) | (1 << 14) | (1 << 15) | (1 << 17) | (1 << 24),
                ecx: 0,
                edx: 0,
            },
            1,
            0,
        );
        assert_eq!(ext8.ebx, 1 << 12);

        // NEW-13 / HV-09: REAL-mode MSRPM traps SVM R/W and memory-routing writes
        // while allowing SYSCFG/TOP_MEM/MCG_CAP/x2APIC reads natively.
        let mut real_msrpm = Msrpm::zeroed();
        real_msrpm.allow_real_os_msrs();
        assert_eq!(real_msrpm.is_intercepted(msr::EFER), (true, true));
        assert_eq!(real_msrpm.is_intercepted(msr::VM_CR), (true, true));
        assert_eq!(real_msrpm.is_intercepted(msr::SYSCFG), (false, true));
        assert_eq!(real_msrpm.is_intercepted(msr::HWCR), (false, true));
        assert_eq!(real_msrpm.is_intercepted(0xC001_0016), (false, true)); // IORR_BASE0
        assert_eq!(real_msrpm.is_intercepted(0xC001_0058), (false, true)); // MMIO_CFG_BASE
        assert_eq!(real_msrpm.is_intercepted(0xC001_0112), (false, true)); // SMM_ADDR
        assert_eq!(real_msrpm.is_intercepted(msr::TOP_MEM), (false, true));
        assert_eq!(real_msrpm.is_intercepted(msr::IA32_TSC), (false, true));
        assert_eq!(real_msrpm.is_intercepted(0x0179), (false, false)); // MCG_CAP
        assert_eq!(real_msrpm.is_intercepted(0x0802), (false, false)); // x2APIC ID

        // NEW-12: VMCB Decode Assists accessor.
        let mut vmcb = Vmcb::zeroed();
        vmcb.bytes[vmcb_ctrl::NUM_GUEST_INSTR_BYTES] = 3;
        vmcb.bytes[vmcb_ctrl::GUEST_INSTR_BYTES..vmcb_ctrl::GUEST_INSTR_BYTES + 3]
            .copy_from_slice(&[0x41, 0x8B, 0x3B]);
        assert_eq!(vmcb.guest_instr_bytes(), &[0x41, 0x8B, 0x3B]);

        // Host-sensitive / SVM / AMD platform MSRs remain trapped (HV-09).
        assert_eq!(msrpm.is_intercepted(msr::EFER), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::VM_CR), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::VM_HSAVE_PA), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::SYSCFG), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::HWCR), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::TOP_MEM), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::TOP_MEM2), (true, true));
        assert_eq!(msrpm.is_intercepted(msr::IA32_APIC_BASE), (true, true));

        // HV-10: toggling EFER.LME while CR0.PG=1 must inject #GP(0).
        assert_eq!(
            emulate_msr_with_cr0(msr::EFER, true, 0x0801, 0x1D01, 1 << 31),
            MsrAction::InjectGp
        );
        // HV-09: unknown trapped MSRs default-deny with #GP(0).
        assert_eq!(
            emulate_msr_with_cr0(msr::SYSCFG, false, 0, 0x1D01, 0),
            MsrAction::InjectGp
        );
    }

    #[test]
    fn extended_cpu_state_alignment_and_feature_gates() {
        let st = ExtendedCpuState::zeroed();
        assert_eq!(st.xcr0, 1);
        assert_eq!(st.dr, [0; 4]);
        assert!(!st.use_xsave);
        assert_eq!(st.xsave_area.len(), XSAVE_AREA_BYTES);
        assert_eq!(core::mem::align_of::<ExtendedCpuState>(), 64);

        assert!(!supports_xsave(1 << 26)); // XSAVE without OSXSAVE
        assert!(!supports_xsave(1 << 27)); // OSXSAVE without XSAVE
        assert!(supports_xsave((1 << 26) | (1 << 27)));
        assert!(!supports_ibpb(0));
        assert!(supports_ibpb(1 << 12));
    }

    #[test]
    fn preemptive_intr_intercept_and_apic_timer_math() {
        let mut vmcb = Vmcb::zeroed();
        vmcb.enable_preemptive_intr_intercept();
        let misc1 = u32::from_le_bytes(
            vmcb.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4]
                .try_into()
                .unwrap(),
        );
        assert_ne!(misc1 & vmcb_ctrl::INTERCEPT_INTR, 0);
        assert_ne!(
            vmcb.read_u64(vmcb_ctrl::V_INTR_CTRL) & vmcb_ctrl::V_INTR_MASKING,
            0
        );

        // 100 MHz bus, divide-by-16, 50 ms tick => 312_500 ticks.
        assert_eq!(
            compute_apic_timer_initial_count(100_000_000, 16, 50),
            Some(312_500)
        );
        assert_eq!(compute_apic_timer_initial_count(0, 16, 50), None);
        assert_eq!(compute_apic_timer_initial_count(100_000_000, 0, 50), None);
        assert_eq!(compute_apic_timer_initial_count(100_000_000, 16, 0), None);
        assert_eq!(lapic_lvt_timer_periodic(0xEE), (1 << 17) | 0xEE);
        assert_eq!(lapic_divide_config(16), Some(0x03));
        assert_eq!(lapic_divide_config(3), None);
        assert_eq!(decode_apic_base_xapic_mmio(0xFEE0_0900), Some(0xFEE0_0000));
        assert_eq!(decode_apic_base_xapic_mmio(0xFEE0_0D00), None); // x2APIC bit 10 set
        assert_eq!(decode_apic_base_xapic_mmio(0xFEE0_0000), None); // disabled
    }

    #[test]
    fn real_os_platform_msr_writes_are_filtered_not_faulted() {
        let syscfg = 0x0074_0000u64; // MtrrFixDramEn | MtrrVarDramEn | Tom2En ...
        // Linux toggling MtrrFixDramModEn is applied, nothing else changes.
        assert_eq!(
            real_os_platform_msr_write(msr::SYSCFG, syscfg | (1 << 19), syscfg),
            PlatformMsrWrite::Write(syscfg | (1 << 19))
        );
        // Clearing MtrrTom2En (bit 21) or setting SMEE (bit 23) is dropped.
        assert_eq!(
            real_os_platform_msr_write(msr::SYSCFG, (syscfg & !(1 << 21)) | (1 << 23), syscfg),
            PlatformMsrWrite::Ignore
        );
        assert_eq!(
            real_os_platform_msr_write(msr::HWCR, 1 << 30, 0),
            PlatformMsrWrite::Write(1 << 30)
        );
        assert_eq!(
            real_os_platform_msr_write(msr::HWCR, 1, 0),
            PlatformMsrWrite::Ignore
        );
        for id in [
            msr::TOP_MEM,
            msr::TOP_MEM2,
            0xC001_0016,
            0xC001_0058,
            0xC001_0113,
            msr::IA32_TSC,
        ] {
            assert_eq!(
                real_os_platform_msr_write(id, 0x1234, 0),
                PlatformMsrWrite::Ignore
            );
        }
        assert_eq!(
            real_os_platform_msr_write(msr::LSTAR, 0, 0),
            PlatformMsrWrite::NotPlatform
        );
    }

    #[test]
    fn watchdog_nmi_source_and_perf_counter_math() {
        assert_eq!(
            select_watchdog_nmi_source(false, true),
            WatchdogNmiSource::PerfCounter
        );
        assert_eq!(
            select_watchdog_nmi_source(true, true),
            WatchdogNmiSource::LapicTimerNested
        );
        assert_eq!(
            select_watchdog_nmi_source(false, false),
            WatchdogNmiSource::None
        );

        let ctl = amd_perf_ctl_guest_cycles_nmi();
        assert_eq!(ctl & 0xFF, 0x76);
        assert_ne!(ctl & (1 << 20), 0, "INT must be set");
        assert_ne!(ctl & (1 << 22), 0, "EN must be set");
        assert_eq!((ctl >> 40) & 0b11, 0b01, "guest-only counting");

        let preload = perf_counter_preload(100_000_000);
        assert_eq!(preload + 100_000_000, 1 << 48);
        assert!(!perf_counter_overflowed(preload));
        // After `period` events the counter wraps to a small value.
        assert!(perf_counter_overflowed(
            (preload + 100_000_000) & ((1 << 48) - 1)
        ));
        assert!(perf_counter_overflowed(5));
        // Clamping keeps bit 47 set before overflow.
        assert!(!perf_counter_overflowed(perf_counter_preload(u64::MAX)));
        assert!(!perf_counter_overflowed(perf_counter_preload(0)));

        // LVTPC uses the architectural NMI delivery mode.
        assert_eq!(LAPIC_LVT_DM_NMI, 0x400);

        let mut vmcb = Vmcb::zeroed();
        vmcb.inject_nmi();
        assert_eq!(vmcb.read_u64(vmcb_ctrl::EVENTINJ), 0x8000_0202);
    }
}
