// SPDX-License-Identifier: MIT OR Apache-2.0

//! Multi-core SMP AP guest virtualization coordinator (HV-04).
//!
//! Pure `no_std` state machine tracking all logical CPUs (up to
//! [`MAX_SMP_CPUS`] = 32, covering 16-thread Ryzen 7 7700X and 32-thread
//! Ryzen 9 systems) across:
//!
//! * Early UEFI AP SVM bring-up verification (`all_cpus_svm_enabled`).
//! * Guest `INIT` / `SIPI` (Startup IPI) AP boot interception so every AP
//!   starts inside its own AMD-V VMCB with the active OS slot's NPT.
//! * Synchronized freeze/resume across OS hot-swaps.
//! * Cross-CPU NPT TLB shootdown signaling.

use bareswap_protocol::SLOT_NONE;

/// Maximum logical CPUs supported by the SMP coordinator.
pub const MAX_SMP_CPUS: usize = 32;

/// Execution state of a single logical CPU's virtualized guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuSlotState {
    /// AP is halted in Wait-for-SIPI state (awaiting guest `SIPI` vector).
    WaitForSipi,
    /// CPU is actively executing guest code for `slot`.
    Running {
        /// Active OS slot ID (`>= 1`).
        slot: u32,
        /// Initial startup linear RIP (`(sipi_vector as u64) << 12` for APs, or boot RIP for BSP).
        start_rip: u64,
    },
    /// CPU guest state is saved in its per-slot VMCB while another OS runs.
    Frozen {
        /// Frozen OS slot ID (`>= 1`).
        slot: u32,
        /// Saved startup RIP metadata.
        start_rip: u64,
    },
}

/// Per-CPU virtualization record managed by [`SmpCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuRecord {
    /// Local APIC ID reported by firmware / CPUID.
    pub apic_id: u32,
    /// `true` once `EFER.SVME` and `MSR_VM_HSAVE_PA` are configured on this CPU.
    pub svm_enabled: bool,
    /// Current guest execution state.
    pub state: CpuSlotState,
    /// `true` when this CPU must set `TLB_FLUSH_ALL` on its next `VMRUN`.
    pub tlb_flush_pending: bool,
}

impl CpuRecord {
    const fn new(apic_id: u32) -> Self {
        Self {
            apic_id,
            svm_enabled: false,
            state: CpuSlotState::WaitForSipi,
            tlb_flush_pending: false,
        }
    }
}

/// Errors returned by [`SmpCoordinator`] transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpError {
    /// Logical CPU index is out of bounds (`>= cpu_count`).
    InvalidCpuIndex,
    /// Operation is only valid on Application Processors (`cpu_idx >= 1`).
    CannotTargetBsp,
    /// Target CPU does not have AMD-V (`EFER.SVME`) enabled (HV-04).
    SvmNotEnabled,
    /// AP is not in [`CpuSlotState::WaitForSipi`] when receiving a `SIPI`.
    NotWaitingForSipi,
    /// Slot ID must be non-zero (`!= SLOT_NONE`).
    InvalidSlot,
}

/// Pure multi-core SMP guest coordinator (zero heap allocation, `no_std`).
#[derive(Debug, Clone)]
pub struct SmpCoordinator {
    cpu_count: usize,
    cpus: [CpuRecord; MAX_SMP_CPUS],
}

impl SmpCoordinator {
    /// Create a coordinator for `total_cpus` logical processors (clamped to `1..=MAX_SMP_CPUS`).
    ///
    /// CPU 0 is the Bootstrap Processor (BSP); CPUs `1..total_cpus` are APs.
    #[must_use]
    pub fn new(total_cpus: usize) -> Self {
        let cpu_count = total_cpus.clamp(1, MAX_SMP_CPUS);
        let mut cpus = [CpuRecord::new(0); MAX_SMP_CPUS];
        for (idx, rec) in cpus.iter_mut().enumerate().take(cpu_count) {
            rec.apic_id = idx as u32;
        }
        Self { cpu_count, cpus }
    }

    /// Number of logical CPUs managed by this coordinator.
    #[must_use]
    pub const fn cpu_count(&self) -> usize {
        self.cpu_count
    }

    /// Inspect a CPU record by logical index.
    #[must_use]
    pub fn cpu(&self, cpu_idx: usize) -> Option<&CpuRecord> {
        if cpu_idx < self.cpu_count {
            Some(&self.cpus[cpu_idx])
        } else {
            None
        }
    }

    /// Record that `cpu_idx` has successfully enabled AMD-V (`EFER.SVME` + HSAVE).
    pub fn mark_svm_enabled(&mut self, cpu_idx: usize) -> Result<(), SmpError> {
        if cpu_idx >= self.cpu_count {
            return Err(SmpError::InvalidCpuIndex);
        }
        self.cpus[cpu_idx].svm_enabled = true;
        Ok(())
    }

    /// Returns `true` if every logical CPU (`0..cpu_count`) has AMD-V enabled (HV-04 gate).
    #[must_use]
    pub fn all_cpus_svm_enabled(&self) -> bool {
        self.cpus[..self.cpu_count].iter().all(|c| c.svm_enabled)
    }

    /// Start the BSP (CPU 0) in `slot` at `boot_rip`.
    pub fn start_bsp(&mut self, slot: u32, boot_rip: u64) -> Result<(), SmpError> {
        if slot == SLOT_NONE {
            return Err(SmpError::InvalidSlot);
        }
        if !self.cpus[0].svm_enabled {
            return Err(SmpError::SvmNotEnabled);
        }
        self.cpus[0].state = CpuSlotState::Running {
            slot,
            start_rip: boot_rip,
        };
        self.cpus[0].tlb_flush_pending = true;
        Ok(())
    }

    /// Handle an intercepted guest `INIT` IPI targeted at AP `cpu_idx`.
    ///
    /// Transitions the AP into [`CpuSlotState::WaitForSipi`] so the subsequent
    /// `SIPI` launches it inside its virtualized VMCB rather than bare metal.
    pub fn handle_init_ipi(&mut self, cpu_idx: usize) -> Result<(), SmpError> {
        if cpu_idx >= self.cpu_count {
            return Err(SmpError::InvalidCpuIndex);
        }
        if cpu_idx == 0 {
            return Err(SmpError::CannotTargetBsp);
        }
        if !self.cpus[cpu_idx].svm_enabled {
            return Err(SmpError::SvmNotEnabled);
        }
        self.cpus[cpu_idx].state = CpuSlotState::WaitForSipi;
        self.cpus[cpu_idx].tlb_flush_pending = true;
        Ok(())
    }

    /// Handle an intercepted guest `SIPI` (Startup IPI) with real-mode page
    /// `vector` (`0x00..=0xFF`) targeted at AP `cpu_idx`.
    ///
    /// Returns the computed linear startup RIP `(vector as u64) << 12`.
    pub fn handle_sipi(
        &mut self,
        cpu_idx: usize,
        vector: u8,
        active_slot: u32,
    ) -> Result<u64, SmpError> {
        if active_slot == SLOT_NONE {
            return Err(SmpError::InvalidSlot);
        }
        if cpu_idx >= self.cpu_count {
            return Err(SmpError::InvalidCpuIndex);
        }
        if cpu_idx == 0 {
            return Err(SmpError::CannotTargetBsp);
        }
        if !self.cpus[cpu_idx].svm_enabled {
            return Err(SmpError::SvmNotEnabled);
        }
        if self.cpus[cpu_idx].state != CpuSlotState::WaitForSipi {
            return Err(SmpError::NotWaitingForSipi);
        }
        let start_rip = (u64::from(vector)) << 12;
        self.cpus[cpu_idx].state = CpuSlotState::Running {
            slot: active_slot,
            start_rip,
        };
        self.cpus[cpu_idx].tlb_flush_pending = true;
        Ok(start_rip)
    }

    /// Freeze all CPUs currently running `active_slot` prior to an OS hot-swap.
    ///
    /// Returns the number of CPUs transitioned from `Running` to `Frozen`.
    pub fn freeze_all_for_swap(&mut self, active_slot: u32) -> usize {
        let mut frozen = 0usize;
        for rec in &mut self.cpus[..self.cpu_count] {
            if let CpuSlotState::Running { slot, start_rip } = rec.state
                && slot == active_slot
            {
                rec.state = CpuSlotState::Frozen { slot, start_rip };
                frozen += 1;
            }
        }
        frozen
    }

    /// Resume all CPUs that were frozen for `target_slot`, arming a TLB flush
    /// on each resumed CPU.
    ///
    /// Returns the number of CPUs resumed.
    pub fn resume_all_for_slot(&mut self, target_slot: u32) -> usize {
        let mut resumed = 0usize;
        for rec in &mut self.cpus[..self.cpu_count] {
            if let CpuSlotState::Frozen { slot, start_rip } = rec.state
                && slot == target_slot
            {
                rec.state = CpuSlotState::Running { slot, start_rip };
                rec.tlb_flush_pending = true;
                resumed += 1;
            }
        }
        resumed
    }

    /// Request an NPT TLB flush on every logical CPU (TLB shootdown).
    pub fn request_tlb_flush_all(&mut self) {
        for rec in &mut self.cpus[..self.cpu_count] {
            rec.tlb_flush_pending = true;
        }
    }

    /// Consume and return whether `cpu_idx` has a pending TLB flush.
    pub fn consume_tlb_flush(&mut self, cpu_idx: usize) -> bool {
        if cpu_idx >= self.cpu_count {
            return false;
        }
        let pending = self.cpus[cpu_idx].tlb_flush_pending;
        self.cpus[cpu_idx].tlb_flush_pending = false;
        pending
    }
}

/// Decoded Local APIC Interrupt Command Register (`ICR_LOW` / `ICR_HIGH`)
/// delivery event for SMP AP bring-up interception (HV-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpiEvent {
    /// `INIT` IPI (`delivery_mode = 0b101`, level assert) targeting `dest_apic_id`.
    Init {
        /// Destination Local APIC ID.
        dest_apic_id: u8,
    },
    /// `SIPI` (`delivery_mode = 0b110`) targeting `dest_apic_id` at real-mode
    /// startup page `vector_page` (`RIP = 0`, `CS = vector_page << 8`).
    Startup {
        /// Destination Local APIC ID.
        dest_apic_id: u8,
        /// Real-mode 4 KiB startup page number (`0x00..=0xFF`).
        vector_page: u8,
    },
    /// Fixed vector IPI (`delivery_mode = 0b000`).
    Fixed {
        /// Destination Local APIC ID.
        dest_apic_id: u8,
        /// Interrupt vector (`0x00..=0xFF`).
        vector: u8,
    },
}

/// Decode an xAPIC `ICR_LOW` (`0x300`) + `ICR_HIGH` (`0x310`) register pair
/// into an [`IpiEvent`] (HV-04).
#[must_use]
pub const fn decode_lapic_icr(icr_low: u32, icr_high: u32) -> Option<IpiEvent> {
    let dest_apic_id = (icr_high >> 24) as u8;
    let delivery_mode = (icr_low >> 8) & 0x7;
    let vector = (icr_low & 0xFF) as u8;
    match delivery_mode {
        0b000 => Some(IpiEvent::Fixed {
            dest_apic_id,
            vector,
        }),
        // INIT assert (bit 14 = Level Assert; ignore de-assert)
        0b101 if (icr_low & (1 << 14)) != 0 => Some(IpiEvent::Init { dest_apic_id }),
        0b110 => Some(IpiEvent::Startup {
            dest_apic_id,
            vector_page: vector,
        }),
        _ => None,
    }
}

/// Initialize an Application Processor's [`Vmcb`](crate::svm::Vmcb) in 16-bit
/// real mode at the intercepted `SIPI` vector page (`CS.sel = vector << 8`,
/// `CS.base = vector << 12`, `RIP = 0`, `N_CR3 = npt_cr3`, HV-04).
pub fn init_ap_real_mode_vmcb(
    vmcb: &mut crate::svm::Vmcb,
    sipi_vector_page: u8,
    npt_cr3: u64,
    asid: u32,
    iopm_pa: u64,
    msrpm_pa: u64,
) {
    use crate::svm::{VMCB_STATE_SAVE_OFFSET, msr, vmcb_ctrl, vmcb_state};

    *vmcb = crate::svm::Vmcb::zeroed();
    vmcb.set_guest_asid(asid);
    vmcb.enable_npt(npt_cr3);
    vmcb.enable_iopm(iopm_pa);
    vmcb.enable_msrpm(msrpm_pa);
    vmcb.enable_preemptive_intr_intercept();

    // Standard intercepts (CPUID, HLT, IOIO, MSR, SHUTDOWN, VMMCALL, nested SVM)
    vmcb.write_u32(
        vmcb_ctrl::INTERCEPT_MISC1,
        vmcb_ctrl::INTERCEPT_INTR
            | vmcb_ctrl::INTERCEPT_CPUID
            | vmcb_ctrl::INTERCEPT_HLT
            | vmcb_ctrl::INTERCEPT_IOIO
            | vmcb_ctrl::INTERCEPT_MSR
            | vmcb_ctrl::INTERCEPT_SHUTDOWN,
    );
    vmcb.write_u32(
        vmcb_ctrl::INTERCEPT_MISC2,
        vmcb_ctrl::INTERCEPT_VMRUN
            | vmcb_ctrl::INTERCEPT_VMMCALL
            | vmcb_ctrl::INTERCEPT_VMLOAD
            | vmcb_ctrl::INTERCEPT_VMSAVE
            | vmcb_ctrl::INTERCEPT_STGI
            | vmcb_ctrl::INTERCEPT_CLGI
            | vmcb_ctrl::INTERCEPT_SKINIT
            | vmcb_ctrl::INTERCEPT_INVLPGA,
    );

    // Real-mode architectural state at SIPI startup vector (AMD APM Vol. 2 §14.1.3)
    let cs_sel = u16::from(sipi_vector_page) << 8;
    let cs_base = u64::from(sipi_vector_page) << 12;
    vmcb.write_segment(vmcb_state::CS_SEL, cs_sel, 0x009B, 0xFFFF, cs_base);
    vmcb.write_segment(vmcb_state::DS_SEL, 0, 0x0093, 0xFFFF, 0);
    vmcb.write_segment(vmcb_state::ES_SEL, 0, 0x0093, 0xFFFF, 0);
    vmcb.write_segment(vmcb_state::SS_SEL, 0, 0x0093, 0xFFFF, 0);
    vmcb.write_segment(vmcb_state::GDTR, 0, 0, 0xFFFF, 0);
    vmcb.write_segment(vmcb_state::IDTR, 0, 0, 0xFFFF, 0);

    vmcb.write_u64(
        (VMCB_STATE_SAVE_OFFSET + vmcb_state::CR0) as usize,
        0x6000_0010,
    ); // CD | NW | ET
    vmcb.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::CR4) as usize, 0);
    vmcb.set_efer(msr::EFER_SVME);
    vmcb.write_u64(
        (VMCB_STATE_SAVE_OFFSET + vmcb_state::RFLAGS) as usize,
        0x0002,
    );
    vmcb.set_rip(0);
    vmcb.write_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RSP) as usize, 0);
    vmcb.write_u64(
        (VMCB_STATE_SAVE_OFFSET + vmcb_state::DR6) as usize,
        0xFFFF_0FF0,
    );
    vmcb.write_u64(
        (VMCB_STATE_SAVE_OFFSET + vmcb_state::DR7) as usize,
        0x0000_0400,
    );
    vmcb.write_u64(
        (VMCB_STATE_SAVE_OFFSET + vmcb_state::G_PAT) as usize,
        0x0007_0406_0007_0406,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ryzen_16_thread_full_lifecycle_init_sipi_freeze_resume() {
        let mut smp = SmpCoordinator::new(16);
        assert_eq!(smp.cpu_count(), 16);
        assert!(!smp.all_cpus_svm_enabled());

        // Cannot start BSP or APs before SVM is enabled (HV-04).
        assert_eq!(smp.start_bsp(1, 0x10_0000), Err(SmpError::SvmNotEnabled));
        assert_eq!(
            smp.start_bsp(SLOT_NONE, 0x10_0000),
            Err(SmpError::InvalidSlot)
        );
        assert_eq!(smp.handle_init_ipi(1), Err(SmpError::SvmNotEnabled));

        for cpu in 0..16 {
            smp.mark_svm_enabled(cpu).unwrap();
        }
        assert!(smp.all_cpus_svm_enabled());

        // BSP boots Slot 1, then wakes all 15 APs via INIT + SIPI (vector 0x08 -> 0x8000).
        smp.start_bsp(1, 0x10_0000).unwrap();
        for ap in 1..16 {
            smp.handle_init_ipi(ap).unwrap();
            let rip = smp.handle_sipi(ap, 0x08, 1).unwrap();
            assert_eq!(rip, 0x8000);
            assert!(smp.consume_tlb_flush(ap));
            assert!(!smp.consume_tlb_flush(ap));
        }

        // Duplicate SIPI while already running is rejected.
        assert_eq!(
            smp.handle_sipi(1, 0x08, 1),
            Err(SmpError::NotWaitingForSipi)
        );
        // BSP cannot receive INIT/SIPI.
        assert_eq!(smp.handle_init_ipi(0), Err(SmpError::CannotTargetBsp));

        // Hot-swap away from Slot 1 freezes all 16 logical CPUs.
        assert_eq!(smp.freeze_all_for_swap(1), 16);
        assert_eq!(smp.freeze_all_for_swap(2), 0);

        // Hot-swap back resumes all 16 logical CPUs with TLB shootdown armed.
        assert_eq!(smp.resume_all_for_slot(1), 16);
        for cpu in 0..16 {
            assert!(smp.consume_tlb_flush(cpu));
        }
    }

    #[test]
    fn decodes_lapic_icr_and_builds_real_mode_ap_vmcb() {
        // INIT assert to APIC ID 3
        assert_eq!(
            decode_lapic_icr(0x0000_4500, 3 << 24),
            Some(IpiEvent::Init { dest_apic_id: 3 })
        );
        // INIT de-assert ignored
        assert_eq!(decode_lapic_icr(0x0000_0500, 3 << 24), None);
        // SIPI vector 0x08 to APIC ID 3
        assert_eq!(
            decode_lapic_icr(0x0000_4608, 3 << 24),
            Some(IpiEvent::Startup {
                dest_apic_id: 3,
                vector_page: 0x08,
            })
        );

        let mut vmcb = crate::svm::Vmcb::zeroed();
        init_ap_real_mode_vmcb(&mut vmcb, 0x08, 0x2000_0000, 1, 0x3000_0000, 0x3000_3000);
        assert_eq!(vmcb.rip(), 0);
        let cs_off = (crate::svm::VMCB_STATE_SAVE_OFFSET + crate::svm::vmcb_state::CS_SEL) as usize;
        assert_eq!(
            u16::from_le_bytes(vmcb.bytes[cs_off..cs_off + 2].try_into().unwrap()),
            0x0800
        );
        assert_eq!(vmcb.read_u64(cs_off + 8), 0x8000);
        assert_eq!(vmcb.efer(), crate::svm::msr::EFER_SVME);
    }
}
