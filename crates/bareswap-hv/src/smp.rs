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
}
