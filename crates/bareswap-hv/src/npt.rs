// SPDX-License-Identifier: MIT OR Apache-2.0

//! Nested page tables (AMD NPT).
//!
//! The hypervisor builds one NPT per guest slot so that each OS sees only
//! its own RAM slice (plus whatever MMIO the PCIe filter allows). Guest
//! page tables stay untouched; NPT faults are routed back to the hypervisor.
//!
//! Stage 1: layout constants and the page-walk skeleton. Stage 2: real
//! table construction + `VMRUN` with `INTERCEPT_CR_READS`/NPT enabled.

/// Page size used for NPT mappings (4 KiB).
pub const PAGE_SIZE: u64 = 4096;
/// NPT page-table level count on AMD (4 levels for 48-bit VA).
pub const NPT_LEVELS: u32 = 4;

/// NPT page-table entry bits (AMD APM Vol. 2, Ch. 15).
///
/// NOTE: AMD NPT treats all guest physical accesses as user-mode accesses, so
/// [`USER`](Self::USER) must be set on every level of the nested page table
/// for a guest mapping to be accessible (otherwise an immediate `#NPF` fires).
pub mod npt_pte {
    /// Present.
    pub const VALID: u64 = 1 << 0;
    /// Writable.
    pub const WRITABLE: u64 = 1 << 1;
    /// User-accessible (must be set on all NPT levels for guest access).
    pub const USER: u64 = 1 << 2;
    /// Write-through.
    pub const WRITE_THROUGH: u64 = 1 << 3;
    /// Cache disable (for uncached MMIO regions).
    pub const CACHE_DISABLE: u64 = 1 << 4;
    /// Accessed (set by hardware on read/write).
    pub const ACCESSED: u64 = 1 << 5;
    /// Dirty (set by hardware on write).
    pub const DIRTY: u64 = 1 << 6;
    /// Page size (1 = 2 MiB PDE or 1 GiB PDPE leaf page).
    pub const PAGE_SIZE_BIT: u64 = 1 << 7;
    /// No-execute.
    pub const NO_EXECUTE: u64 = 1 << 63;
    /// Physical address mask for a 4 KiB page (bits 51..12 used by NPT).
    pub const PA_MASK: u64 = 0x000F_FFFF_FFFF_F000;
}

/// An NPT root pointer (physical address of the top-level table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NptRoot {
    /// Physical address of the level-4 table.
    pub phys: u64,
}

impl NptRoot {
    /// Wrap a physical address.
    #[must_use]
    pub const fn new(phys: u64) -> Self {
        Self { phys }
    }
}

/// Map one guest physical page into a slot's NPT.
///
/// TODO(stage-2): implement real table walks, allocate intermediate tables
/// from hypervisor-reserved memory, and wire `invlpga`/`vmload` flushing.
///
/// # Errors
/// Returns [`MapError::NotImplemented`] until stage 2 lands.
pub fn map_page(_root: &mut NptRoot, _guest_pa: u64, _host_pa: u64) -> Result<(), MapError> {
    Err(MapError::NotImplemented)
}

/// Unmap one guest physical page (zero the entry, flush TLB).
///
/// TODO(stage-2): implement with `invlpga`.
///
/// # Errors
/// Returns [`MapError::NotImplemented`] until stage 2 lands.
pub fn unmap_page(_root: &mut NptRoot, _guest_pa: u64) -> Result<(), MapError> {
    Err(MapError::NotImplemented)
}

/// Errors from NPT operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// Operation not implemented yet (stage-2).
    NotImplemented,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_page_is_not_implemented_yet() {
        let mut root = NptRoot::new(0x1000);
        assert_eq!(
            map_page(&mut root, 0, 0x1000),
            Err(MapError::NotImplemented)
        );
        assert_eq!(unmap_page(&mut root, 0), Err(MapError::NotImplemented));
    }

    #[test]
    fn constants_match_amd_layout() {
        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(NPT_LEVELS, 4);
        assert_eq!(npt_pte::VALID, 1);
        assert_eq!(npt_pte::NO_EXECUTE, 1 << 63);
    }
}
