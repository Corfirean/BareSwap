// SPDX-License-Identifier: MIT OR Apache-2.0

//! AMD-Vi (IOMMU) ACPI `IVRS` parser and Device Table Entry (DTE) builder.
//!
//! Addresses audit finding **HV-05** (DMA isolation foundation):
//!
//! 1. Parses the firmware ACPI `IVRS` (I/O Virtualization Reporting Structure)
//!    table to discover all AMD-Vi IOMMU hardware units and their physical MMIO
//!    register bases.
//! 2. Exposes those MMIO windows so the hypervisor can add them to
//!    [`crate::npt::ProtectedRanges`], preventing any guest OS from tampering
//!    with IOMMU translation tables or disabling DMA remapping.
//! 3. Builds 256-bit AMD-Vi Device Table Entries ([`Dte`]) pointing directly at
//!    each OS slot's 4-level NPT PML4 root (or blocking DMA for unassigned
//!    devices).
//!
//! References:
//! * AMD I/O Virtualization Technology (IOMMU) Specification, Rev. 3.07,
//!   §2.2.2 (Device Table Entry Format) and §5.2 (IVRS Table).

use crate::acpi::verify_checksum;
use crate::npt::{LARGE_PAGE_SIZE, MapError, NptPool, NptRoot, PAGE_SIZE};

/// Maximum number of distinct AMD-Vi IOMMU units tracked from ACPI `IVRS`.
pub const MAX_IOMMU_UNITS: usize = 8;

/// Conservative MMIO register window size per AMD-Vi IOMMU unit (512 KiB).
///
/// AMD-Vi exposes a 16 KiB or 512 KiB MMIO aperture depending on the generation
/// (Zen 4 / AM5 uses up to 512 KiB). Protecting 512 KiB in NPT covers all
/// control, command buffer, event log, and PPR registers.
pub const IOMMU_MMIO_WINDOW_BYTES: u64 = 512 * 1024;

/// IVHD entry type: legacy 24-byte header.
pub const IVHD_TYPE_10: u8 = 0x10;
/// IVHD entry type: extended 40-byte header (PCIe / EFR).
pub const IVHD_TYPE_11: u8 = 0x11;
/// IVHD entry type: ACPI HID 40-byte header.
pub const IVHD_TYPE_40: u8 = 0x40;

/// One AMD-Vi IOMMU hardware unit discovered from ACPI `IVRS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IommuUnit {
    /// Physical base address of the IOMMU MMIO register aperture.
    pub mmio_base: u64,
    /// PCI segment group number.
    pub pci_segment: u16,
    /// PCI DeviceID (Bus/Dev/Func packed as `(bus << 8) | (dev << 3) | func`).
    pub device_id: u16,
    /// Offset of the IOMMU capability block in PCI config space.
    pub cap_offset: u16,
    /// IVHD block type (`0x10`, `0x11`, or `0x40`).
    pub ivhd_type: u8,
}

/// Parsed ACPI `IVRS` table summary (zero-allocation, `no_std`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvrsInfo {
    /// `IVinfo` field from IVRS header (bytes `36..40`).
    pub iv_info: u32,
    /// Number of unique IOMMU units populated in `units`.
    pub count: usize,
    /// Discovered IOMMU units (deduplicated by `mmio_base`).
    pub units: [IommuUnit; MAX_IOMMU_UNITS],
}

impl IvrsInfo {
    /// Active slice of discovered IOMMU units.
    #[must_use]
    pub fn units(&self) -> &[IommuUnit] {
        &self.units[..self.count]
    }
}

/// Errors returned by [`parse_ivrs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IvrsError {
    /// Table is shorter than the 48-byte `IVRS` header.
    TooShort,
    /// Signature is not `"IVRS"`.
    BadSignature,
    /// ACPI header `Length` exceeds the supplied byte slice or is `< 48`.
    BadLength,
    /// ACPI byte checksum failed.
    BadChecksum,
}

/// Parse an ACPI `IVRS` table from raw bytes.
///
/// Extracts all IVHD (`0x10`, `0x11`, `0x40`) IOMMU units and deduplicates
/// entries that report the same `mmio_base` (common when firmware emits both
/// legacy `0x10` and extended `0x11`/`0x40` IVHD blocks for one IOMMU).
pub fn parse_ivrs(bytes: &[u8]) -> Result<IvrsInfo, IvrsError> {
    if bytes.len() < 48 {
        return Err(IvrsError::TooShort);
    }
    if &bytes[0..4] != b"IVRS" {
        return Err(IvrsError::BadSignature);
    }
    let table_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if table_len < 48 || table_len > bytes.len() {
        return Err(IvrsError::BadLength);
    }
    let table = &bytes[..table_len];
    if !verify_checksum(table) {
        return Err(IvrsError::BadChecksum);
    }

    let iv_info = u32::from_le_bytes([table[36], table[37], table[38], table[39]]);
    let mut units = [IommuUnit::default(); MAX_IOMMU_UNITS];
    let mut count = 0usize;

    let mut off = 48usize;
    while off + 4 <= table.len() {
        let entry_type = table[off];
        let entry_len = u16::from_le_bytes([table[off + 2], table[off + 3]]) as usize;
        if entry_len < 4 || off + entry_len > table.len() {
            break;
        }

        let min_ivhd_len = match entry_type {
            IVHD_TYPE_10 => Some(24usize),
            IVHD_TYPE_11 | IVHD_TYPE_40 => Some(40usize),
            _ => None,
        };

        if let Some(min_len) = min_ivhd_len
            && entry_len >= min_len
        {
            let device_id = u16::from_le_bytes([table[off + 4], table[off + 5]]);
            let cap_offset = u16::from_le_bytes([table[off + 6], table[off + 7]]);
            let mmio_base = u64::from_le_bytes([
                table[off + 8],
                table[off + 9],
                table[off + 10],
                table[off + 11],
                table[off + 12],
                table[off + 13],
                table[off + 14],
                table[off + 15],
            ]);
            let pci_segment = u16::from_le_bytes([table[off + 16], table[off + 17]]);

            if mmio_base != 0 {
                // Deduplicate by MMIO base; prefer extended IVHD types (0x11/0x40) over 0x10.
                let mut existing = None;
                for (idx, u) in units[..count].iter().enumerate() {
                    if u.mmio_base == mmio_base {
                        existing = Some(idx);
                        break;
                    }
                }
                let unit = IommuUnit {
                    mmio_base,
                    pci_segment,
                    device_id,
                    cap_offset,
                    ivhd_type: entry_type,
                };
                if let Some(idx) = existing {
                    if entry_type > units[idx].ivhd_type {
                        units[idx] = unit;
                    }
                } else if count < MAX_IOMMU_UNITS {
                    units[count] = unit;
                    count += 1;
                }
            }
        }

        off += entry_len;
    }

    Ok(IvrsInfo {
        iv_info,
        count,
        units,
    })
}

/// 256-bit (32-byte) AMD-Vi Device Table Entry (`DTE`, AMD IOMMU Spec §2.2.2).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dte(pub [u64; 4]);

const _: () = assert!(core::mem::size_of::<Dte>() == 32);
const _: () = assert!(core::mem::align_of::<Dte>() == 32);

/// DTE Qword 0 bit flags.
pub mod dte_bits {
    /// Bit 0: Device Table Entry Valid (`V`).
    pub const VALID: u64 = 1 << 0;
    /// Bit 1: Translation Information Valid (`TV`).
    pub const TRANSLATION_VALID: u64 = 1 << 1;
    /// Bits 11:9: Paging Mode = 4-level page table (matches x86-64 NPT PML4).
    pub const MODE_4_LEVEL: u64 = 4 << 9;
    /// Bits 51:12: 4 KiB-aligned Page Table Root Pointer mask.
    pub const ROOT_PTR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    /// Bit 61: I/O Read Permission (`IR`).
    pub const IO_READ: u64 = 1 << 61;
    /// Bit 62: I/O Write Permission (`IW`).
    pub const IO_WRITE: u64 = 1 << 62;
}

impl Dte {
    /// Zeroed (invalid) DTE.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self([0; 4])
    }

    /// Build a 4-level translating DTE bound to an OS slot's NPT PML4 root
    /// (`npt_root_pa`) and non-zero `domain_id`.
    ///
    /// Returns `None` if `npt_root_pa` is zero, not 4 KiB-aligned, exceeds
    /// 52-bit physical address space, or `domain_id == 0`.
    #[must_use]
    pub const fn for_slot_npt(npt_root_pa: u64, domain_id: u16) -> Option<Self> {
        if npt_root_pa == 0
            || (npt_root_pa & 0xFFF) != 0
            || (npt_root_pa & !dte_bits::ROOT_PTR_MASK) != 0
            || domain_id == 0
        {
            return None;
        }
        let qw0 = dte_bits::VALID
            | dte_bits::TRANSLATION_VALID
            | dte_bits::MODE_4_LEVEL
            | (npt_root_pa & dte_bits::ROOT_PTR_MASK)
            | dte_bits::IO_READ
            | dte_bits::IO_WRITE;
        let qw1 = domain_id as u64;
        Some(Self([qw0, qw1, 0, 0]))
    }

    /// Build a DMA-blocking DTE (`V=1, TV=1, Mode=0, IR=0, IW=0`) for devices
    /// that must not perform any DMA while assigned to a hidden slot.
    #[must_use]
    pub const fn blocked(domain_id: u16) -> Self {
        let qw0 = dte_bits::VALID | dte_bits::TRANSLATION_VALID;
        let qw1 = domain_id as u64;
        Self([qw0, qw1, 0, 0])
    }

    /// Extract the 4 KiB-aligned page table root pointer from Qword 0.
    #[must_use]
    pub const fn root_ptr(&self) -> u64 {
        self.0[0] & dte_bits::ROOT_PTR_MASK
    }

    /// Extract the 16-bit `DomainID` from Qword 1.
    #[must_use]
    pub const fn domain_id(&self) -> u16 {
        (self.0[1] & 0xFFFF) as u16
    }

    /// Returns `true` if `V`, `TV`, `IR`, and `IW` are all set.
    #[must_use]
    pub const fn allows_dma(&self) -> bool {
        let mask =
            dte_bits::VALID | dte_bits::TRANSLATION_VALID | dte_bits::IO_READ | dte_bits::IO_WRITE;
        (self.0[0] & mask) == mask
    }
}

/// AMD-Vi I/O Page Table Entry (`IO_PTE`) bit definitions (AMD IOMMU Spec §2.2.3, NEW-07).
///
/// Unlike x86 NPT entries, AMD-Vi I/O page tables require `Next Level` in bits
/// `11:9` (`3` in PML4E, `2` in PDPTE, `1` in PDE -> PT, `0` for leaf page)
/// plus `IR` (bit 61) and `IW` (bit 62) on every directory and leaf entry.
pub mod io_pte {
    /// Bit 0: Present (`PR`).
    pub const PRESENT: u64 = 1 << 0;
    /// Shift for the 3-bit `Next Level` field (bits `11:9`).
    pub const NEXT_LEVEL_SHIFT: u32 = 9;
    /// Mask for the 3-bit `Next Level` field.
    pub const NEXT_LEVEL_MASK: u64 = 0x7 << 9;
    /// Physical address mask (bits `51:12`).
    pub const PA_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    /// Bit 61: I/O Read Permission (`IR`).
    pub const IO_READ: u64 = 1 << 61;
    /// Bit 62: I/O Write Permission (`IW`).
    pub const IO_WRITE: u64 = 1 << 62;
    /// Common flags for readable/writable AMD-Vi entries (`PR | IR | IW`).
    pub const RW_FLAGS: u64 = PRESENT | IO_READ | IO_WRITE;
}

/// AMD-Vi IOMMU MMIO register offsets (AMD IOMMU Spec §3.3).
pub mod iommu_mmio {
    /// Device Table Base Address Register (`u64`).
    pub const DEVTAB_BASE: usize = 0x0000;
    /// Command Buffer Base Address Register (`u64`).
    pub const CMDBUF_BASE: usize = 0x0008;
    /// Event Log Base Address Register (`u64`).
    pub const EVTBUF_BASE: usize = 0x0010;
    /// IOMMU Control Register (`u64`).
    pub const CONTROL: usize = 0x0018;
    /// Command Buffer Head Pointer Register (`u64`, bits `18:4`).
    pub const CMD_BUF_HEAD: usize = 0x2000;
    /// Command Buffer Tail Pointer Register (`u64`, bits `18:4`).
    pub const CMD_BUF_TAIL: usize = 0x2008;
    /// Event Log Head Pointer Register (`u64`, bits `18:4`).
    pub const EVT_LOG_HEAD: usize = 0x2010;
    /// Event Log Tail Pointer Register (`u64`, bits `18:4`).
    pub const EVT_LOG_TAIL: usize = 0x2018;
    /// IOMMU Status Register (`u64`).
    pub const STATUS: usize = 0x2020;
    /// `CONTROL` bit 0: `IommuEn`.
    pub const CTRL_IOMMU_EN: u64 = 1 << 0;
    /// `CONTROL` bit 2: `EvtLogEn`.
    pub const CTRL_EVT_LOG_EN: u64 = 1 << 2;
    /// `CONTROL` bit 12: `CmdBufEn`.
    pub const CTRL_CMD_BUF_EN: u64 = 1 << 12;
}

/// Encode an AMD-Vi Command Buffer or Event Log Base Address register
/// (`CMDBUF_BASE` / `EVTBUF_BASE`, AMD IOMMU Spec §3.3.2–3.3.3).
///
/// `len_log2` must be in `8..=15` (`256..=32768` 16-byte entries, i.e.,
/// `4 KiB..=512 KiB` ring buffer).
#[must_use]
pub const fn encode_ring_base(phys_pa: u64, len_log2: u8) -> Option<u64> {
    if phys_pa == 0
        || (phys_pa & 0xFFF) != 0
        || (phys_pa & !dte_bits::ROOT_PTR_MASK) != 0
        || len_log2 < 8
        || len_log2 > 15
    {
        return None;
    }
    Some((phys_pa & dte_bits::ROOT_PTR_MASK) | ((len_log2 as u64) << 56))
}

/// Build a 16-byte AMD-Vi `INVALIDATE_DEVTAB_ENTRY` command (opcode `0x02`,
/// AMD IOMMU Spec §3.7.2) for PCIe `DeviceID` (`(bus << 8) | (dev << 3) | fn`).
#[must_use]
pub const fn build_invalidate_devtab_entry_cmd(dev_id: u16) -> [u64; 2] {
    let qw0 = (dev_id as u64) | (0x02u64 << 60);
    [qw0, 0]
}

/// Build a 16-byte AMD-Vi `INVALIDATE_IOMMU_ALL` command (opcode `0x08`,
/// AMD IOMMU Spec §3.7.8) flushing all cached DTEs and I/O TLB entries.
#[must_use]
pub const fn build_invalidate_iommu_all_cmd() -> [u64; 2] {
    [0x08u64 << 60, 0]
}

/// Program an AMD-Vi IOMMU hardware unit's `DEVTAB_BASE`, `CMDBUF_BASE`,
/// `EVTBUF_BASE`, reset head/tail pointers, and enable `IommuEn | CmdBufEn | EvtLogEn`
/// (HV-05).
///
/// # Safety
/// Ring 0, `mmio_base` must be a valid identity-mapped AMD-Vi MMIO base from
/// ACPI `IVRS`, and `devtab_pa`, `cmd_buf_pa`, `evt_log_pa` must point to
/// dedicated `RESERVED` zeroed 4 KiB-aligned backing buffers protected in NPT.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn activate_iommu_unit(
    mmio_base: u64,
    devtab_pa: u64,
    devtab_pages: u16,
    cmd_buf_pa: u64,
    evt_log_pa: u64,
) -> bool {
    let Some(devtab_reg) = encode_devtab_base(devtab_pa, devtab_pages) else {
        return false;
    };
    let Some(cmd_reg) = encode_ring_base(cmd_buf_pa, 8) else {
        return false;
    };
    let Some(evt_reg) = encode_ring_base(evt_log_pa, 8) else {
        return false;
    };
    // SAFETY: caller guarantees valid identity-mapped AMD-Vi MMIO aperture and RESERVED rings.
    unsafe {
        let base = mmio_base as usize;
        // Disable IOMMU before reprogramming base pointers.
        core::ptr::write_volatile((base + iommu_mmio::CONTROL) as *mut u64, 0);
        core::ptr::write_volatile((base + iommu_mmio::DEVTAB_BASE) as *mut u64, devtab_reg);
        core::ptr::write_volatile((base + iommu_mmio::CMDBUF_BASE) as *mut u64, cmd_reg);
        core::ptr::write_volatile((base + iommu_mmio::EVTBUF_BASE) as *mut u64, evt_reg);
        core::ptr::write_volatile((base + iommu_mmio::CMD_BUF_HEAD) as *mut u64, 0);
        core::ptr::write_volatile((base + iommu_mmio::CMD_BUF_TAIL) as *mut u64, 0);
        core::ptr::write_volatile((base + iommu_mmio::EVT_LOG_HEAD) as *mut u64, 0);
        core::ptr::write_volatile((base + iommu_mmio::EVT_LOG_TAIL) as *mut u64, 0);
        let ctrl =
            iommu_mmio::CTRL_IOMMU_EN | iommu_mmio::CTRL_CMD_BUF_EN | iommu_mmio::CTRL_EVT_LOG_EN;
        core::ptr::write_volatile((base + iommu_mmio::CONTROL) as *mut u64, ctrl);
    }
    true
}

/// Full 2 MiB Device Table size in 4 KiB pages covering all 65,536 PCIe
/// `DeviceID`s (buses `0..=255`, NEW-15).
pub const FULL_DEVTAB_PAGES: usize = 512;

/// Number of 32-byte DTE entries in a full 2 MiB Device Table (`65,536`).
pub const FULL_DEVTAB_ENTRIES: usize = (FULL_DEVTAB_PAGES * 4096) / 32;

/// Build a 16-byte AMD-Vi `COMPLETION_WAIT` command (opcode `0x01`, `s = 1`,
/// AMD IOMMU Spec §3.7.1) that writes `store_data` to `store_pa` once all
/// preceding invalidation commands have completed (NEW-15).
#[must_use]
pub const fn build_completion_wait_cmd(store_pa: u64, store_data: u64) -> [u64; 2] {
    // s=1 (bit 0 = Store), StoreAddr[51:3] in bits 51:3, opcode 0x01 in bits 63:60
    let qw0 = (1u64 << 0) | (store_pa & 0x000F_FFFF_FFFF_FFF8) | (0x01u64 << 60);
    [qw0, store_data]
}

/// Update every entry in a Device Table to point at `active_slot_dte`, while
/// explicitly blocking DMA (`blocked_dte`) for all 8 functions of `hidden_bdf`
/// (if specified) so hidden devices cannot perform DMA while the other slot
/// runs (NEW-15).
pub fn switch_devtab_to_slot(
    dtes: &mut [Dte],
    active_slot_dte: Dte,
    hidden_bdf: Option<(u8, u8)>,
    blocked_dte: Dte,
) {
    for entry in dtes.iter_mut() {
        *entry = active_slot_dte;
    }
    if let Some((bus, dev)) = hidden_bdf {
        let base_dev_id = ((bus as usize) << 8) | (((dev & 0x1F) as usize) << 3);
        for func in 0..8usize {
            if let Some(slot) = dtes.get_mut(base_dev_id + func) {
                *slot = blocked_dte;
            }
        }
    }
}

/// Enqueue `INVALIDATE_IOMMU_ALL` followed by `COMPLETION_WAIT` into a 4 KiB
/// (256-entry) AMD-Vi command buffer, advance `CMD_BUF_TAIL`, and spin until
/// `completion_flag_pa` observes `expected_seq` (bounded spin to avoid hangs,
/// NEW-15).
///
/// # Safety
/// Ring 0, `mmio_base`, `cmd_buf_pa`, and `completion_flag_pa` must be valid
/// identity-mapped `RESERVED` buffers initialized by [`activate_iommu_unit`].
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn submit_iommu_invalidate_and_wait(
    mmio_base: u64,
    cmd_buf_pa: u64,
    completion_flag_pa: u64,
    tail_idx: &mut u32,
    expected_seq: u64,
) -> bool {
    let inv_cmd = build_invalidate_iommu_all_cmd();
    let wait_cmd = build_completion_wait_cmd(completion_flag_pa, expected_seq);
    // SAFETY: `cmd_buf_pa` owns 256 16-byte command slots; `completion_flag_pa` is 8B-aligned.
    unsafe {
        let slot0 = (*tail_idx & 0xFF) as usize;
        core::ptr::write_volatile((cmd_buf_pa as *mut [u64; 2]).add(slot0), inv_cmd);
        *tail_idx = (*tail_idx + 1) & 0xFF;
        let slot1 = (*tail_idx & 0xFF) as usize;
        core::ptr::write_volatile((cmd_buf_pa as *mut [u64; 2]).add(slot1), wait_cmd);
        *tail_idx = (*tail_idx + 1) & 0xFF;
        let tail_bytes = u64::from(*tail_idx) * 16;
        core::ptr::write_volatile(
            (mmio_base as usize + iommu_mmio::CMD_BUF_TAIL) as *mut u64,
            tail_bytes,
        );
        for _ in 0..100_000u32 {
            if core::ptr::read_volatile(completion_flag_pa as *const u64) == expected_seq {
                return true;
            }
            core::hint::spin_loop();
        }
    }
    false
}

/// Enqueue an `INVALIDATE_IOMMU_ALL` command into a 4 KiB (256-entry) AMD-Vi
/// command buffer and advance `CMD_BUF_TAIL` (HV-05).
///
/// # Safety
/// Ring 0, `mmio_base` and `cmd_buf_pa` must be active buffers initialized by
/// [`activate_iommu_unit`].
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn submit_iommu_invalidate_all(mmio_base: u64, cmd_buf_pa: u64, tail_idx: &mut u32) {
    let slot = (*tail_idx & 0xFF) as usize;
    let cmd = build_invalidate_iommu_all_cmd();
    // SAFETY: `cmd_buf_pa` owns 256 16-byte command slots (4 KiB).
    unsafe {
        let dst = (cmd_buf_pa as *mut [u64; 2]).add(slot);
        core::ptr::write_volatile(dst, cmd);
        *tail_idx = (*tail_idx + 1) & 0xFF;
        let tail_bytes = u64::from(*tail_idx) * 16;
        core::ptr::write_volatile(
            (mmio_base as usize + iommu_mmio::CMD_BUF_TAIL) as *mut u64,
            tail_bytes,
        );
    }
}

/// Encode the AMD-Vi `DEVTAB_BASE` MMIO register value for a 4 KiB-aligned
/// Device Table at `phys_pa` spanning `size_4k_pages` (`1..=512`, representing
/// `4 KiB..=2 MiB`).
#[must_use]
pub const fn encode_devtab_base(phys_pa: u64, size_4k_pages: u16) -> Option<u64> {
    if phys_pa == 0
        || (phys_pa & 0xFFF) != 0
        || (phys_pa & !io_pte::PA_MASK) != 0
        || size_4k_pages == 0
        || size_4k_pages > 512
    {
        return None;
    }
    Some((phys_pa & io_pte::PA_MASK) | ((size_4k_pages - 1) as u64 & 0x1FF))
}

#[inline]
const fn io_indices(addr: u64) -> (usize, usize, usize, usize) {
    let i4 = ((addr >> 39) & 0x1FF) as usize;
    let i3 = ((addr >> 30) & 0x1FF) as usize;
    let i2 = ((addr >> 21) & 0x1FF) as usize;
    let i1 = ((addr >> 12) & 0x1FF) as usize;
    (i4, i3, i2, i1)
}

fn ensure_io_child(
    pool: &mut NptPool<'_>,
    parent_pa: u64,
    idx: usize,
    next_level: u64,
) -> Result<u64, MapError> {
    let entry = pool
        .table(parent_pa)
        .ok_or(MapError::InvalidTableAddress)?
        .entries[idx];
    if entry & io_pte::PRESENT != 0 {
        let existing_nl = (entry & io_pte::NEXT_LEVEL_MASK) >> io_pte::NEXT_LEVEL_SHIFT;
        if existing_nl == 0 {
            return Err(MapError::LargePageConflict);
        }
        return Ok(entry & io_pte::PA_MASK);
    }
    let child_pa = pool.alloc_zeroed()?;
    let new_entry =
        (child_pa & io_pte::PA_MASK) | (next_level << io_pte::NEXT_LEVEL_SHIFT) | io_pte::RW_FLAGS;
    pool.table_mut(parent_pa)
        .ok_or(MapError::InvalidTableAddress)?
        .entries[idx] = new_entry;
    Ok(child_pa)
}

/// Build a dedicated 4-level AMD-Vi I/O Page Table identity-mapping
/// `[slot_base, slot_base + slot_size)` with proper `Next Level` (`3 -> 2 -> 1 -> 0`),
/// `IR`, and `IW` bits on every level (HV-05 / NEW-07).
///
/// The returned [`NptRoot`] can be passed directly into [`Dte::for_slot_npt`].
pub fn build_iommu_io_pt(
    pool: &mut NptPool<'_>,
    slot_base: u64,
    slot_size: u64,
) -> Result<NptRoot, MapError> {
    if !slot_base.is_multiple_of(PAGE_SIZE) || !slot_size.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedAddress);
    }
    let root = NptRoot::new(pool.alloc_zeroed()?);
    let end = slot_base.saturating_add(slot_size);
    let mut cur = slot_base;
    while cur < end {
        let remaining = end - cur;
        let (i4, i3, i2, i1) = io_indices(cur);
        let pdpt = ensure_io_child(pool, root.phys, i4, 3)?;
        let pd = ensure_io_child(pool, pdpt, i3, 2)?;
        if cur.is_multiple_of(LARGE_PAGE_SIZE) && remaining >= LARGE_PAGE_SIZE {
            // 2 MiB leaf PDE: Next Level = 0, PR | IR | IW.
            pool.table_mut(pd)
                .ok_or(MapError::InvalidTableAddress)?
                .entries[i2] = (cur & io_pte::PA_MASK) | io_pte::RW_FLAGS;
            cur += LARGE_PAGE_SIZE;
        } else {
            let pt = ensure_io_child(pool, pd, i2, 1)?;
            // 4 KiB leaf PTE: Next Level = 0, PR | IR | IW.
            pool.table_mut(pt)
                .ok_or(MapError::InvalidTableAddress)?
                .entries[i1] = (cur & io_pte::PA_MASK) | io_pte::RW_FLAGS;
            cur += PAGE_SIZE;
        }
    }
    Ok(root)
}

/// Software walker for an AMD-Vi 4-level I/O Page Table (verifies `PR`, `IR`,
/// `IW`, and `Next Level` at every level, NEW-07).
#[must_use]
pub fn translate_iommu_io_pt(pool: &NptPool<'_>, root: NptRoot, iova: u64) -> Option<u64> {
    let (i4, i3, i2, i1) = io_indices(iova);
    let pml4e = pool.table(root.phys)?.entries[i4];
    if (pml4e & io_pte::RW_FLAGS) != io_pte::RW_FLAGS
        || ((pml4e & io_pte::NEXT_LEVEL_MASK) >> io_pte::NEXT_LEVEL_SHIFT) != 3
    {
        return None;
    }
    let pdpte = pool.table(pml4e & io_pte::PA_MASK)?.entries[i3];
    if (pdpte & io_pte::RW_FLAGS) != io_pte::RW_FLAGS
        || ((pdpte & io_pte::NEXT_LEVEL_MASK) >> io_pte::NEXT_LEVEL_SHIFT) != 2
    {
        return None;
    }
    let pde = pool.table(pdpte & io_pte::PA_MASK)?.entries[i2];
    if (pde & io_pte::RW_FLAGS) != io_pte::RW_FLAGS {
        return None;
    }
    let pde_nl = (pde & io_pte::NEXT_LEVEL_MASK) >> io_pte::NEXT_LEVEL_SHIFT;
    if pde_nl == 0 {
        let base = pde & !(LARGE_PAGE_SIZE - 1) & io_pte::PA_MASK;
        return Some(base | (iova & (LARGE_PAGE_SIZE - 1)));
    }
    if pde_nl != 1 {
        return None;
    }
    let pte = pool.table(pde & io_pte::PA_MASK)?.entries[i1];
    if (pte & io_pte::RW_FLAGS) != io_pte::RW_FLAGS
        || ((pte & io_pte::NEXT_LEVEL_MASK) >> io_pte::NEXT_LEVEL_SHIFT) != 0
    {
        return None;
    }
    Some((pte & io_pte::PA_MASK) | (iova & (PAGE_SIZE - 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_ivrs(entries: &[&[u8]]) -> Vec<u8> {
        let total_len = 48 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(b"IVRS");
        buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
        buf[8] = 2; // revision
        // IVinfo
        buf[36..40].copy_from_slice(&0x0020_0040u32.to_le_bytes());
        let mut off = 48;
        for e in entries {
            buf[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        // Fix ACPI checksum at byte 9.
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[9] = 0u8.wrapping_sub(sum);
        buf
    }

    fn ivhd_entry(
        entry_type: u8,
        len: usize,
        dev_id: u16,
        cap: u16,
        mmio: u64,
        seg: u16,
    ) -> Vec<u8> {
        let mut e = vec![0u8; len];
        e[0] = entry_type;
        e[2..4].copy_from_slice(&(len as u16).to_le_bytes());
        e[4..6].copy_from_slice(&dev_id.to_le_bytes());
        e[6..8].copy_from_slice(&cap.to_le_bytes());
        e[8..16].copy_from_slice(&mmio.to_le_bytes());
        e[16..18].copy_from_slice(&seg.to_le_bytes());
        e
    }

    #[test]
    fn parses_ivrs_and_deduplicates_legacy_and_extended_ivhd() {
        let e10 = ivhd_entry(IVHD_TYPE_10, 24, 0x0002, 0x40, 0xFD20_0000, 0);
        let e11 = ivhd_entry(IVHD_TYPE_11, 40, 0x0002, 0x40, 0xFD20_0000, 0);
        let e40 = ivhd_entry(IVHD_TYPE_40, 40, 0x0004, 0x40, 0xFD30_0000, 0);
        let raw = build_synthetic_ivrs(&[&e10, &e11, &e40]);

        let info = parse_ivrs(&raw).expect("valid IVRS");
        assert_eq!(info.iv_info, 0x0020_0040);
        assert_eq!(info.count, 2);
        assert_eq!(info.units()[0].mmio_base, 0xFD20_0000);
        assert_eq!(info.units()[0].ivhd_type, IVHD_TYPE_11);
        assert_eq!(info.units()[1].mmio_base, 0xFD30_0000);
        assert_eq!(info.units()[1].ivhd_type, IVHD_TYPE_40);
    }

    #[test]
    fn rejects_corrupt_ivrs() {
        assert_eq!(parse_ivrs(&[0u8; 16]), Err(IvrsError::TooShort));
        let mut raw = build_synthetic_ivrs(&[]);
        raw[0] = b'X';
        assert_eq!(parse_ivrs(&raw), Err(IvrsError::BadSignature));

        let mut bad_csum = build_synthetic_ivrs(&[]);
        bad_csum[9] = bad_csum[9].wrapping_add(1);
        assert_eq!(parse_ivrs(&bad_csum), Err(IvrsError::BadChecksum));
    }

    #[test]
    fn builds_valid_4level_npt_dte_and_blocked_dte() {
        assert_eq!(Dte::for_slot_npt(0, 1), None);
        assert_eq!(Dte::for_slot_npt(0x1234, 1), None);
        assert_eq!(Dte::for_slot_npt(0x1000_0000, 0), None);
        assert_eq!(Dte::for_slot_npt(1u64 << 52, 1), None);

        let dte = Dte::for_slot_npt(0x0000_0001_2345_6000, 2).unwrap();
        assert!(dte.allows_dma());
        assert_eq!(dte.root_ptr(), 0x0000_0001_2345_6000);
        assert_eq!(dte.domain_id(), 2);
        assert_eq!((dte.0[0] >> 9) & 0x7, 4);

        let blocked = Dte::blocked(3);
        assert!(!blocked.allows_dma());
        assert_eq!(blocked.domain_id(), 3);
        assert_ne!(blocked.0[0] & dte_bits::VALID, 0);
        assert_ne!(blocked.0[0] & dte_bits::TRANSLATION_VALID, 0);
    }

    #[test]
    fn builds_and_walks_4level_amd_vi_io_page_table_with_next_level_ir_iw() {
        use crate::npt::PageTable;
        let mut frames = vec![PageTable::zeroed(); 16];
        let mut pool = NptPool::new(&mut frames, 0x2000_0000);

        let slot_base = 0x1000_0000u64;
        let slot_size = 0x0040_1000u64; // 4 MiB + 4 KiB (tests both 2 MiB and 4 KiB leaves)
        let root = build_iommu_io_pt(&mut pool, slot_base, slot_size).unwrap();

        // Inside slot translates 1:1 with Next Level + IR + IW validated at every level.
        assert_eq!(
            translate_iommu_io_pt(&pool, root, slot_base),
            Some(slot_base)
        );
        assert_eq!(
            translate_iommu_io_pt(&pool, root, slot_base + 0x20_1234),
            Some(slot_base + 0x20_1234)
        );
        assert_eq!(
            translate_iommu_io_pt(&pool, root, slot_base + 0x40_0ABC),
            Some(slot_base + 0x40_0ABC)
        );
        // Outside slot is blocked from DMA.
        assert_eq!(translate_iommu_io_pt(&pool, root, slot_base - 1), None);
        assert_eq!(
            translate_iommu_io_pt(&pool, root, slot_base + slot_size),
            None
        );

        // Bind root to DTE and encode DEVTAB_BASE register.
        let dte = Dte::for_slot_npt(root.phys, 1).unwrap();
        assert!(dte.allows_dma());
        assert_eq!(dte.root_ptr(), root.phys);
        assert_eq!(encode_devtab_base(0x3000_0000, 16), Some(0x3000_000F));
        assert_eq!(encode_devtab_base(0x3000_0000, 0), None);

        // HV-05: ring buffer base & invalidation command encoders
        assert_eq!(
            encode_ring_base(0x3001_0000, 8),
            Some(0x3001_0000 | (8u64 << 56))
        );
        assert_eq!(encode_ring_base(0x3001_0000, 7), None);
        assert_eq!(encode_ring_base(0x3001_0000, 16), None);
        let inv_dte = build_invalidate_devtab_entry_cmd(0x0100);
        assert_eq!(inv_dte[0] >> 60, 0x02);
        assert_eq!(inv_dte[0] & 0xFFFF, 0x0100);
        let inv_all = build_invalidate_iommu_all_cmd();
        assert_eq!(inv_all[0] >> 60, 0x08);

        // NEW-15: COMPLETION_WAIT encoder + full 65,536-entry DTE switch covering bus >= 2
        let wait = build_completion_wait_cmd(0x3002_0000, 42);
        assert_eq!(wait[0] >> 60, 0x01);
        assert_eq!(wait[0] & 1, 1); // store bit
        assert_eq!(wait[0] & 0x000F_FFFF_FFFF_FFF8, 0x3002_0000);
        assert_eq!(wait[1], 42);

        let dte2 = Dte::for_slot_npt(0x4000_0000, 2).unwrap();
        let blocked = Dte::blocked(3);
        let mut dtes = vec![Dte::zeroed(); 0x0300]; // covers buses 0, 1, 2
        switch_devtab_to_slot(&mut dtes, dte2, Some((0x01, 0x00)), blocked);
        // Bus 2 device 02:00.0 (DeviceID 0x200) gets Slot 2's DTE
        assert_eq!(dtes[0x0200], dte2);
        // Hidden GPU 01:00.0..7 (DeviceIDs 0x100..=0x107) are DMA-blocked!
        for f in 0..8 {
            assert_eq!(dtes[0x0100 + f], blocked);
            assert!(!dtes[0x0100 + f].allows_dma());
        }
    }
}
