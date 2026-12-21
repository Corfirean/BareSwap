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
}
