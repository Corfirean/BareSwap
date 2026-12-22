// SPDX-License-Identifier: MIT OR Apache-2.0

//! Memory map normalization (E820 / EFI memory map).
//!
//! The hypervisor receives either an E820 map (from the BIOS-compat path or
//! our own UEFI stage) or an EFI memory map. Both are normalized into
//! [`Region`] slices so the slot allocator works on one representation.
//!
//! This module is pure logic and fully unit-tested on the host.

/// Page granularity used when shrinking usable ranges inward for NPT safety.
const PAGE_SIZE: u64 = 4096;

/// Maximum number of regions handled in a single normalization pass.
pub const MAX_NORMALIZED_REGIONS: usize = 256;

/// Physical memory region types we care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RegionType {
    /// Conventional usable RAM (E820 type 1 / `EfiConventionalMemory`).
    Usable = 1,
    /// Reserved by firmware, ACPI, or the kernel (E820 type 2 / everything
    /// else non-conventional in the EFI map).
    Reserved = 2,
    /// ACPI reclaimable (E820 type 3 / `EfiACPIReclaimMemory`).
    AcpiReclaim = 3,
    /// ACPI NVS (E820 type 4 / `EfiACPIMemoryNVS`; must not be touched across S3).
    AcpiNvs = 4,
}

impl RegionType {
    /// Map an E820 type field. Unknown E820 types become [`RegionType::Reserved`].
    #[must_use]
    pub const fn from_e820(t: u32) -> Self {
        match t {
            1 => Self::Usable,
            2 => Self::Reserved,
            3 => Self::AcpiReclaim,
            4 => Self::AcpiNvs,
            _ => Self::Reserved,
        }
    }

    /// Map an EFI memory type (`EFI_MEMORY_TYPE`).
    ///
    /// * `7` (`EfiConventionalMemory`) -> [`RegionType::Usable`]
    /// * `9` (`EfiACPIReclaimMemory`) -> [`RegionType::AcpiReclaim`]
    /// * `10` (`EfiACPIMemoryNVS`) -> [`RegionType::AcpiNvs`]
    /// * Everything else -> [`RegionType::Reserved`]
    #[must_use]
    pub const fn from_efi(t: u32) -> Self {
        match t {
            7 => Self::Usable,
            9 => Self::AcpiReclaim,
            10 => Self::AcpiNvs,
            _ => Self::Reserved,
        }
    }

    /// `true` for regions the hypervisor may hand to a guest slot.
    #[must_use]
    pub const fn is_allocatable(self) -> bool {
        matches!(self, Self::Usable)
    }
}

/// A normalized physical memory region `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// First byte of the region (inclusive).
    pub start: u64,
    /// One past the last byte (exclusive).
    pub end: u64,
    /// Region classification.
    pub kind: RegionType,
}

impl Region {
    /// Size of the region in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// `true` if `[start, end)` overlaps this region.
    #[must_use]
    pub const fn overlaps(&self, start: u64, end: u64) -> bool {
        start < self.end && end > self.start
    }
}

/// Raw ACPI 3.0 E820 entry as delivered by BIOS INT 15h AX=E820h (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E820Entry {
    /// Base physical address of the region.
    pub start: u64,
    /// Length of the region in bytes.
    pub length: u64,
    /// E820 address range type.
    pub kind: u32,
    /// ACPI 3.0 extended attributes (ignored for now).
    pub attrs: u32,
}

const _: () = assert!(core::mem::size_of::<E820Entry>() == 24);

/// Align `addr` up to a 4 KiB page boundary, returning `None` on overflow.
const fn align_up_page(addr: u64) -> Option<u64> {
    let rem = addr % PAGE_SIZE;
    if rem == 0 {
        Some(addr)
    } else {
        addr.checked_add(PAGE_SIZE - rem)
    }
}

/// Align `addr` down to a 4 KiB page boundary.
const fn align_down_page(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

/// Sort `buf[..n]` by `start` and merge overlapping/adjacent intervals.
fn sort_and_merge(buf: &mut [Region], n: usize) -> usize {
    if n <= 1 {
        return n;
    }
    // Insertion sort by start address (stable, small n).
    for i in 1..n {
        let mut j = i;
        while j > 0 && buf[j - 1].start > buf[j].start {
            buf.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut merged = 1usize;
    for i in 1..n {
        let cur = buf[i];
        let last = &mut buf[merged - 1];
        if cur.start <= last.end {
            if cur.end > last.end {
                last.end = cur.end;
            }
        } else {
            buf[merged] = cur;
            merged += 1;
        }
    }
    merged
}

/// Subtract `[sub_start, sub_end)` from all usable intervals in `buf[..*n]`.
fn subtract_interval(
    buf: &mut [Region],
    n: &mut usize,
    sub_start: u64,
    sub_end: u64,
) -> Result<(), MapError> {
    let mut i = 0usize;
    while i < *n {
        let r = buf[i];
        if !r.overlaps(sub_start, sub_end) {
            i += 1;
            continue;
        }
        if sub_start <= r.start && sub_end >= r.end {
            // Fully covered: remove entry by shifting left.
            buf.copy_within(i + 1..*n, i);
            *n -= 1;
        } else if sub_start <= r.start {
            // Trims the left edge.
            buf[i].start = sub_end;
            i += 1;
        } else if sub_end >= r.end {
            // Trims the right edge.
            buf[i].end = sub_start;
            i += 1;
        } else {
            // Strictly inside: split into [r.start, sub_start) and [sub_end, r.end).
            if *n == buf.len() {
                return Err(MapError::BufferTooSmall);
            }
            buf.copy_within(i + 1..*n, i + 2);
            buf[i].end = sub_start;
            buf[i + 1] = Region {
                start: sub_end,
                end: r.end,
                kind: RegionType::Usable,
            };
            *n += 1;
            i += 2;
        }
    }
    Ok(())
}

/// Shared normalization core for already-decoded half-open [`Region`] items.
fn normalize_iter<I>(entries: I, out: &mut [Region]) -> Result<usize, MapError>
where
    I: Iterator<Item = Region> + Clone,
{
    let mut buf: [Region; MAX_NORMALIZED_REGIONS] = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; MAX_NORMALIZED_REGIONS];
    let mut n = 0usize;

    // 1) Collect usable regions.
    for r in entries.clone() {
        if r.end <= r.start || !r.kind.is_allocatable() {
            continue;
        }
        if n == buf.len() {
            return Err(MapError::BufferTooSmall);
        }
        buf[n] = r;
        n += 1;
    }
    if n == 0 {
        return Ok(0);
    }

    // 2) Sort and merge usable regions.
    n = sort_and_merge(&mut buf, n);

    // 3) Subtract all non-usable regions (Reserved, AcpiReclaim, AcpiNvs, ...).
    for r in entries {
        if r.end <= r.start || r.kind.is_allocatable() {
            continue;
        }
        subtract_interval(&mut buf, &mut n, r.start, r.end)?;
    }

    // 4) Shrink usable intervals inward to 4 KiB page boundaries.
    let mut aligned = 0usize;
    for i in 0..n {
        let Some(start) = align_up_page(buf[i].start) else {
            continue;
        };
        let end = align_down_page(buf[i].end);
        if end <= start {
            continue;
        }
        buf[aligned] = Region {
            start,
            end,
            kind: RegionType::Usable,
        };
        aligned += 1;
    }

    let final_len = sort_and_merge(&mut buf, aligned);
    if final_len > out.len() {
        return Err(MapError::BufferTooSmall);
    }
    out[..final_len].copy_from_slice(&buf[..final_len]);
    Ok(final_len)
}

/// Normalize a slice of half-open [`Region`]s (e.g. converted from a UEFI
/// memory map) into sorted, non-overlapping, 4 KiB-aligned `Usable` regions
/// with all non-usable overlaps subtracted.
///
/// # Errors
/// Returns [`MapError::BufferTooSmall`] if the internal scratch buffer
/// ([`MAX_NORMALIZED_REGIONS`]) or the caller's `out` slice is too small.
pub fn normalize_regions(entries: &[Region], out: &mut [Region]) -> Result<usize, MapError> {
    normalize_iter(entries.iter().copied(), out)
}

/// Normalize a raw E820 table into sorted, non-overlapping, 4 KiB-aligned
/// `Usable` [`Region`]s with all non-usable overlaps subtracted.
///
/// # Errors
/// Returns [`MapError::BufferTooSmall`] if the internal scratch buffer
/// ([`MAX_NORMALIZED_REGIONS`]) or the caller's `out` slice is too small.
pub fn normalize_e820(entries: &[E820Entry], out: &mut [Region]) -> Result<usize, MapError> {
    let iter = entries.iter().map(|e| Region {
        start: e.start,
        end: e.start.saturating_add(e.length),
        kind: RegionType::from_e820(e.kind),
    });
    normalize_iter(iter, out)
}

/// Errors from memory map normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// The scratch or caller output buffer is too small.
    BufferTooSmall,
}

/// EFI memory types that describe device MMIO rather than memory
/// (`EfiMemoryMappedIO = 11`, `EfiMemoryMappedIOPortSpace = 12`).
#[must_use]
pub const fn is_efi_mmio_type(efi_type: u32) -> bool {
    matches!(efi_type, 11 | 12)
}

/// `true` if `pa` lies in any of `regions` (HV-02).
#[must_use]
pub fn regions_contain(regions: &[Region], pa: u64) -> bool {
    regions.iter().any(|r| pa >= r.start && pa < r.end)
}

/// `true` if `[start, start + len)` intersects any of `regions` (HV-02).
#[must_use]
pub fn regions_overlap(regions: &[Region], start: u64, len: u64) -> bool {
    let end = start.saturating_add(len);
    regions.iter().any(|r| start < r.end && end > r.start)
}

/// Allow-list decision for a guest nested page fault (HV-02): a slot may map
/// its own RAM and addresses that the firmware memory map does not describe
/// as memory (MMIO windows and holes). Every other memory range — the other
/// slot, hypervisor allocations, firmware/ACPI/runtime memory and spare RAM —
/// is denied.
#[must_use]
pub fn npf_allowed(pa: u64, own_start: u64, own_end: u64, memory_like: &[Region]) -> bool {
    (pa >= own_start && pa < own_end) || !regions_contain(memory_like, pa)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npf_allow_list_denies_foreign_memory_and_allows_mmio_holes() {
        let mem = [
            Region {
                start: 0,
                end: 0x8000_0000,
                kind: RegionType::Usable,
            },
            Region {
                start: 0x1_0000_0000,
                end: 0x2_0000_0000,
                kind: RegionType::Reserved,
            },
        ];
        let (own_s, own_e) = (0x1000_0000, 0x2000_0000);
        assert!(npf_allowed(0x1000_1000, own_s, own_e, &mem), "own slot RAM");
        assert!(
            !npf_allowed(0x3000_0000, own_s, own_e, &mem),
            "other RAM denied"
        );
        assert!(
            !npf_allowed(0x1_8000_0000, own_s, own_e, &mem),
            "reserved memory denied"
        );
        assert!(
            npf_allowed(0xE000_0000, own_s, own_e, &mem),
            "MMIO hole allowed"
        );
        assert!(regions_overlap(&mem, 0x7FF0_0000, 0x20_0000));
        assert!(!regions_overlap(&mem, 0xE000_0000, 0x20_0000));
        assert!(is_efi_mmio_type(11) && is_efi_mmio_type(12) && !is_efi_mmio_type(7));
    }

    fn empty_region() -> Region {
        Region {
            start: 0,
            end: 0,
            kind: RegionType::Reserved,
        }
    }

    #[test]
    fn e820_and_efi_type_mapping() {
        assert_eq!(RegionType::from_e820(1), RegionType::Usable);
        assert_eq!(RegionType::from_e820(2), RegionType::Reserved);
        assert_eq!(RegionType::from_e820(3), RegionType::AcpiReclaim);
        assert_eq!(RegionType::from_e820(4), RegionType::AcpiNvs);
        assert_eq!(RegionType::from_e820(99), RegionType::Reserved);

        assert_eq!(RegionType::from_efi(7), RegionType::Usable);
        assert_eq!(RegionType::from_efi(9), RegionType::AcpiReclaim);
        assert_eq!(RegionType::from_efi(10), RegionType::AcpiNvs);
        assert_eq!(RegionType::from_efi(0), RegionType::Reserved);
    }

    #[test]
    fn drops_non_usable_and_empty() {
        let entries = [
            E820Entry {
                start: 0,
                length: 0x9_F000,
                kind: 1,
                attrs: 0,
            },
            E820Entry {
                start: 0x10_0000,
                length: 0x7EF_0000,
                kind: 1,
                attrs: 0,
            },
            E820Entry {
                start: 0x9_F000,
                length: 0x1000,
                kind: 2,
                attrs: 0,
            },
            E820Entry {
                start: 0x1000,
                length: 0,
                kind: 1,
                attrs: 0,
            },
        ];
        let mut out = [empty_region(); 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0].start, 0);
        assert_eq!(out[0].end, 0x9_F000);
        assert_eq!(out[1].start, 0x10_0000);
        assert_eq!(out[1].end, 0x7FF_0000);
    }

    #[test]
    fn merges_adjacent_usable_regions() {
        let entries = [
            E820Entry {
                start: 0x10_0000,
                length: 0x30_0000,
                kind: 1,
                attrs: 0,
            },
            E820Entry {
                start: 0x40_0000,
                length: 0x40_0000,
                kind: 1,
                attrs: 0,
            },
        ];
        let mut out = [empty_region(); 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0].start, 0x10_0000);
        assert_eq!(out[0].end, 0x80_0000);
    }

    #[test]
    fn sorts_unordered_entries() {
        let entries = [
            E820Entry {
                start: 0x4000_0000,
                length: 0x4000_0000,
                kind: 1,
                attrs: 0,
            },
            E820Entry {
                start: 0x0100_0000,
                length: 0x3E00_0000, // leaves a gap before 0x4000_0000
                kind: 1,
                attrs: 0,
            },
        ];
        let mut out = [empty_region(); 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 2);
        assert!(out[0].start < out[1].start);
    }

    #[test]
    fn reserved_and_acpi_nvs_subtract_from_usable() {
        let entries = [
            E820Entry {
                start: 0x10_0000,
                length: 0x10_0000, // [0x10_0000, 0x20_0000)
                kind: 1,
                attrs: 0,
            },
            // Splits usable range in the middle.
            E820Entry {
                start: 0x14_0000,
                length: 0x2_0000, // [0x14_0000, 0x16_0000)
                kind: 2,
                attrs: 0,
            },
            // ACPI NVS trims the upper end.
            E820Entry {
                start: 0x1E_0000,
                length: 0x4_0000, // [0x1E_0000, 0x22_0000)
                kind: 4,
                attrs: 0,
            },
        ];
        let mut out = [empty_region(); 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0].start, 0x10_0000);
        assert_eq!(out[0].end, 0x14_0000);
        assert_eq!(out[1].start, 0x16_0000);
        assert_eq!(out[1].end, 0x1E_0000);
    }

    #[test]
    fn normalize_regions_handles_efi_overlaps_and_alignment() {
        let raw = [
            Region {
                start: 0x20_0100,
                end: 0x30_0500,
                kind: RegionType::Usable,
            },
            Region {
                start: 0x24_0000,
                end: 0x25_0000,
                kind: RegionType::AcpiNvs,
            },
            Region {
                start: 0x2E_0000,
                end: 0x31_0000,
                kind: RegionType::Reserved,
            },
        ];
        let mut out = [empty_region(); 8];
        let n = normalize_regions(&raw, &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0].start, 0x20_1000);
        assert_eq!(out[0].end, 0x24_0000);
        assert_eq!(out[1].start, 0x25_0000);
        assert_eq!(out[1].end, 0x2E_0000);
    }

    #[test]
    fn normalize_regions_empty_input() {
        let mut out = [empty_region(); 4];
        assert_eq!(normalize_regions(&[], &mut out), Ok(0));
    }

    #[test]
    fn unaligned_bounds_shrink_inward_to_pages() {
        let entries = [E820Entry {
            start: 0x10_0100,
            length: 0x4F00, // ends at 0x10_5000
            kind: 1,
            attrs: 0,
        }];
        let mut out = [empty_region(); 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0].start, 0x10_1000);
        assert_eq!(out[0].end, 0x10_5000);
    }

    #[test]
    fn saturates_at_u64_max_without_overflow() {
        let entries = [E820Entry {
            start: u64::MAX - 0x2000,
            length: 0x4000,
            kind: 1,
            attrs: 0,
        }];
        let mut out = [empty_region(); 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0].start % PAGE_SIZE, 0);
        assert_eq!(out[0].end % PAGE_SIZE, 0);
    }

    #[test]
    fn buffer_too_small_is_error() {
        let entries = [E820Entry {
            start: 0x10_0000,
            length: 0x10_0000,
            kind: 1,
            attrs: 0,
        }];
        let mut out = [];
        assert_eq!(
            normalize_e820(&entries, &mut out),
            Err(MapError::BufferTooSmall)
        );
    }

    #[test]
    fn overlaps_are_half_open_correct() {
        let r = Region {
            start: 0x100,
            end: 0x200,
            kind: RegionType::Usable,
        };
        assert!(r.overlaps(0x150, 0x180));
        assert!(!r.overlaps(0x200, 0x300)); // touching is not overlapping
        assert_eq!(r.size(), 0x100);
    }
}
