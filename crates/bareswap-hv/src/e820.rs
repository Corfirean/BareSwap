// SPDX-License-Identifier: MIT OR Apache-2.0

//! Memory map normalization (E820 / EFI memory map).
//!
//! The hypervisor receives either an E820 map (from the BIOS-compat path or
//! our own UEFI stage) or an EFI memory map. Both are normalized into
//! [`Region`] slices so the slot allocator works on one representation.
//!
//! This module is pure logic and fully unit-tested on the host.

/// Physical memory region types we care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RegionType {
    /// Conventional usable RAM (E820 type 1 / EfiConventionalMemory).
    Usable = 1,
    /// Reserved by firmware, ACPI, or the kernel (E820 type 2 / everything
    /// else non-conventional in the EFI map).
    Reserved = 2,
    /// ACPI reclaimable (usable after OS boot, but reserved for the hv).
    AcpiReclaim = 3,
    /// ACPI NVS (must not be touched across S3).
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

    /// Map an EFI memory type. `EfiConventionalMemory` (7) is usable;
    /// everything else is treated as reserved.
    #[must_use]
    pub const fn from_efi(t: u32) -> Self {
        if t == 7 { Self::Usable } else { Self::Reserved }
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

/// Raw E820 entry as delivered by the BIOS (20 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E820Entry {
    /// Start address.
    pub start: u64,
    /// End address (inclusive in E820, normalized here to exclusive).
    pub end: u64,
    /// E820 type.
    pub kind: u32,
    /// Extended attributes (ignored for now).
    pub attrs: u32,
}

/// Normalize a raw E820 table into sorted, non-overlapping [`Region`]s.
///
/// Steps: keep only `Usable` regions, drop empty ones, sort by start, merge
/// adjacent/overlapping entries. The hypervisor owns the output buffer.
///
/// # Errors
/// Returns `Err` if the output buffer is too small for the result.
pub fn normalize_e820(entries: &[E820Entry], out: &mut [Region]) -> Result<usize, MapError> {
    let mut buf: [Region; 64] = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; 64];
    let mut n = 0usize;

    for e in entries {
        let kind = RegionType::from_e820(e.kind);
        if !kind.is_allocatable() || e.end <= e.start {
            continue;
        }
        // E820 end is inclusive: normalize to exclusive.
        let region = Region {
            start: e.start,
            end: e.end + 1,
            kind,
        };
        if n == buf.len() {
            return Err(MapError::BufferTooSmall);
        }
        buf[n] = region;
        n += 1;
    }
    if n == 0 {
        return Ok(0);
    }

    // Insertion sort by start address (stable, tiny n).
    for i in 1..n {
        let mut j = i;
        while j > 0 && buf[j - 1].start > buf[j].start {
            buf.swap(j - 1, j);
            j -= 1;
        }
    }

    // Merge overlapping/adjacent regions.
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

    if merged > out.len() {
        return Err(MapError::BufferTooSmall);
    }
    out[..merged].copy_from_slice(&buf[..merged]);
    Ok(merged)
}

/// Errors from memory map normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// The caller's output buffer is too small.
    BufferTooSmall,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e820_type_mapping() {
        assert_eq!(RegionType::from_e820(1), RegionType::Usable);
        assert_eq!(RegionType::from_e820(2), RegionType::Reserved);
        assert_eq!(RegionType::from_e820(99), RegionType::Reserved);
        assert_eq!(RegionType::from_efi(7), RegionType::Usable);
        assert_eq!(RegionType::from_efi(0), RegionType::Reserved);
    }

    #[test]
    fn drops_non_usable_and_empty() {
        let entries = [
            E820Entry {
                start: 0,
                end: 0x9FC00,
                kind: 1,
                attrs: 0,
            }, // usable low
            E820Entry {
                start: 0x100000,
                end: 0x7FFF000,
                kind: 1,
                attrs: 0,
            }, // usable RAM
            E820Entry {
                start: 0x9FC00,
                end: 0x9FFFF,
                kind: 2,
                attrs: 0,
            }, // reserved
            E820Entry {
                start: 0x1000,
                end: 0x1000,
                kind: 1,
                attrs: 0,
            }, // empty
        ];
        let mut out = [Region {
            start: 0,
            end: 0,
            kind: RegionType::Reserved,
        }; 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0].start, 0);
        assert_eq!(out[1].start, 0x100_000);
    }

    #[test]
    fn merges_adjacent_usable_regions() {
        let entries = [
            E820Entry {
                start: 0x100000,
                end: 0x3FFFFF,
                kind: 1,
                attrs: 0,
            },
            E820Entry {
                start: 0x400000,
                end: 0x7FFFFF,
                kind: 1,
                attrs: 0,
            },
        ];
        let mut out = [Region {
            start: 0,
            end: 0,
            kind: RegionType::Reserved,
        }; 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0].start, 0x100_000);
        assert_eq!(out[0].end, 0x800_000);
    }

    #[test]
    fn sorts_unordered_entries() {
        let entries = [
            E820Entry {
                start: 0x4000_0000,
                end: 0x7FFF_FFF0,
                kind: 1,
                attrs: 0,
            },
            E820Entry {
                start: 0x0100_0000,
                end: 0x3FFF_FFF0,
                kind: 1,
                attrs: 0,
            },
        ];
        let mut out = [Region {
            start: 0,
            end: 0,
            kind: RegionType::Reserved,
        }; 8];
        let n = normalize_e820(&entries, &mut out).unwrap();
        assert_eq!(n, 2);
        assert!(out[0].start < out[1].start);
    }

    #[test]
    fn buffer_too_small_is_error() {
        let entries = [E820Entry {
            start: 0x100000,
            end: 0x200000,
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
    fn overlaps_are_inclusive_correct() {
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
