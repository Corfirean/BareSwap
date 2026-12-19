// SPDX-License-Identifier: MIT OR Apache-2.0

//! RAM slot allocation.
//!
//! Physical RAM is cut into per-OS slots according to quotas from the OS
//! profiles (e.g. Windows 16 GiB / Linux 16 GiB on a 32 GiB machine). The
//! allocator is pure logic: it receives normalized [`Region`]s plus quota
//! requests and produces a [`SlotMap`] the hypervisor uses to build NPT
//! page tables.
//!
//! Rules:
//!
//! * Slots are carved from allocatable regions only, top-down within each
//!   region so low memory (firmware, ACPI, the hypervisor itself) stays put.
//! * All quotas and resulting extents are 4 KiB page-aligned.
//! * A slot extent never spans a hole between regions; a slot that does not
//!   fit into one region is split into multiple extents (same `id`).
//! * If quotas exceed available RAM, the shortfall is reported, not silently
//!   truncated.

use crate::e820::Region;
use crate::npt::PAGE_SIZE;

/// One extent of an OS memory slot.
///
/// A logical slot (one OS) may consist of several extents when its quota
/// spans multiple memory regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotExtent {
    /// Slot id (index into the profile list; 0 is reserved for "none").
    pub id: u32,
    /// Physical address where this extent starts (4 KiB-aligned).
    pub base: u64,
    /// Size of the extent in bytes (4 KiB-aligned).
    pub size: u64,
}

/// Result of quota allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotMap {
    /// Allocated extents, in the order quotas were processed.
    pub extents: SlotList,
    /// Bytes that could not be allocated (sum of quota shortfalls).
    pub shortfall: u64,
}

/// Maximum number of OS slots supported per boot.
pub const MAX_SLOTS: usize = 8;

/// Maximum number of allocatable memory regions tracked during allocation.
pub const MAX_REGIONS: usize = 64;

/// Maximum number of extents across all slots combined.
pub const MAX_EXTENTS: usize = 64;

/// Quota request for one OS slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaRequest {
    /// Slot id requested by the caller (must be non-zero and unique).
    pub id: u32,
    /// Desired size in bytes (must be non-zero and a multiple of [`PAGE_SIZE`]).
    pub size: u64,
}

/// Allocation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationError {
    /// No allocatable page-aligned memory in the map.
    NoMap,
    /// Too many quotas for [`MAX_SLOTS`].
    TooManySlots,
    /// A quota used the reserved slot id `0`.
    InvalidSlotId,
    /// Two quotas requested the same slot id.
    DuplicateSlotId,
    /// A quota size was zero or not a multiple of [`PAGE_SIZE`].
    UnalignedQuota,
    /// Allocation produced more extents than [`MAX_EXTENTS`].
    TooManyExtents,
}

/// Tiny fixed-capacity list of [`SlotExtent`], `no_std`-friendly (no heap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotList {
    items: [Option<SlotExtent>; MAX_EXTENTS],
    len: usize,
}

impl SlotList {
    /// Create an empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; MAX_EXTENTS],
            len: 0,
        }
    }

    /// Number of extents.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Push an extent.
    ///
    /// # Errors
    /// Returns the extent back when the list is full.
    pub fn push(&mut self, item: SlotExtent) -> Result<(), SlotExtent> {
        if self.len >= MAX_EXTENTS {
            return Err(item);
        }
        self.items[self.len] = Some(item);
        self.len += 1;
        Ok(())
    }

    /// Get extent by index.
    #[must_use]
    pub const fn get(&self, i: usize) -> Option<&SlotExtent> {
        if i < self.len {
            self.items[i].as_ref()
        } else {
            None
        }
    }

    /// Iterate over extents.
    pub fn iter(&self) -> impl Iterator<Item = &SlotExtent> {
        self.items.iter().take(self.len).flatten()
    }

    /// Total bytes across all extents.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.iter().map(|e| e.size).sum()
    }
}

impl Default for SlotList {
    fn default() -> Self {
        Self::new()
    }
}

/// Free space cursor: `[start, end)` of a page-aligned allocatable region.
type Cursor = (u64, u64);

/// Align a region inward to [`PAGE_SIZE`], returning `None` if empty.
const fn align_region_inward(r: &Region) -> Option<Cursor> {
    let rem = r.start % PAGE_SIZE;
    let start = if rem == 0 {
        r.start
    } else {
        match r.start.checked_add(PAGE_SIZE - rem) {
            Some(s) => s,
            None => return None,
        }
    };
    let end = r.end & !(PAGE_SIZE - 1);
    if end > start {
        Some((start, end))
    } else {
        None
    }
}

/// Allocate slots from a normalized memory map.
///
/// `map` should be sorted and non-overlapping (see
/// [`normalize_e820`](crate::e820::normalize_e820)). When more than
/// [`MAX_REGIONS`] usable regions are present, the largest [`MAX_REGIONS`]
/// regions are retained so high RAM is never silently dropped.
///
/// # Errors
/// Returns an [`AllocationError`] when validation fails, the map has no
/// allocatable page-aligned regions, or [`MAX_EXTENTS`] would be exceeded.
/// Quota shortfalls are NOT an error; they are reported in
/// [`SlotMap::shortfall`].
pub fn allocate_slots(map: &[Region], quotas: &[QuotaRequest]) -> Result<SlotMap, AllocationError> {
    if quotas.len() > MAX_SLOTS {
        return Err(AllocationError::TooManySlots);
    }

    // Validate quotas before touching any state.
    for (i, q) in quotas.iter().enumerate() {
        if q.id == 0 {
            return Err(AllocationError::InvalidSlotId);
        }
        if q.size == 0 || !q.size.is_multiple_of(PAGE_SIZE) {
            return Err(AllocationError::UnalignedQuota);
        }
        if quotas[..i].iter().any(|prev| prev.id == q.id) {
            return Err(AllocationError::DuplicateSlotId);
        }
    }

    // Collect free-space cursors, keeping the largest MAX_REGIONS regions.
    let mut cursors: [Cursor; MAX_REGIONS] = [(0, 0); MAX_REGIONS];
    let mut cursor_count = 0usize;
    for r in map {
        if !r.kind.is_allocatable() {
            continue;
        }
        let Some((s, e)) = align_region_inward(r) else {
            continue;
        };
        let size = e - s;
        if cursor_count < MAX_REGIONS {
            cursors[cursor_count] = (s, e);
            cursor_count += 1;
        } else {
            // Replace the smallest retained cursor if the new region is larger.
            let mut min_idx = 0usize;
            let mut min_size = cursors[0].1 - cursors[0].0;
            for (idx, &(cs, ce)) in cursors.iter().enumerate().skip(1) {
                let csize = ce - cs;
                if csize < min_size {
                    min_size = csize;
                    min_idx = idx;
                }
            }
            if size > min_size {
                cursors[min_idx] = (s, e);
            }
        }
    }
    if cursor_count == 0 {
        return Err(AllocationError::NoMap);
    }

    let mut extents = SlotList::new();
    let mut shortfall = 0u64;

    for q in quotas {
        let mut need = q.size;
        while need > 0 {
            // Pick the cursor with the most free space.
            let mut best: Option<(usize, u64)> = None; // (index, free)
            for (i, &(s, e)) in cursors[..cursor_count].iter().enumerate() {
                let free = e - s;
                if free > 0 && best.is_none_or(|(_, bf)| free > bf) {
                    best = Some((i, free));
                }
            }
            let Some((i, _free)) = best else {
                // Nothing left anywhere.
                shortfall = shortfall.saturating_add(need);
                break;
            };

            let (s, e) = cursors[i];
            let take = need.min(e - s);
            let base = e - take; // carve top-down
            extents
                .push(SlotExtent {
                    id: q.id,
                    base,
                    size: take,
                })
                .map_err(|_| AllocationError::TooManyExtents)?;
            need -= take;

            // Shrink (or exhaust) the cursor.
            cursors[i] = if base > s { (s, base) } else { (s, s) };
        }
    }

    Ok(SlotMap { extents, shortfall })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::e820::RegionType;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn usable(start: u64, end: u64) -> Region {
        Region {
            start,
            end,
            kind: RegionType::Usable,
        }
    }

    fn reserved(start: u64, end: u64) -> Region {
        Region {
            start,
            end,
            kind: RegionType::Reserved,
        }
    }

    #[test]
    fn single_slot_fits_in_one_region() {
        let map = [usable(0x100_000, 4 * GIB)];
        let quotas = [QuotaRequest {
            id: 1,
            size: 2 * GIB,
        }];
        let result = allocate_slots(&map, &quotas).unwrap();
        assert_eq!(result.shortfall, 0);
        assert_eq!(result.extents.len(), 1);
        let e = result.extents.get(0).unwrap();
        assert_eq!(e.id, 1);
        assert_eq!(e.size, 2 * GIB);
        // Top-down carve: slot sits at the top of the region.
        assert_eq!(e.base + e.size, 4 * GIB);
    }

    #[test]
    fn two_slots_split_one_region() {
        let map = [usable(0, 4 * GIB)];
        let quotas = [
            QuotaRequest { id: 1, size: GIB },
            QuotaRequest { id: 2, size: GIB },
        ];
        let result = allocate_slots(&map, &quotas).unwrap();
        assert_eq!(result.shortfall, 0);
        assert_eq!(result.extents.len(), 2);
        // Distinct, non-overlapping extents.
        let a = result.extents.get(0).unwrap();
        let b = result.extents.get(1).unwrap();
        assert_ne!(a.id, b.id);
        assert!(a.base + a.size <= b.base || b.base + b.size <= a.base);
    }

    #[test]
    fn slot_split_across_regions() {
        // Two 1 GiB regions with a hole; one 1.5 GiB quota must split.
        let map = [usable(0, GIB), usable(2 * GIB, 3 * GIB)];
        let quotas = [QuotaRequest {
            id: 1,
            size: 3 * GIB / 2,
        }];
        let result = allocate_slots(&map, &quotas).unwrap();
        assert_eq!(result.shortfall, 0);
        assert!(result.extents.len() >= 2);
        assert_eq!(result.extents.total_size(), 3 * GIB / 2);
        // No extent may touch the hole [GIB, 2*GIB).
        for e in result.extents.iter() {
            assert!(!(e.base < 2 * GIB && e.base + e.size > GIB));
        }
    }

    #[test]
    fn retains_high_ram_when_more_than_max_slots_regions_exist() {
        // 10 low tiny regions followed by one large high-RAM region.
        let mut map = Vec::new();
        for i in 0..10u64 {
            map.push(usable(i * 0x10_0000, i * 0x10_0000 + PAGE_SIZE));
        }
        map.push(usable(4 * GIB, 8 * GIB));
        let quotas = [QuotaRequest {
            id: 1,
            size: 4 * GIB,
        }];
        let result = allocate_slots(&map, &quotas).unwrap();
        assert_eq!(result.shortfall, 0);
        assert_eq!(result.extents.len(), 1);
        assert_eq!(result.extents.get(0).unwrap().base, 4 * GIB);
    }

    #[test]
    fn reserved_regions_are_skipped() {
        let map = [reserved(0, GIB), usable(GIB, 2 * GIB)];
        let quotas = [QuotaRequest { id: 1, size: GIB }];
        let result = allocate_slots(&map, &quotas).unwrap();
        assert_eq!(result.shortfall, 0);
        let e = result.extents.get(0).unwrap();
        assert!(e.base >= GIB);
    }

    #[test]
    fn shortfall_is_reported() {
        let map = [usable(0, GIB)];
        let quotas = [QuotaRequest {
            id: 1,
            size: 2 * GIB,
        }];
        let result = allocate_slots(&map, &quotas).unwrap();
        assert_eq!(result.extents.total_size(), GIB);
        assert_eq!(result.shortfall, GIB);
    }

    #[test]
    fn rejects_invalid_quotas() {
        let map = [usable(0, GIB)];
        assert_eq!(
            allocate_slots(
                &map,
                &[QuotaRequest {
                    id: 0,
                    size: PAGE_SIZE
                }]
            ),
            Err(AllocationError::InvalidSlotId)
        );
        assert_eq!(
            allocate_slots(
                &map,
                &[
                    QuotaRequest {
                        id: 1,
                        size: PAGE_SIZE
                    },
                    QuotaRequest {
                        id: 1,
                        size: PAGE_SIZE
                    },
                ]
            ),
            Err(AllocationError::DuplicateSlotId)
        );
        assert_eq!(
            allocate_slots(&map, &[QuotaRequest { id: 1, size: 123 }]),
            Err(AllocationError::UnalignedQuota)
        );
        assert_eq!(
            allocate_slots(&map, &[QuotaRequest { id: 1, size: 0 }]),
            Err(AllocationError::UnalignedQuota)
        );
    }

    #[test]
    fn too_many_extents_is_error_instead_of_silent_drop() {
        // MAX_REGIONS (64) separate 2-page regions with holes between them.
        // Slot 1 takes 63*2 + 1 = 127 pages (64 extents), leaving 1 page in the
        // last region; slot 2 then needs a 65th extent and must return an error.
        let mut map = Vec::new();
        for i in 0..(MAX_REGIONS as u64) {
            let start = i * 4 * PAGE_SIZE;
            map.push(usable(start, start + 2 * PAGE_SIZE));
        }
        let quotas = [
            QuotaRequest {
                id: 1,
                size: (2 * MAX_REGIONS as u64 - 1) * PAGE_SIZE,
            },
            QuotaRequest {
                id: 2,
                size: PAGE_SIZE,
            },
        ];
        assert_eq!(
            allocate_slots(&map, &quotas),
            Err(AllocationError::TooManyExtents)
        );
    }

    #[test]
    fn empty_map_is_error() {
        let map: [Region; 0] = [];
        let quotas = [QuotaRequest {
            id: 1,
            size: PAGE_SIZE,
        }];
        assert_eq!(allocate_slots(&map, &quotas), Err(AllocationError::NoMap));
    }

    #[test]
    fn only_reserved_is_error() {
        let map = [reserved(0, 4 * GIB)];
        let quotas = [QuotaRequest {
            id: 1,
            size: PAGE_SIZE,
        }];
        assert_eq!(allocate_slots(&map, &quotas), Err(AllocationError::NoMap));
    }

    #[test]
    fn too_many_quotas_is_error() {
        let map = [usable(0, 8 * GIB)];
        let quotas: Vec<QuotaRequest> = (1..=(MAX_SLOTS as u32 + 1))
            .map(|id| QuotaRequest {
                id,
                size: PAGE_SIZE,
            })
            .collect();
        assert_eq!(
            allocate_slots(&map, &quotas),
            Err(AllocationError::TooManySlots)
        );
    }
}
