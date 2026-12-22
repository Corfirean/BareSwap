// SPDX-License-Identifier: MIT OR Apache-2.0

//! Nested page tables (AMD NPT).
//!
//! The hypervisor builds one 4-level NPT per guest slot so that each OS sees
//! only its own RAM slice (plus whatever MMIO the PCIe filter allows). Guest
//! page tables stay untouched; out-of-slot physical accesses raise `#NPF`
//! (`VMEXIT_NPF = 0x400`) and return to the hypervisor.
//!
//! All table construction and translation logic is pure over [`NptPool`] so
//! it is fully unit-tested on the host without touching real hardware.

/// Small page size used for NPT mappings (4 KiB).
pub const PAGE_SIZE: u64 = 4096;
/// Large leaf page size used for 2 MiB PDE NPT mappings.
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
/// Number of 64-bit entries in one 4 KiB page-table frame.
pub const ENTRIES_PER_TABLE: usize = 512;
/// NPT page-table level count on AMD (4 levels for 48-bit physical space).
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

/// Default flags for writable, executable guest RAM mappings.
pub const GUEST_RAM_FLAGS: u64 = npt_pte::VALID | npt_pte::WRITABLE | npt_pte::USER;

/// Flags for intermediate directory entries (PML4E / PDPTE / PDE).
const DIR_FLAGS: u64 = npt_pte::VALID | npt_pte::WRITABLE | npt_pte::USER;

/// One 4 KiB-aligned page-table frame (512 x `u64` entries).
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct PageTable {
    /// Raw 64-bit page-table entries.
    pub entries: [u64; ENTRIES_PER_TABLE],
}

const _: () = assert!(core::mem::size_of::<PageTable>() == 4096);
const _: () = assert!(core::mem::align_of::<PageTable>() == 4096);

impl PageTable {
    /// Create a zeroed page-table frame.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            entries: [0; ENTRIES_PER_TABLE],
        }
    }

    /// Zero all entries in place.
    pub fn zero(&mut self) {
        self.entries.fill(0);
    }
}

/// Bump allocator over a contiguous slice of 4 KiB [`PageTable`] frames.
///
/// Tracks `base_pa` separately so host unit tests can simulate arbitrary
/// physical addresses while bare-metal code passes `tables.as_ptr() as u64`.
pub struct NptPool<'a> {
    tables: &'a mut [PageTable],
    base_pa: u64,
    used: usize,
}

impl<'a> NptPool<'a> {
    /// Wrap a contiguous frame slice starting at physical address `base_pa`.
    #[must_use]
    pub fn new(tables: &'a mut [PageTable], base_pa: u64) -> Self {
        Self {
            tables,
            base_pa,
            used: 0,
        }
    }

    /// Allocate one zeroed 4 KiB table frame and return its physical address.
    ///
    /// # Errors
    /// Returns [`MapError::OutOfPoolFrames`] when the pool is exhausted.
    pub fn alloc_zeroed(&mut self) -> Result<u64, MapError> {
        if self.used >= self.tables.len() {
            return Err(MapError::OutOfPoolFrames);
        }
        let idx = self.used;
        self.used += 1;
        self.tables[idx].zero();
        let offset = (idx as u64).saturating_mul(PAGE_SIZE);
        self.base_pa
            .checked_add(offset)
            .ok_or(MapError::InvalidTableAddress)
    }

    /// Convert a physical table address back into a slice index.
    fn index_of(&self, pa: u64) -> Option<usize> {
        if !pa.is_multiple_of(PAGE_SIZE) || pa < self.base_pa {
            return None;
        }
        let idx = ((pa - self.base_pa) / PAGE_SIZE) as usize;
        if idx < self.used { Some(idx) } else { None }
    }

    /// Borrow an allocated table immutably by physical address.
    #[must_use]
    pub fn table(&self, pa: u64) -> Option<&PageTable> {
        let idx = self.index_of(pa)?;
        self.tables.get(idx)
    }

    /// Borrow an allocated table mutably by physical address.
    pub fn table_mut(&mut self, pa: u64) -> Option<&mut PageTable> {
        let idx = self.index_of(pa)?;
        self.tables.get_mut(idx)
    }

    /// Number of 4 KiB frames allocated from this pool so far.
    #[must_use]
    pub const fn used_pages(&self) -> usize {
        self.used
    }
}

/// An NPT root pointer (physical address of the level-4 PML4 table).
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

/// Errors from NPT operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// Guest or host address was not aligned to the requested page size.
    UnalignedAddress,
    /// Backing [`NptPool`] ran out of 4 KiB table frames.
    OutOfPoolFrames,
    /// Referenced table physical address is outside the backing [`NptPool`].
    InvalidTableAddress,
    /// Attempted to unmap a page that is not mapped.
    NotMapped,
    /// Encountered a 2 MiB leaf entry while expecting a 4 KiB page table.
    LargePageConflict,
    /// Encountered a 4 KiB page table while attempting to install a 2 MiB leaf (HV-21).
    SmallPageConflict,
}

/// Fixed-capacity list of host-protected physical address ranges `[start, end)`
/// that MUST NEVER be mapped into any guest NPT (HV-02).
#[derive(Debug, Clone, Copy)]
pub struct ProtectedRanges {
    ranges: [(u64, u64); 32],
    len: usize,
}

impl Default for ProtectedRanges {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtectedRanges {
    /// Create an empty protected-range list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ranges: [(0, 0); 32],
            len: 0,
        }
    }

    /// Record a protected physical range `[base, base + size)`.
    #[must_use]
    pub fn add(&mut self, base: u64, size: u64) -> bool {
        if size == 0 || self.len >= self.ranges.len() {
            return false;
        }
        self.ranges[self.len] = (base, base.saturating_add(size));
        self.len += 1;
        true
    }

    /// `true` if `pa` falls inside any protected hypervisor/foreign range.
    #[must_use]
    pub fn contains(&self, pa: u64) -> bool {
        let mut i = 0;
        while i < self.len {
            let (start, end) = self.ranges[i];
            if pa >= start && pa < end {
                return true;
            }
            i += 1;
        }
        false
    }

    /// `true` if `[base, base + size)` overlaps any protected range.
    #[must_use]
    pub fn overlaps(&self, base: u64, size: u64) -> bool {
        let req_end = base.saturating_add(size);
        let mut i = 0;
        while i < self.len {
            let (start, end) = self.ranges[i];
            if base < end && req_end > start {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Extract 9-bit page-table indices `(pml4, pdpt, pd, pt)` for `addr`.
const fn indices(addr: u64) -> (usize, usize, usize, usize) {
    let pml4 = ((addr >> 39) & 0x1FF) as usize;
    let pdpt = ((addr >> 30) & 0x1FF) as usize;
    let pd = ((addr >> 21) & 0x1FF) as usize;
    let pt = ((addr >> 12) & 0x1FF) as usize;
    (pml4, pdpt, pd, pt)
}

/// Allocate a new zeroed NPT root (PML4) table.
///
/// # Errors
/// Returns [`MapError::OutOfPoolFrames`] if the pool has no free frames.
pub fn create_root(pool: &mut NptPool<'_>) -> Result<NptRoot, MapError> {
    let phys = pool.alloc_zeroed()?;
    Ok(NptRoot::new(phys))
}

/// Ensure intermediate entry `table_pa[index]` points to a valid child table.
fn ensure_next_table(pool: &mut NptPool<'_>, table_pa: u64, index: usize) -> Result<u64, MapError> {
    let entry = pool
        .table(table_pa)
        .ok_or(MapError::InvalidTableAddress)?
        .entries[index];
    if entry & npt_pte::VALID != 0 {
        if entry & npt_pte::PAGE_SIZE_BIT != 0 {
            return Err(MapError::LargePageConflict);
        }
        return Ok(entry & npt_pte::PA_MASK);
    }
    let child_pa = pool.alloc_zeroed()?;
    let table = pool
        .table_mut(table_pa)
        .ok_or(MapError::InvalidTableAddress)?;
    table.entries[index] = (child_pa & npt_pte::PA_MASK) | DIR_FLAGS;
    Ok(child_pa)
}

/// Map one 4 KiB guest physical page into a slot's NPT.
///
/// # Errors
/// Returns [`MapError`] on unaligned addresses, pool exhaustion, or a 2 MiB
/// huge-page conflict.
pub fn map_page_4k(
    pool: &mut NptPool<'_>,
    root: NptRoot,
    guest_pa: u64,
    host_pa: u64,
    flags: u64,
) -> Result<(), MapError> {
    if !guest_pa.is_multiple_of(PAGE_SIZE) || !host_pa.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedAddress);
    }
    let (i4, i3, i2, i1) = indices(guest_pa);
    let pdpt = ensure_next_table(pool, root.phys, i4)?;
    let pd = ensure_next_table(pool, pdpt, i3)?;
    let pt = ensure_next_table(pool, pd, i2)?;
    let table = pool.table_mut(pt).ok_or(MapError::InvalidTableAddress)?;
    table.entries[i1] = (host_pa & npt_pte::PA_MASK) | (flags | npt_pte::VALID | npt_pte::USER);
    Ok(())
}

/// Map one 2 MiB guest physical huge page into a slot's NPT.
///
/// # Errors
/// Returns [`MapError`] on unaligned addresses or pool exhaustion.
pub fn map_page_2m(
    pool: &mut NptPool<'_>,
    root: NptRoot,
    guest_pa: u64,
    host_pa: u64,
    flags: u64,
) -> Result<(), MapError> {
    if !guest_pa.is_multiple_of(LARGE_PAGE_SIZE) || !host_pa.is_multiple_of(LARGE_PAGE_SIZE) {
        return Err(MapError::UnalignedAddress);
    }
    let (i4, i3, i2, _) = indices(guest_pa);
    let pdpt = ensure_next_table(pool, root.phys, i4)?;
    let pd = ensure_next_table(pool, pdpt, i3)?;
    let table = pool.table_mut(pd).ok_or(MapError::InvalidTableAddress)?;
    // HV-21: never silently clobber an existing 4 KiB page table directory entry.
    if (table.entries[i2] & npt_pte::VALID) != 0
        && (table.entries[i2] & npt_pte::PAGE_SIZE_BIT) == 0
    {
        return Err(MapError::SmallPageConflict);
    }
    let aligned_pa = host_pa & !(LARGE_PAGE_SIZE - 1) & npt_pte::PA_MASK;
    table.entries[i2] =
        aligned_pa | (flags | npt_pte::VALID | npt_pte::USER | npt_pte::PAGE_SIZE_BIT);
    Ok(())
}

/// Identity-map `[start, start + size)` (`gpa == hpa`), automatically using
/// 2 MiB PDE huge pages for aligned interior spans and 4 KiB pages for edges.
///
/// # Errors
/// Returns [`MapError`] if `start` or `size` is not 4 KiB-aligned or the pool
/// runs out of frames.
pub fn map_identity_range(
    pool: &mut NptPool<'_>,
    root: NptRoot,
    start: u64,
    size: u64,
    flags: u64,
) -> Result<(), MapError> {
    if !start.is_multiple_of(PAGE_SIZE) || !size.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedAddress);
    }
    let end = start.saturating_add(size);
    let mut cur = start;
    while cur < end {
        if cur.is_multiple_of(LARGE_PAGE_SIZE) && end - cur >= LARGE_PAGE_SIZE {
            map_page_2m(pool, root, cur, cur, flags)?;
            cur += LARGE_PAGE_SIZE;
        } else {
            map_page_4k(pool, root, cur, cur, flags)?;
            cur += PAGE_SIZE;
        }
    }
    Ok(())
}

/// Unmap one 4 KiB guest physical page (clears its PTE).
///
/// Callers must issue a TLB flush (`TLB_CONTROL`) before resuming the guest.
///
/// # Errors
/// Returns [`MapError::NotMapped`] if absent or [`MapError::LargePageConflict`]
/// if covered by a 2 MiB huge page.
pub fn unmap_page_4k(pool: &mut NptPool<'_>, root: NptRoot, guest_pa: u64) -> Result<(), MapError> {
    if !guest_pa.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedAddress);
    }
    let (i4, i3, i2, i1) = indices(guest_pa);
    let pdpt_e = pool
        .table(root.phys)
        .ok_or(MapError::InvalidTableAddress)?
        .entries[i4];
    if pdpt_e & npt_pte::VALID == 0 {
        return Err(MapError::NotMapped);
    }
    let pd_e = pool
        .table(pdpt_e & npt_pte::PA_MASK)
        .ok_or(MapError::InvalidTableAddress)?
        .entries[i3];
    if pd_e & npt_pte::VALID == 0 {
        return Err(MapError::NotMapped);
    }
    let pt_e = pool
        .table(pd_e & npt_pte::PA_MASK)
        .ok_or(MapError::InvalidTableAddress)?
        .entries[i2];
    if pt_e & npt_pte::VALID == 0 {
        return Err(MapError::NotMapped);
    }
    if pt_e & npt_pte::PAGE_SIZE_BIT != 0 {
        return Err(MapError::LargePageConflict);
    }
    let pt = pool
        .table_mut(pt_e & npt_pte::PA_MASK)
        .ok_or(MapError::InvalidTableAddress)?;
    if pt.entries[i1] & npt_pte::VALID == 0 {
        return Err(MapError::NotMapped);
    }
    pt.entries[i1] = 0;
    Ok(())
}

/// Map a high physical MMIO window (e.g. GOP framebuffer above 512 GiB under
/// Resizable BAR on AM5) into an existing 1 GiB host identity `CR3` using one
/// extra PDPT page (HV-01).
pub fn map_host_cr3_high_1gib(
    pml4: &mut PageTable,
    extra_pdpt: &mut PageTable,
    extra_pdpt_pa: u64,
    phys_addr: u64,
) {
    let pml4_idx = ((phys_addr >> 39) & 0x1FF) as usize;
    if pml4_idx == 0 {
        return; // already covered by 0..512 GiB PDPT
    }
    let dir_flags = npt_pte::VALID | npt_pte::WRITABLE;
    let leaf_1g_flags = npt_pte::VALID | npt_pte::WRITABLE | npt_pte::PAGE_SIZE_BIT;
    if (pml4.entries[pml4_idx] & npt_pte::VALID) == 0 {
        *extra_pdpt = PageTable::zeroed();
        pml4.entries[pml4_idx] = (extra_pdpt_pa & npt_pte::PA_MASK) | dir_flags;
    }
    let pdpt_idx = ((phys_addr >> 30) & 0x1FF) as usize;
    let aligned_1g = phys_addr & !0x3FFF_FFFF & npt_pte::PA_MASK;
    extra_pdpt.entries[pdpt_idx] = aligned_1g | leaf_1g_flags;
}

/// Build a dedicated hypervisor host 4-level identity-mapped `CR3` covering
/// `0..512 GiB` using 1 GiB huge pages (`2` pages total: `PML4` + `PDPT`, HV-01).
///
/// Requires CPU support for `PDPE1GB` (`CPUID 0x8000_0001:EDX[26]`).
/// Returns the physical address of `pml4` suitable for loading into `CR3`.
#[must_use]
pub fn build_host_identity_cr3_1gib(
    pml4: &mut PageTable,
    pdpt: &mut PageTable,
    pml4_pa: u64,
    pdpt_pa: u64,
) -> u64 {
    *pml4 = PageTable::zeroed();
    *pdpt = PageTable::zeroed();
    let dir_flags = npt_pte::VALID | npt_pte::WRITABLE;
    let leaf_1g_flags = npt_pte::VALID | npt_pte::WRITABLE | npt_pte::PAGE_SIZE_BIT;
    pml4.entries[0] = (pdpt_pa & npt_pte::PA_MASK) | dir_flags;
    for (i, entry) in pdpt.entries.iter_mut().enumerate() {
        let pa = (i as u64) << 30; // 1 GiB per entry
        *entry = pa | leaf_1g_flags;
    }
    pml4_pa & npt_pte::PA_MASK
}

/// Build a dedicated hypervisor host 4-level identity-mapped `CR3` covering
/// `0..4 GiB` using 2 MiB huge pages (`6` pages total: `PML4` + `PDPT` + `4x PD`,
/// HV-01 fallback when `PDPE1GB` is unavailable).
#[must_use]
pub fn build_host_identity_cr3_2mib(tables: &mut [PageTable; 6], base_pa: u64) -> u64 {
    for t in tables.iter_mut() {
        *t = PageTable::zeroed();
    }
    let dir_flags = npt_pte::VALID | npt_pte::WRITABLE;
    let leaf_2m_flags = npt_pte::VALID | npt_pte::WRITABLE | npt_pte::PAGE_SIZE_BIT;
    let pdpt_pa = base_pa + PAGE_SIZE;
    tables[0].entries[0] = (pdpt_pa & npt_pte::PA_MASK) | dir_flags;
    for gb in 0..4usize {
        let pd_pa = base_pa + ((2 + gb) as u64) * PAGE_SIZE;
        tables[1].entries[gb] = (pd_pa & npt_pte::PA_MASK) | dir_flags;
        for (mb2, entry) in tables[2 + gb].entries.iter_mut().enumerate() {
            let pa = ((gb as u64) << 30) | ((mb2 as u64) << 21);
            *entry = pa | leaf_2m_flags;
        }
    }
    base_pa & npt_pte::PA_MASK
}

/// Translate a 64-bit guest virtual address (`guest_va`) through the guest's
/// 4-level x86-64 page tables rooted at `guest_cr3` using caller-provided
/// `read_u64(gpa) -> Option<u64>` (NEW-12: fallback when SVM Decode Assists is
/// unavailable, e.g. QEMU TCG).
#[must_use]
pub fn translate_guest_va_4level<F>(guest_cr3: u64, guest_va: u64, read_u64: F) -> Option<u64>
where
    F: Fn(u64) -> Option<u64>,
{
    let (i4, i3, i2, i1) = indices(guest_va);
    let pml4_base = guest_cr3 & npt_pte::PA_MASK;
    let pml4e = read_u64(pml4_base + (i4 as u64) * 8)?;
    if pml4e & npt_pte::VALID == 0 {
        return None;
    }
    let pdpt_base = pml4e & npt_pte::PA_MASK;
    let pdpte = read_u64(pdpt_base + (i3 as u64) * 8)?;
    if pdpte & npt_pte::VALID == 0 {
        return None;
    }
    if pdpte & npt_pte::PAGE_SIZE_BIT != 0 {
        let base = pdpte & !0x3FFF_FFFF & npt_pte::PA_MASK;
        return Some(base | (guest_va & 0x3FFF_FFFF));
    }
    let pd_base = pdpte & npt_pte::PA_MASK;
    let pde = read_u64(pd_base + (i2 as u64) * 8)?;
    if pde & npt_pte::VALID == 0 {
        return None;
    }
    if pde & npt_pte::PAGE_SIZE_BIT != 0 {
        let base = pde & !(LARGE_PAGE_SIZE - 1) & npt_pte::PA_MASK;
        return Some(base | (guest_va & (LARGE_PAGE_SIZE - 1)));
    }
    let pt_base = pde & npt_pte::PA_MASK;
    let pte = read_u64(pt_base + (i1 as u64) * 8)?;
    if pte & npt_pte::VALID == 0 {
        return None;
    }
    Some((pte & npt_pte::PA_MASK) | (guest_va & (PAGE_SIZE - 1)))
}

/// Software walk of a guest physical address through `root`.
///
/// Returns `Some(host_pa)` only when `VALID` and `USER` are set at every
/// traversed level (matching AMD hardware NPT enforcement).
#[must_use]
pub fn translate(pool: &NptPool<'_>, root: NptRoot, guest_pa: u64) -> Option<u64> {
    let required = npt_pte::VALID | npt_pte::USER;
    let (i4, i3, i2, i1) = indices(guest_pa);

    let pml4e = pool.table(root.phys)?.entries[i4];
    if pml4e & required != required {
        return None;
    }
    let pdpte = pool.table(pml4e & npt_pte::PA_MASK)?.entries[i3];
    if pdpte & required != required {
        return None;
    }
    if pdpte & npt_pte::PAGE_SIZE_BIT != 0 {
        let base = pdpte & !0x3FFF_FFFF & npt_pte::PA_MASK;
        return Some(base | (guest_pa & 0x3FFF_FFFF));
    }
    let pde = pool.table(pdpte & npt_pte::PA_MASK)?.entries[i2];
    if pde & required != required {
        return None;
    }
    if pde & npt_pte::PAGE_SIZE_BIT != 0 {
        let base = pde & !(LARGE_PAGE_SIZE - 1) & npt_pte::PA_MASK;
        return Some(base | (guest_pa & (LARGE_PAGE_SIZE - 1)));
    }
    let pte = pool.table(pde & npt_pte::PA_MASK)?.entries[i1];
    if pte & required != required {
        return None;
    }
    Some((pte & npt_pte::PA_MASK) | (guest_pa & (PAGE_SIZE - 1)))
}

/// Build a 3-page (12 KiB) guest-side x86-64 identity page table covering
/// `0..1 GiB` using 512 x 2 MiB huge pages.
///
/// Placed inside each guest slot's own RAM so the guest's page-table walks
/// stay completely inside its own NPT. Returns the guest `CR3` address
/// (`base_pa`).
pub fn build_guest_identity_pt(tables: &mut [PageTable; 3], base_pa: u64) -> u64 {
    tables[0].zero();
    tables[1].zero();
    tables[2].zero();

    let pdpt_pa = base_pa + PAGE_SIZE;
    let pd_pa = base_pa + 2 * PAGE_SIZE;
    let flags = npt_pte::VALID | npt_pte::WRITABLE;

    tables[0].entries[0] = (pdpt_pa & npt_pte::PA_MASK) | flags;
    tables[1].entries[0] = (pd_pa & npt_pte::PA_MASK) | flags;
    for (i, entry) in tables[2]
        .entries
        .iter_mut()
        .enumerate()
        .take(ENTRIES_PER_TABLE)
    {
        let pa = (i as u64) * LARGE_PAGE_SIZE;
        *entry = pa | flags | npt_pte::PAGE_SIZE_BIT;
    }
    base_pa
}

/// Build a 6-page (24 KiB) guest-side x86-64 identity page table covering
/// `0..4 GiB` (1 PML4 + 1 PDPT + 4 PD tables of 512 x 2 MiB huge pages).
///
/// Covers low RAM, high RAM below 4 GiB, and PCIe ECAM MMIO (e.g. `0xE000_0000`
/// on QEMU Q35) while keeping all guest page tables inside the guest's slot.
pub fn build_guest_identity_pt_4gib(tables: &mut [PageTable; 6], base_pa: u64) -> u64 {
    for table in tables.iter_mut() {
        table.zero();
    }

    let pdpt_pa = base_pa + PAGE_SIZE;
    let flags = npt_pte::VALID | npt_pte::WRITABLE;

    tables[0].entries[0] = (pdpt_pa & npt_pte::PA_MASK) | flags;
    for gib in 0..4usize {
        let pd_pa = base_pa + ((2 + gib) as u64) * PAGE_SIZE;
        tables[1].entries[gib] = (pd_pa & npt_pte::PA_MASK) | flags;
        let gib_base = (gib as u64) * (1024 * 1024 * 1024);
        for (i, entry) in tables[2 + gib]
            .entries
            .iter_mut()
            .enumerate()
            .take(ENTRIES_PER_TABLE)
        {
            let pa = gib_base + (i as u64) * LARGE_PAGE_SIZE;
            *entry = pa | flags | npt_pte::PAGE_SIZE_BIT;
        }
    }
    base_pa
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_PA: u64 = 0x1000_0000;

    #[test]
    fn constants_match_amd_layout() {
        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(LARGE_PAGE_SIZE, 2 * 1024 * 1024);
        assert_eq!(NPT_LEVELS, 4);
        assert_eq!(npt_pte::VALID, 1);
        assert_eq!(npt_pte::USER, 1 << 2);
        assert_eq!(npt_pte::PAGE_SIZE_BIT, 1 << 7);
        assert_eq!(npt_pte::NO_EXECUTE, 1 << 63);
    }

    #[test]
    fn map_translate_and_unmap_4k_sets_user_on_all_levels() {
        let mut frames = vec![PageTable::zeroed(); 8];
        let mut pool = NptPool::new(&mut frames, BASE_PA);
        let root = create_root(&mut pool).unwrap();

        map_page_4k(&mut pool, root, 0x20_0000, 0x50_0000, GUEST_RAM_FLAGS).unwrap();
        assert_eq!(translate(&pool, root, 0x20_0123), Some(0x50_0123));
        assert_eq!(translate(&pool, root, 0x20_1000), None);

        unmap_page_4k(&mut pool, root, 0x20_0000).unwrap();
        assert_eq!(translate(&pool, root, 0x20_0000), None);
        assert_eq!(
            unmap_page_4k(&mut pool, root, 0x20_0000),
            Err(MapError::NotMapped)
        );
    }

    #[test]
    fn map_2m_huge_page_translates_offsets() {
        let mut frames = vec![PageTable::zeroed(); 8];
        let mut pool = NptPool::new(&mut frames, BASE_PA);
        let root = create_root(&mut pool).unwrap();

        map_page_2m(&mut pool, root, 0x40_0000, 0x80_0000, GUEST_RAM_FLAGS).unwrap();
        assert_eq!(translate(&pool, root, 0x40_0000), Some(0x80_0000));
        assert_eq!(translate(&pool, root, 0x5F_FABC), Some(0x9F_FABC));
        assert_eq!(
            unmap_page_4k(&mut pool, root, 0x40_0000),
            Err(MapError::LargePageConflict)
        );
    }

    #[test]
    fn identity_range_maps_unaligned_64mib_slot_compactly() {
        let mut frames = vec![PageTable::zeroed(); 16];
        let mut pool = NptPool::new(&mut frames, BASE_PA);
        let root = create_root(&mut pool).unwrap();

        let slot_base = 0x7F6_C000;
        let slot_size = 64 * 1024 * 1024;
        map_identity_range(&mut pool, root, slot_base, slot_size, GUEST_RAM_FLAGS).unwrap();

        // Boundaries inside the slot translate 1:1.
        assert_eq!(translate(&pool, root, slot_base), Some(slot_base));
        assert_eq!(
            translate(&pool, root, slot_base + 0x200_000),
            Some(slot_base + 0x200_000)
        );
        assert_eq!(
            translate(&pool, root, slot_base + slot_size - 1),
            Some(slot_base + slot_size - 1)
        );

        // One byte outside either edge is unmapped.
        assert_eq!(translate(&pool, root, slot_base - 1), None);
        assert_eq!(translate(&pool, root, slot_base + slot_size), None);

        // Compact table usage (2 MiB pages for the aligned interior).
        assert!(pool.used_pages() <= 8, "used {} pages", pool.used_pages());
    }

    #[test]
    fn rejects_unaligned_addresses() {
        let mut frames = vec![PageTable::zeroed(); 4];
        let mut pool = NptPool::new(&mut frames, BASE_PA);
        let root = create_root(&mut pool).unwrap();

        assert_eq!(
            map_page_4k(&mut pool, root, 0x1001, 0x2000, GUEST_RAM_FLAGS),
            Err(MapError::UnalignedAddress)
        );
        assert_eq!(
            map_page_2m(&mut pool, root, 0x1000, 0x20_0000, GUEST_RAM_FLAGS),
            Err(MapError::UnalignedAddress)
        );
    }

    #[test]
    fn build_guest_identity_pt_covers_1gib() {
        let mut tables = [PageTable::zeroed(); 3];
        let cr3 = build_guest_identity_pt(&mut tables, 0x0400_0000);
        assert_eq!(cr3, 0x0400_0000);
        assert_eq!(tables[0].entries[0], 0x0400_1000 | 0x3);
        assert_eq!(tables[1].entries[0], 0x0400_2000 | 0x3);
        assert_eq!(tables[2].entries[0], 0x83);
        assert_eq!(tables[2].entries[511], (511 * LARGE_PAGE_SIZE) | 0x83);
    }

    #[test]
    fn build_guest_identity_pt_4gib_covers_ecam_mmio() {
        let mut tables = [PageTable::zeroed(); 6];
        let cr3 = build_guest_identity_pt_4gib(&mut tables, 0x0400_0000);
        assert_eq!(cr3, 0x0400_0000);
        assert_eq!(tables[1].entries[3], 0x0400_5000 | 0x3);
        // 0xE000_0000 = 3 GiB + 512 MiB => PD index 256 inside gib=3 (tables[5]).
        assert_eq!(tables[5].entries[256], 0xE000_0000 | 0x83);
    }

    #[test]
    fn low_1mib_shadow_has_zero_physical_aliasing_with_slot_ram() {
        // NEW-01: verify that private low-1 MiB shadow backed by [slot_base + 1MiB, +2MiB)
        // never aliases with any E820 RAM address when [slot_base + 1MiB, +2MiB) is unmapped.
        let mut frames = vec![PageTable::zeroed(); 32];
        let mut pool = NptPool::new(&mut frames, BASE_PA);
        let root = create_root(&mut pool).unwrap();

        let slot_base = 0x1000_0000u64;
        let slot_size = 0x0400_0000u64; // 64 MiB
        let low_hpa = slot_base + 0x10_0000;

        for pg in 0..256u64 {
            let gpa = pg * PAGE_SIZE;
            map_page_4k(&mut pool, root, gpa, low_hpa + gpa, GUEST_RAM_FLAGS).unwrap();
        }
        map_identity_range(&mut pool, root, slot_base, 0x10_0000, GUEST_RAM_FLAGS).unwrap();
        map_identity_range(
            &mut pool,
            root,
            slot_base + 0x20_0000,
            slot_size - 0x20_0000,
            GUEST_RAM_FLAGS,
        )
        .unwrap();

        // Low GPA 0x8000 maps to low_hpa + 0x8000.
        assert_eq!(translate(&pool, root, 0x8000), Some(low_hpa + 0x8000));
        // Identity GPA slot_base + 0x108000 MUST be unmapped (no double-mapping).
        assert_eq!(translate(&pool, root, low_hpa + 0x8000), None);
        // Low slot metadata [slot_base, +1 MiB) and kernel RAM [slot_base + 2 MiB, ..) map 1:1.
        assert_eq!(translate(&pool, root, slot_base), Some(slot_base));
        assert_eq!(
            translate(&pool, root, slot_base + 0x20_0000),
            Some(slot_base + 0x20_0000)
        );
    }

    #[test]
    fn separate_slot_npt_pools_isolate_exhaustion_and_protected_real_map() {
        // NEW-11: exhausting Slot 1's NPT pool must not affect Slot 2's NPT pool.
        let mut frames = vec![PageTable::zeroed(); 16];
        let (f1, f2) = frames.split_at_mut(8);
        let mut pool1 = NptPool::new(f1, BASE_PA);
        let mut pool2 = NptPool::new(f2, BASE_PA + 8 * PAGE_SIZE);
        let root1 = create_root(&mut pool1).unwrap();
        let root2 = create_root(&mut pool2).unwrap();

        // Exhaust pool1 completely.
        let mut exhausted = false;
        for i in 0..16u64 {
            let gpa = (i + 1) * 0x80_0000_0000; // distinct PML4 entries
            if map_page_4k(&mut pool1, root1, gpa, gpa, GUEST_RAM_FLAGS).is_err() {
                exhausted = true;
                break;
            }
        }
        assert!(exhausted);
        // pool2 still maps cleanly!
        map_page_4k(&mut pool2, root2, 0x2000_0000, 0x2000_0000, GUEST_RAM_FLAGS).unwrap();
        assert_eq!(translate(&pool2, root2, 0x2000_0000), Some(0x2000_0000));

        // HV-02 REAL order: skip 2 MiB chunks overlapping hv_protected, map neighbors at 4 KiB.
        let mut prot = ProtectedRanges::new();
        assert!(prot.add(0x0040_1000, PAGE_SIZE));
        let mut real_frames = vec![PageTable::zeroed(); 16];
        let mut rpool = NptPool::new(&mut real_frames, BASE_PA);
        let rroot = create_root(&mut rpool).unwrap();
        for chunk in 0..4u64 {
            let addr = chunk * LARGE_PAGE_SIZE;
            if !prot.overlaps(addr, LARGE_PAGE_SIZE) {
                map_identity_range(&mut rpool, rroot, addr, LARGE_PAGE_SIZE, GUEST_RAM_FLAGS)
                    .unwrap();
            }
        }
        assert_eq!(translate(&rpool, rroot, 0x0040_1000), None); // protected!
        assert_eq!(translate(&rpool, rroot, 0x0020_0000), Some(0x0020_0000)); // normal RAM mapped
        // Neighboring non-protected 4 KiB page maps lazily without touching protected page.
        map_page_4k(&mut rpool, rroot, 0x0040_2000, 0x0040_2000, GUEST_RAM_FLAGS).unwrap();
        assert_eq!(translate(&rpool, rroot, 0x0040_2000), Some(0x0040_2000));
        assert_eq!(translate(&rpool, rroot, 0x0040_1000), None);
    }

    #[test]
    fn translates_high_canonical_linux_va_through_guest_4level_pt() {
        // NEW-12: verify high-canonical Linux kernel RIP (0xFFFF_FFFF_8100_0123)
        // translates to physical address via guest CR3 4-level page tables.
        let mut tables = [PageTable::zeroed(); 4];
        let base = 0x1000_0000u64;
        // VA 0xFFFF_FFFF_8100_0123 => i4=511, i3=510, i2=8, offset=0x123 (2 MiB page)
        tables[0].entries[511] = (base + PAGE_SIZE) | npt_pte::VALID;
        tables[1].entries[510] = (base + 2 * PAGE_SIZE) | npt_pte::VALID;
        tables[2].entries[8] = 0x1200_0000 | npt_pte::VALID | npt_pte::PAGE_SIZE_BIT;

        let pa = translate_guest_va_4level(base, 0xFFFF_FFFF_8100_0123, |gpa| {
            let off = gpa.checked_sub(base)?;
            let idx = (off / PAGE_SIZE) as usize;
            let entry = ((off % PAGE_SIZE) / 8) as usize;
            tables.get(idx).map(|t| t.entries[entry])
        });
        assert_eq!(pa, Some(0x1200_0123));
    }

    #[test]
    fn host_identity_cr3_builders_map_512gib_1g_and_4gib_2m() {
        // 1 GiB builder (0..512 GiB)
        let mut pml4 = PageTable::zeroed();
        let mut pdpt = PageTable::zeroed();
        let base = 0x0010_0000u64;
        let cr3 = build_host_identity_cr3_1gib(&mut pml4, &mut pdpt, base, base + PAGE_SIZE);
        assert_eq!(cr3, base);
        assert_eq!(pml4.entries[0] & npt_pte::PA_MASK, base + PAGE_SIZE);
        assert_eq!(
            pdpt.entries[0],
            npt_pte::VALID | npt_pte::WRITABLE | npt_pte::PAGE_SIZE_BIT
        );
        assert_eq!(
            pdpt.entries[511] & !0x3FFF_FFFF & npt_pte::PA_MASK,
            511u64 << 30
        );

        // HV-01: map high Resizable BAR GOP framebuffer above 512 GiB (e.g. 0xFC00_0000_0000)
        let mut high_pdpt = PageTable::zeroed();
        let high_fb = 0x0000_00FC_0000_0000u64; // > 512 GiB (pml4_idx = 1)
        map_host_cr3_high_1gib(&mut pml4, &mut high_pdpt, base + 2 * PAGE_SIZE, high_fb);
        let pml4_idx = ((high_fb >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((high_fb >> 30) & 0x1FF) as usize;
        assert_eq!(
            pml4.entries[pml4_idx] & npt_pte::PA_MASK,
            base + 2 * PAGE_SIZE
        );
        assert_eq!(
            high_pdpt.entries[pdpt_idx] & !0x3FFF_FFFF & npt_pte::PA_MASK,
            high_fb
        );

        // 2 MiB fallback builder (0..4 GiB)
        let mut tables = [PageTable::zeroed(); 6];
        let cr3_2m = build_host_identity_cr3_2mib(&mut tables, base);
        assert_eq!(cr3_2m, base);
        let pa = translate_guest_va_4level(cr3_2m, 0xE000_1234, |gpa| {
            let off = gpa.checked_sub(base)?;
            let idx = (off / PAGE_SIZE) as usize;
            let entry = ((off % PAGE_SIZE) / 8) as usize;
            tables.get(idx).map(|t| t.entries[entry])
        });
        assert_eq!(pa, Some(0xE000_1234));
    }
}
