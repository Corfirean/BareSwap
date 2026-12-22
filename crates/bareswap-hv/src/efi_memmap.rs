// SPDX-License-Identifier: MIT OR Apache-2.0

//! In-place retyping of a UEFI memory map returned by `GetMemoryMap` (HV-01).
//!
//! In real-OS Blue-Pill mode the hypervisor image itself is still loaded as
//! `EfiLoaderCode`. An OS loader treats that type as free once it exits boot
//! services, so the OS would reuse the hypervisor's code and statics. The
//! UEFI app hooks `GetMemoryMap` and calls [`reserve_range_in_memory_map`] so
//! every map the OS sees reports the image as `EfiReservedMemoryType`.
//!
//! Pure function over a byte buffer: host-tested, no firmware access.

/// `EfiReservedMemoryType`.
pub const EFI_RESERVED_MEMORY_TYPE: u32 = 0;
/// `EfiLoaderCode`.
pub const EFI_LOADER_CODE: u32 = 1;
/// `EfiLoaderData`.
pub const EFI_LOADER_DATA: u32 = 2;
/// `EfiBootServicesCode`.
pub const EFI_BOOT_SERVICES_CODE: u32 = 3;
/// `EfiBootServicesData`.
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
/// `EfiConventionalMemory`.
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;

/// Minimum size of an `EFI_MEMORY_DESCRIPTOR` (version 1).
pub const MIN_DESC_SIZE: usize = 40;
const PAGE: u64 = 4096;

/// Types an OS reclaims after `ExitBootServices` (only these are retyped).
#[must_use]
pub const fn is_reclaimable(ty: u32) -> bool {
    matches!(
        ty,
        EFI_LOADER_CODE
            | EFI_LOADER_DATA
            | EFI_BOOT_SERVICES_CODE
            | EFI_BOOT_SERVICES_DATA
            | EFI_CONVENTIONAL_MEMORY
    )
}

/// Error from [`reserve_range_in_memory_map`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemMapError {
    /// The caller's buffer is too small for the split descriptors; carries
    /// the byte size the firmware call must report instead.
    BufferTooSmall(usize),
    /// Descriptor size, map size or range is malformed.
    Invalid,
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn wr_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Pieces a descriptor `[start, end)` of type `ty` splits into around the
/// reserved range `[rs, re)`: up to three `(start, end, type)` tuples.
fn split(start: u64, end: u64, ty: u32, rs: u64, re: u64) -> ([(u64, u64, u32); 3], usize) {
    let mut out = [(0, 0, 0); 3];
    if !is_reclaimable(ty) || re <= start || rs >= end {
        out[0] = (start, end, ty);
        return (out, 1);
    }
    let mut n = 0;
    if start < rs {
        out[n] = (start, rs, ty);
        n += 1;
    }
    out[n] = (start.max(rs), end.min(re), EFI_RESERVED_MEMORY_TYPE);
    n += 1;
    if re < end {
        out[n] = (re, end, ty);
        n += 1;
    }
    (out, n)
}

/// Retype `[base, base + len)` to `EfiReservedMemoryType` in the memory map
/// `buf[..map_size]` (descriptors of `desc_size` bytes), splitting partially
/// covered descriptors. Returns the new map size.
///
/// `buf.len()` is the capacity the OS gave `GetMemoryMap`. When splitting
/// needs more room, returns [`MemMapError::BufferTooSmall`] with the size to
/// report so the OS retries with a bigger buffer (standard UEFI protocol).
///
/// # Errors
/// [`MemMapError::Invalid`] for misaligned or malformed input,
/// [`MemMapError::BufferTooSmall`] as above.
pub fn reserve_range_in_memory_map(
    buf: &mut [u8],
    map_size: usize,
    desc_size: usize,
    base: u64,
    len: u64,
) -> Result<usize, MemMapError> {
    if desc_size < MIN_DESC_SIZE
        || desc_size % 8 != 0
        || !map_size.is_multiple_of(desc_size)
        || map_size > buf.len()
        || !base.is_multiple_of(PAGE)
        || len == 0
        || !len.is_multiple_of(PAGE)
    {
        return Err(MemMapError::Invalid);
    }
    let Some(re) = base.checked_add(len) else {
        return Err(MemMapError::Invalid);
    };
    let count = map_size / desc_size;

    // Pass 1: how many extra descriptors are needed.
    let mut extra = 0usize;
    for i in 0..count {
        let off = i * desc_size;
        let ty = rd_u32(buf, off);
        let start = rd_u64(buf, off + 8);
        let pages = rd_u64(buf, off + 24);
        let Some(end) = pages.checked_mul(PAGE).and_then(|b| start.checked_add(b)) else {
            return Err(MemMapError::Invalid);
        };
        let (_, n) = split(start, end, ty, base, re);
        extra += n - 1;
    }
    let new_size = map_size + extra * desc_size;
    if new_size > buf.len() {
        return Err(MemMapError::BufferTooSmall(new_size));
    }

    // Pass 2: rewrite back to front so no unread descriptor is overwritten
    // (the write cursor never falls behind the read cursor).
    let mut out_end = new_size;
    for i in (0..count).rev() {
        let off = i * desc_size;
        let mut desc = [0u8; 128];
        let copy = desc_size.min(desc.len());
        desc[..copy].copy_from_slice(&buf[off..off + copy]);
        let ty = rd_u32(&desc, 0);
        let start = rd_u64(&desc, 8);
        let virt = rd_u64(&desc, 16);
        let pages = rd_u64(&desc, 24);
        let end = start + pages * PAGE;
        let (pieces, n) = split(start, end, ty, base, re);
        if n == 1 && pieces[0].2 == ty {
            out_end -= desc_size;
            if out_end != off {
                buf.copy_within(off..off + desc_size, out_end);
            }
            continue;
        }
        for &(ps, pe, pt) in pieces[..n].iter().rev() {
            out_end -= desc_size;
            let o = out_end;
            buf[o..o + copy].copy_from_slice(&desc[..copy]);
            wr_u32(buf, o, pt);
            wr_u64(buf, o + 8, ps);
            wr_u64(buf, o + 16, virt.wrapping_add(ps - start));
            wr_u64(buf, o + 24, (pe - ps) / PAGE);
        }
    }
    debug_assert_eq!(out_end, 0);
    Ok(new_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DS: usize = 48;

    fn map(descs: &[(u32, u64, u64)], capacity: usize) -> Vec<u8> {
        let mut v = vec![0u8; capacity * DS];
        for (i, &(ty, start, pages)) in descs.iter().enumerate() {
            let o = i * DS;
            wr_u32(&mut v, o, ty);
            wr_u64(&mut v, o + 8, start);
            wr_u64(&mut v, o + 24, pages);
            wr_u64(&mut v, o + 32, 0xF); // attributes preserved
        }
        v
    }

    fn read(v: &[u8], size: usize) -> Vec<(u32, u64, u64, u64)> {
        (0..size / DS)
            .map(|i| {
                let o = i * DS;
                (
                    rd_u32(v, o),
                    rd_u64(v, o + 8),
                    rd_u64(v, o + 24),
                    rd_u64(v, o + 32),
                )
            })
            .collect()
    }

    #[test]
    fn exact_descriptor_is_retyped_in_place() {
        let mut v = map(&[(7, 0, 16), (1, 0x10000, 4), (7, 0x14000, 8)], 3);
        let n = reserve_range_in_memory_map(&mut v, 3 * DS, DS, 0x10000, 0x4000).unwrap();
        assert_eq!(n, 3 * DS);
        assert_eq!(read(&v, n)[1], (0, 0x10000, 4, 0xF));
        assert_eq!(read(&v, n)[0].0, 7);
        assert_eq!(read(&v, n)[2].0, 7);
    }

    #[test]
    fn merged_loader_code_descriptor_is_split_in_three() {
        // Image at 0x12000..0x14000 inside a larger LoaderCode block.
        let mut v = map(&[(7, 0, 16), (1, 0x10000, 8), (7, 0x18000, 8)], 5);
        let n = reserve_range_in_memory_map(&mut v, 3 * DS, DS, 0x12000, 0x2000).unwrap();
        assert_eq!(n, 5 * DS);
        assert_eq!(
            read(&v, n),
            vec![
                (7, 0, 16, 0xF),
                (1, 0x10000, 2, 0xF),
                (0, 0x12000, 2, 0xF),
                (1, 0x14000, 4, 0xF),
                (7, 0x18000, 8, 0xF),
            ]
        );
    }

    #[test]
    fn range_spanning_descriptors_and_non_reclaimable_types() {
        // Range covers end of LoaderData, a RuntimeCode block (5, untouched) and
        // the start of LoaderCode.
        let mut v = map(&[(2, 0, 4), (5, 0x4000, 2), (1, 0x6000, 4)], 6);
        let n = reserve_range_in_memory_map(&mut v, 3 * DS, DS, 0x2000, 0x6000).unwrap();
        assert_eq!(
            read(&v, n),
            vec![
                (2, 0, 2, 0xF),
                (0, 0x2000, 2, 0xF),
                (5, 0x4000, 2, 0xF),
                (0, 0x6000, 2, 0xF),
                (1, 0x8000, 2, 0xF),
            ]
        );
    }

    #[test]
    fn too_small_buffer_reports_required_size_and_leaves_map_intact() {
        let mut v = map(&[(1, 0x10000, 8)], 1);
        let before = v.clone();
        assert_eq!(
            reserve_range_in_memory_map(&mut v, DS, DS, 0x12000, 0x2000),
            Err(MemMapError::BufferTooSmall(3 * DS))
        );
        assert_eq!(v, before);
    }

    #[test]
    fn malformed_input_is_rejected() {
        let mut v = map(&[(1, 0x10000, 8)], 2);
        assert_eq!(
            reserve_range_in_memory_map(&mut v, DS, 24, 0x10000, 0x1000),
            Err(MemMapError::Invalid)
        );
        assert_eq!(
            reserve_range_in_memory_map(&mut v, DS, DS, 0x10001, 0x1000),
            Err(MemMapError::Invalid)
        );
        assert_eq!(
            reserve_range_in_memory_map(&mut v, DS, DS, 0x10000, 0),
            Err(MemMapError::Invalid)
        );
        assert_eq!(
            reserve_range_in_memory_map(&mut v, 3 * DS, DS, 0x10000, 0x1000),
            Err(MemMapError::Invalid)
        );
    }

    #[test]
    fn untouched_map_is_unchanged() {
        let mut v = map(&[(7, 0, 16), (1, 0x10000, 4)], 2);
        let before = v.clone();
        let n = reserve_range_in_memory_map(&mut v, 2 * DS, DS, 0x40000, 0x1000).unwrap();
        assert_eq!(n, 2 * DS);
        assert_eq!(v, before);
    }
}
