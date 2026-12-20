// SPDX-License-Identifier: MIT OR Apache-2.0

//! Linux x86-64 64-bit boot protocol (`bzImage` / `boot_params`) builder.
//!
//! Pure `no_std` parser and zero-page constructor following
//! `Documentation/arch/x86/boot.rst` and `arch/x86/include/uapi/asm/bootparam.h`.
//! Used to launch a real 64-bit Linux kernel inside an isolated BareSwap RAM
//! slot under AMD-V (`startup_64` at `kernel_load_pa + 0x200`, `RSI = boot_params_pa`).

use crate::slot::SlotExtent;
use crate::svm::{GuestRegs, HostState, Vmcb, init_long_mode_vmcb};

/// Size of the Linux `boot_params` ("zero page") structure.
pub const BOOT_PARAMS_SIZE: usize = 4096;

/// Entry offset from `kernel_load_pa` for the 64-bit Linux entry point
/// (`startup_64` per `Documentation/arch/x86/boot.rst`).
pub const STARTUP_64_OFFSET: u64 = 0x200;

/// Expected `boot_flag` at offset `0x1FE`.
pub const BOOT_FLAG_MAGIC: u16 = 0xAA55;
/// Expected `header` magic `"HdrS"` at offset `0x202`.
pub const HEADER_MAGIC: u32 = u32::from_le_bytes(*b"HdrS");
/// Minimum boot protocol version supporting `xloadflags` (`2.12`).
pub const MIN_PROTOCOL_VERSION: u16 = 0x020C;

/// `xloadflags` bit 0: kernel has the legacy 64-bit entry point at `0x200`.
pub const XLF_KERNEL_64: u16 = 1 << 0;
/// `loadflags` bit 0: protected-mode kernel loaded at `0x10_0000` or higher.
pub const LOADED_HIGH: u8 = 1 << 0;
/// `loadflags` bit 7: `heap_end_ptr` is valid.
pub const CAN_USE_HEAP: u8 = 1 << 7;
/// `type_of_loader`: custom / unregistered bootloader.
pub const LOADER_TYPE_CUSTOM: u8 = 0xFF;

/// Linux `boot_params` field offsets (`bootparam.h`).
pub mod offsets {
    /// `u8` count of E820 entries.
    pub const E820_ENTRIES: usize = 0x1E8;
    /// `u8` number of 512-byte setup sectors (0 means 4).
    pub const SETUP_SECTS: usize = 0x1F1;
    /// `u16` `0xAA55`.
    pub const BOOT_FLAG: usize = 0x1FE;
    /// `u32` `"HdrS"`.
    pub const HEADER: usize = 0x202;
    /// `u16` boot protocol version.
    pub const VERSION: usize = 0x206;
    /// `u8` bootloader id.
    pub const TYPE_OF_LOADER: usize = 0x210;
    /// `u8` load flags.
    pub const LOADFLAGS: usize = 0x211;
    /// `u32` 32-bit/relocated kernel load address.
    pub const CODE32_START: usize = 0x214;
    /// `u32` initrd physical address.
    pub const RAMDISK_IMAGE: usize = 0x218;
    /// `u32` initrd size in bytes.
    pub const RAMDISK_SIZE: usize = 0x21C;
    /// `u16` heap end pointer.
    pub const HEAP_END_PTR: usize = 0x224;
    /// `u32` physical address of NUL-terminated kernel command line.
    pub const CMD_LINE_PTR: usize = 0x228;
    /// `u32` required physical alignment for relocatable kernels.
    pub const KERNEL_ALIGNMENT: usize = 0x230;
    /// `u8` non-zero if kernel is relocatable.
    pub const RELOCATABLE_KERNEL: usize = 0x234;
    /// `u16` extended load flags (`XLF_*`).
    pub const XLOADFLAGS: usize = 0x236;
    /// `u32` maximum command line length.
    pub const CMDLINE_SIZE: usize = 0x238;
    /// `u32` linear memory required by the kernel during boot.
    pub const INIT_SIZE: usize = 0x260;
    /// Start of the 128-entry E820 table (20 bytes each).
    pub const E820_TABLE: usize = 0x2D0;
}

/// Maximum number of E820 entries in `boot_params.e820_table`.
pub const MAX_BOOT_E820_ENTRIES: usize = 128;

/// E820 usable RAM type.
pub const E820_RAM: u32 = 1;
/// E820 reserved memory type.
pub const E820_RESERVED: u32 = 2;

/// Parsed metadata from a Linux `bzImage` setup header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BzImageInfo {
    /// Boot protocol version (e.g. `0x020F` = 2.15).
    pub version: u16,
    /// Byte offset inside the `bzImage` where the protected-mode kernel begins.
    pub payload_offset: usize,
    /// Size of the protected-mode kernel payload in bytes.
    pub payload_size: usize,
    /// Required load alignment (at least 2 MiB for 64-bit relocatable kernels).
    pub kernel_alignment: u64,
    /// Total runtime memory footprint needed during decompression/init.
    pub init_size: u64,
    /// Whether the kernel supports relocation to an arbitrary aligned slot base.
    pub relocatable: bool,
    /// Whether the kernel supports the 64-bit entry point (`startup_64`).
    pub supports_64bit_entry: bool,
}

/// Errors returned while validating a Linux `bzImage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BzImageError {
    /// Image is too small to contain a valid setup header or payload.
    TooSmall,
    /// Missing `0xAA55` boot flag or `"HdrS"` magic.
    BadMagic,
    /// Boot protocol version is older than `2.12`.
    UnsupportedVersion(u16),
    /// Kernel lacks `XLF_KERNEL_64` (cannot enter directly in 64-bit long mode).
    Not64BitCapable,
    /// Kernel, cmdline, or initrd physical address exceeds 4 GiB (`u32::MAX`) (HV-21).
    AddressAbove4Gib,
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Parse and validate a Linux `bzImage` header from `image`.
pub fn parse_bzimage(image: &[u8]) -> Result<BzImageInfo, BzImageError> {
    if image.len() < 0x268 {
        return Err(BzImageError::TooSmall);
    }
    if read_u16(image, offsets::BOOT_FLAG) != BOOT_FLAG_MAGIC
        || read_u32(image, offsets::HEADER) != HEADER_MAGIC
    {
        return Err(BzImageError::BadMagic);
    }
    let version = read_u16(image, offsets::VERSION);
    if version < MIN_PROTOCOL_VERSION {
        return Err(BzImageError::UnsupportedVersion(version));
    }
    let xloadflags = read_u16(image, offsets::XLOADFLAGS);
    if xloadflags & XLF_KERNEL_64 == 0 {
        return Err(BzImageError::Not64BitCapable);
    }

    let setup_sects = match image[offsets::SETUP_SECTS] {
        0 => 4usize,
        n => usize::from(n),
    };
    let payload_offset = (setup_sects + 1) * 512;
    if payload_offset >= image.len() {
        return Err(BzImageError::TooSmall);
    }
    let payload_size = image.len() - payload_offset;
    let raw_align = u64::from(read_u32(image, offsets::KERNEL_ALIGNMENT));
    let kernel_alignment = if raw_align.is_power_of_two() && raw_align >= 0x20_0000 {
        raw_align
    } else {
        0x20_0000
    };
    let raw_init = u64::from(read_u32(image, offsets::INIT_SIZE));
    let init_size = raw_init.max(payload_size as u64);

    Ok(BzImageInfo {
        version,
        payload_offset,
        payload_size,
        kernel_alignment,
        init_size,
        relocatable: image[offsets::RELOCATABLE_KERNEL] != 0,
        supports_64bit_entry: true,
    })
}

/// 4 KiB-aligned Linux `boot_params` ("zero page").
#[repr(C, align(4096))]
pub struct BootParams {
    /// Raw 4096-byte zero page.
    pub bytes: [u8; BOOT_PARAMS_SIZE],
}

const _: () = assert!(core::mem::size_of::<BootParams>() == BOOT_PARAMS_SIZE);

impl BootParams {
    /// Create a zeroed `boot_params` page.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; BOOT_PARAMS_SIZE],
        }
    }

    /// Populate `boot_params` from a validated `bzImage`, slot E820 extents,
    /// kernel load address, command line address, and optional initrd.
    pub fn build(
        &mut self,
        bzimage: &[u8],
        kernel_load_pa: u64,
        cmdline_pa: u64,
        initrd: Option<(u64, u32)>,
        slot_extents: &[SlotExtent],
    ) -> Result<BzImageInfo, BzImageError> {
        let info = parse_bzimage(bzimage)?;
        // HV-21: reject >4 GiB addresses instead of silently truncating to u32.
        let k32 = u32::try_from(kernel_load_pa).map_err(|_| BzImageError::AddressAbove4Gib)?;
        let c32 = u32::try_from(cmdline_pa).map_err(|_| BzImageError::AddressAbove4Gib)?;
        let rd32 = match initrd {
            Some((pa, sz)) => Some((
                u32::try_from(pa).map_err(|_| BzImageError::AddressAbove4Gib)?,
                sz,
            )),
            None => None,
        };
        self.bytes.fill(0);

        // Copy the setup header (`0x01F1..0x0268`) verbatim as required by boot.rst.
        let hdr_end = 0x0268usize.min(bzimage.len());
        self.bytes[offsets::SETUP_SECTS..hdr_end]
            .copy_from_slice(&bzimage[offsets::SETUP_SECTS..hdr_end]);
        // BOOT-08: clear untrusted `setup_data` pointer (`0x250..0x258`) from header.
        write_u64(&mut self.bytes, 0x0250, 0);

        self.bytes[offsets::TYPE_OF_LOADER] = LOADER_TYPE_CUSTOM;
        self.bytes[offsets::LOADFLAGS] |= LOADED_HIGH | CAN_USE_HEAP;
        write_u16(&mut self.bytes, offsets::HEAP_END_PTR, 0xFE00);
        write_u32(&mut self.bytes, offsets::CODE32_START, k32);
        write_u32(&mut self.bytes, offsets::CMD_LINE_PTR, c32);

        if let Some((rd_pa, rd_size)) = rd32 {
            write_u32(&mut self.bytes, offsets::RAMDISK_IMAGE, rd_pa);
            write_u32(&mut self.bytes, offsets::RAMDISK_SIZE, rd_size);
        }

        // Populate E820 table: Linux `e820__memory_setup_default()` ignores
        // tables with `< 2` entries and falls back to BIOS-e801, so always
        // include conventional low RAM + EBDA/BIOS reserved hole before the
        // slot's owned RAM extents.
        let mut idx = 0usize;
        let write_e820 = |buf: &mut [u8], i: usize, addr: u64, size: u64, ty: u32| {
            let off = offsets::E820_TABLE + i * 20;
            write_u64(buf, off, addr);
            write_u64(buf, off + 8, size);
            write_u32(buf, off + 16, ty);
        };
        write_e820(&mut self.bytes, idx, 0x0, 0x9_F000, E820_RAM);
        idx += 1;
        write_e820(&mut self.bytes, idx, 0x9_F000, 0x6_1000, E820_RESERVED);
        idx += 1;

        for ext in slot_extents {
            if idx >= MAX_BOOT_E820_ENTRIES {
                break;
            }
            write_e820(&mut self.bytes, idx, ext.base, ext.size, E820_RAM);
            idx += 1;
        }
        self.bytes[offsets::E820_ENTRIES] = idx as u8;

        Ok(info)
    }

    /// Read back the number of E820 entries written.
    #[must_use]
    pub const fn e820_entries(&self) -> u8 {
        self.bytes[offsets::E820_ENTRIES]
    }
}

/// Configure a [`Vmcb`] and [`GuestRegs`] to enter a 64-bit Linux kernel at
/// `kernel_load_pa + STARTUP_64_OFFSET` with `RSI = boot_params_pa`.
#[allow(clippy::too_many_arguments)]
pub fn init_linux_guest_vmcb(
    vmcb: &mut Vmcb,
    host: &HostState,
    kernel_load_pa: u64,
    boot_params_pa: u64,
    guest_cr3: u64,
    guest_rsp: u64,
    npt_cr3: u64,
    asid: u32,
    iopm_pa: u64,
    msrpm_pa: u64,
) -> GuestRegs {
    init_long_mode_vmcb(
        vmcb,
        host,
        kernel_load_pa.saturating_add(STARTUP_64_OFFSET),
        guest_rsp,
    );
    vmcb.set_guest_asid(asid);
    vmcb.set_cr3(guest_cr3);
    vmcb.enable_npt(npt_cr3);
    vmcb.enable_iopm(iopm_pa);
    vmcb.enable_msrpm(msrpm_pa);

    GuestRegs {
        rsi: boot_params_pa,
        ..GuestRegs::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_bzimage(setup_sects: u8, payload_len: usize, version: u16, xlf: u16) -> Vec<u8> {
        let sects = if setup_sects == 0 {
            4usize
        } else {
            usize::from(setup_sects)
        };
        let payload_off = (sects + 1) * 512;
        let mut img = vec![0u8; payload_off + payload_len];
        img[offsets::SETUP_SECTS] = setup_sects;
        write_u16(&mut img, offsets::BOOT_FLAG, BOOT_FLAG_MAGIC);
        write_u32(&mut img, offsets::HEADER, HEADER_MAGIC);
        write_u16(&mut img, offsets::VERSION, version);
        write_u32(&mut img, offsets::KERNEL_ALIGNMENT, 0x0020_0000);
        img[offsets::RELOCATABLE_KERNEL] = 1;
        write_u16(&mut img, offsets::XLOADFLAGS, xlf);
        write_u32(&mut img, offsets::INIT_SIZE, 0x0100_0000);
        img
    }

    #[test]
    fn parses_valid_64bit_bzimage_and_builds_boot_params() {
        let img = make_fake_bzimage(4, 4096, 0x020F, XLF_KERNEL_64);
        let info = parse_bzimage(&img).unwrap();
        assert_eq!(info.version, 0x020F);
        assert_eq!(info.payload_offset, 5 * 512);
        assert_eq!(info.payload_size, 4096);
        assert_eq!(info.kernel_alignment, 0x0020_0000);
        assert!(info.relocatable);
        assert!(info.supports_64bit_entry);

        let extents = [SlotExtent {
            id: 1,
            base: 0x0400_0000,
            size: 64 * 1024 * 1024,
        }];
        let mut bp = BootParams::zeroed();
        bp.build(
            &img,
            0x0420_0000,
            0x0401_0000,
            Some((0x0500_0000, 12345)),
            &extents,
        )
        .unwrap();

        assert_eq!(bp.bytes[offsets::TYPE_OF_LOADER], LOADER_TYPE_CUSTOM);
        assert_eq!(read_u32(&bp.bytes, offsets::CODE32_START), 0x0420_0000);
        assert_eq!(read_u32(&bp.bytes, offsets::CMD_LINE_PTR), 0x0401_0000);
        assert_eq!(read_u32(&bp.bytes, offsets::RAMDISK_IMAGE), 0x0500_0000);
        assert_eq!(read_u32(&bp.bytes, offsets::RAMDISK_SIZE), 12345);
        assert_eq!(bp.e820_entries(), 3);
        let slot_e820_off = offsets::E820_TABLE + 2 * 20;
        assert_eq!(
            u64::from_le_bytes(
                bp.bytes[slot_e820_off..slot_e820_off + 8]
                    .try_into()
                    .unwrap()
            ),
            0x0400_0000
        );
    }

    #[test]
    fn rejects_bad_magic_old_version_and_non_64bit() {
        let bad = vec![0u8; 4096];
        assert_eq!(parse_bzimage(&bad), Err(BzImageError::BadMagic));

        let old = make_fake_bzimage(4, 1024, 0x020A, XLF_KERNEL_64);
        assert_eq!(
            parse_bzimage(&old),
            Err(BzImageError::UnsupportedVersion(0x020A))
        );

        let no64 = make_fake_bzimage(4, 1024, 0x020F, 0);
        assert_eq!(parse_bzimage(&no64), Err(BzImageError::Not64BitCapable));
    }

    #[test]
    fn init_linux_guest_vmcb_sets_startup_64_and_rsi() {
        let host = HostState {
            cr0: 0x8005_0033,
            cr3: 0x10_0000,
            cr4: 0x20,
            efer: 0x0D00,
            gdtr_base: 0x20_0000,
            gdtr_limit: 0x3F,
            idtr_base: 0x21_0000,
            idtr_limit: 0xFF,
            cs: 0x38,
            ds: 0x30,
            es: 0x30,
            ss: 0x30,
        };
        let mut vmcb = Vmcb::zeroed();
        let regs = init_linux_guest_vmcb(
            &mut vmcb,
            &host,
            0x0420_0000,
            0x0400_8000,
            0x0400_0000,
            0x0400_A000,
            0x0010_0000,
            1,
            0x0011_0000,
            0x0012_0000,
        );
        assert_eq!(vmcb.rip(), 0x0420_0200);
        assert_eq!(regs.rsi, 0x0400_8000);
    }
}
