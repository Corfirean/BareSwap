// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure parsing helpers for UEFI boot variables (`BootOrder`, `Boot####`).
//!
//! No UEFI calls here, only byte-level parsing, so everything is
//! unit-testable on the host.

/// Maximum number of boot entries we track per pass.
pub const MAX_BOOT_ENTRIES: usize = 32;

/// `LOAD_OPTION_ACTIVE` bit in a boot option's attribute field.
pub const LOAD_OPTION_ACTIVE: u32 = 1 << 0;

/// Parse a `BootOrder` variable payload: an array of little-endian `u16`
/// option ids.
///
/// Returns the number of entries written to `out`, or `None` if the payload
/// is malformed or does not fit.
#[must_use]
pub fn parse_boot_order(data: &[u8], out: &mut [u16]) -> Option<usize> {
    if data.len() % 2 != 0 {
        return None;
    }
    let n = data.len() / 2;
    if n > out.len() {
        return None;
    }
    let (chunks, _rest) = data.as_chunks::<2>();
    debug_assert!(_rest.is_empty());
    for (i, chunk) in chunks.iter().enumerate() {
        out[i] = u16::from_le_bytes([chunk[0], chunk[1]]);
    }
    Some(n)
}

/// A parsed `Boot####` variable (`EFI_LOAD_OPTION`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootOption {
    /// Option id (from the variable name, e.g. `Boot0001` -> 1).
    pub id: u16,
    /// Raw attribute field.
    pub attributes: u32,
    /// `true` when `LOAD_OPTION_ACTIVE` is set.
    pub active: bool,
    /// Length of the `FilePathList` section in bytes (UEFI §3.1.3).
    pub file_path_list_len: u16,
    /// Decoded UTF-16 description (zero-padded, truncated to 64 code units),
    /// length in `desc_len`.
    pub description: [u16; 64],
    /// Number of meaningful `u16` code units stored in `description`.
    pub desc_len: usize,
    /// Byte offset where the `FilePathList` (device path) starts.
    pub device_path_offset: usize,
}

impl BootOption {
    /// Walk all `EFI_DEVICE_PATH_PROTOCOL` nodes in `FilePathList` and return
    /// `true` if the path contains a valid bootable storage or EFI file node
    /// (Media HardDrive `0x04/0x01`, Media FilePath `0x04/0x04`, or Storage
    /// Messaging `0x03/{0x02,0x05,0x12,0x17}`), terminating cleanly at
    /// `EndOfHardwareDevicePath (0x7F/0xFF)` or the end of `FilePathList`.
    #[allow(dead_code)] // used by the stage-3 ESP scan
    #[must_use]
    pub fn looks_like_disk(&self, data: &[u8]) -> bool {
        let Some(end) = self
            .device_path_offset
            .checked_add(self.file_path_list_len as usize)
        else {
            return false;
        };
        if end > data.len() || self.file_path_list_len < 4 {
            return false;
        }
        let mut pos = self.device_path_offset;
        let mut saw_storage = false;
        while pos + 4 <= end {
            let dp_type = data[pos];
            let dp_sub = data[pos + 1];
            let dp_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            if dp_len < 4 || pos + dp_len > end {
                return false;
            }
            if dp_type == 0x7F && dp_sub == 0xFF {
                return saw_storage;
            }
            match (dp_type, dp_sub) {
                // Media: HardDrive (0x01) or FilePath (0x04)
                (0x04, 0x01 | 0x04)
                // Messaging: SCSI (0x02), USB (0x05), SATA (0x12), NVMe (0x17)
                | (0x03, 0x02 | 0x05 | 0x12 | 0x17) => {
                    saw_storage = true;
                }
                _ => {}
            }
            pos += dp_len;
        }
        saw_storage
    }
}

/// Parse a `Boot####` variable payload.
///
/// Layout (UEFI spec §3.1.3, `EFI_LOAD_OPTION`):
///
/// * `0..4`  `Attributes` (`u32` LE)
/// * `4..6`  `FilePathListLength` (`u16` LE)
/// * `6..`   `Description` (UTF-16LE, NUL-terminated)
/// * after   `FilePathList` (array of `EFI_DEVICE_PATH_PROTOCOL` nodes)
///
/// Returns `None` if the payload is truncated, the description is missing its
/// NUL terminator, or `FilePathListLength` extends past the end of `data`.
#[must_use]
pub fn parse_boot_option(data: &[u8]) -> Option<BootOption> {
    if data.len() < 8 {
        return None;
    }
    let attributes = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let file_path_list_len = u16::from_le_bytes([data[4], data[5]]);

    let mut description = [0u16; 64];
    let mut desc_len = 0usize;
    let mut offset = 6usize;
    let mut found_nul = false;

    while offset + 2 <= data.len() {
        let unit = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        if unit == 0 {
            found_nul = true;
            break;
        }
        if desc_len < description.len() {
            description[desc_len] = unit;
            desc_len += 1;
        }
    }

    if !found_nul {
        return None;
    }

    let device_path_offset = offset;
    let fp_end = device_path_offset.checked_add(file_path_list_len as usize)?;
    if fp_end > data.len() {
        return None;
    }

    Some(BootOption {
        id: 0, // caller fills this in from the variable name
        attributes,
        active: attributes & LOAD_OPTION_ACTIVE != 0,
        file_path_list_len,
        description,
        desc_len,
        device_path_offset,
    })
}

/// Classification of an EFI bootloader path discovered on an ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootloaderKind {
    /// Windows Boot Manager (`EFI/Microsoft/Boot/bootmgfw.efi`).
    WindowsBootManager,
    /// GNU GRUB (`EFI/*/grubx64.efi`, `EFI/*/grub.efi`, `shimx64.efi`).
    Grub,
    /// `systemd-boot` (`EFI/systemd/systemd-bootx64.efi`).
    SystemdBoot,
    /// OpenCore (`EFI/OC/OpenCore.efi`).
    OpenCore,
    /// BareSwap hypervisor loader (`EFI/BareSwap/*.efi`).
    BareSwap,
    /// UEFI removable-media fallback (`EFI/BOOT/BOOTX64.EFI`).
    RemovableFallback,
    /// Any other `.efi` binary.
    Unknown,
}

/// Classify a relative ESP path (slashes normalized, ASCII case-insensitive).
#[must_use]
pub fn classify_efi_path(path: &str) -> BootloaderKind {
    let mut lower = [0u8; 128];
    let trimmed = path.trim().trim_start_matches(['\\', '/']);
    let mut n = 0usize;
    for b in trimmed.bytes() {
        if n == lower.len() {
            return BootloaderKind::Unknown;
        }
        lower[n] = if b == b'\\' {
            b'/'
        } else {
            b.to_ascii_lowercase()
        };
        n += 1;
    }
    let s = &lower[..n];
    if s == b"efi/microsoft/boot/bootmgfw.efi" {
        BootloaderKind::WindowsBootManager
    } else if s == b"efi/boot/bootx64.efi" {
        BootloaderKind::RemovableFallback
    } else if s == b"efi/systemd/systemd-bootx64.efi" {
        BootloaderKind::SystemdBoot
    } else if s == b"efi/oc/opencore.efi" {
        BootloaderKind::OpenCore
    } else if s.starts_with(b"efi/bareswap/") && s.ends_with(b".efi") {
        BootloaderKind::BareSwap
    } else if s.ends_with(b"/grubx64.efi")
        || s.ends_with(b"/grub.efi")
        || s.ends_with(b"/shimx64.efi")
    {
        BootloaderKind::Grub
    } else {
        BootloaderKind::Unknown
    }
}

/// Encode a `BootOrder` slice as little-endian `u16` bytes.
///
/// Returns the number of bytes written, or `None` if `out` is too small.
#[must_use]
pub fn encode_boot_order(ids: &[u16], out: &mut [u8]) -> Option<usize> {
    let needed = ids.len().checked_mul(2)?;
    if needed > out.len() {
        return None;
    }
    for (i, &id) in ids.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&id.to_le_bytes());
    }
    Some(needed)
}

/// Build a new `BootOrder` with `id` moved to index `0`, removing any prior
/// duplicate occurrence while preserving the relative order of other entries.
#[must_use]
pub fn prepend_boot_order(current: &[u16], id: u16, out: &mut [u16]) -> Option<usize> {
    if out.is_empty() {
        return None;
    }
    out[0] = id;
    let mut len = 1usize;
    for &existing in current {
        if existing == id {
            continue;
        }
        if len >= out.len() {
            return None;
        }
        out[len] = existing;
        len += 1;
    }
    Some(len)
}

/// Remove `id` from `current` (used during uninstall / rollback).
#[must_use]
pub fn remove_from_boot_order(current: &[u16], id: u16, out: &mut [u16]) -> Option<usize> {
    let mut len = 0usize;
    for &existing in current {
        if existing == id {
            continue;
        }
        if len >= out.len() {
            return None;
        }
        out[len] = existing;
        len += 1;
    }
    Some(len)
}

/// Return the lowest unused `Boot####` id not present in `existing`.
#[must_use]
pub fn find_free_boot_id(existing: &[u16]) -> Option<u16> {
    (0..=u16::MAX).find(|candidate| !existing.contains(candidate))
}

/// Encode an `EFI_LOAD_OPTION` payload (UEFI spec §3.1.3).
///
/// Returns the total byte length written, or `None` if `out` is too small or
/// `device_path.len()` exceeds `u16::MAX`.
#[must_use]
pub fn build_load_option(
    active: bool,
    description: &str,
    device_path: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let fp_len = u16::try_from(device_path.len()).ok()?;
    let attrs = if active { LOAD_OPTION_ACTIVE } else { 0 };
    if out.len() < 8 {
        return None;
    }
    out[0..4].copy_from_slice(&attrs.to_le_bytes());
    out[4..6].copy_from_slice(&fp_len.to_le_bytes());

    let mut off = 6usize;
    for unit in description.encode_utf16() {
        if off + 2 > out.len() {
            return None;
        }
        out[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        off += 2;
    }
    // NUL terminator.
    if off + 2 > out.len() {
        return None;
    }
    out[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
    off += 2;

    if off.checked_add(device_path.len())? > out.len() {
        return None;
    }
    out[off..off + device_path.len()].copy_from_slice(device_path);
    off += device_path.len();
    Some(off)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_load_option(attrs: u32, desc: &str, device_path: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&attrs.to_le_bytes());
        data.extend_from_slice(&(device_path.len() as u16).to_le_bytes());
        for unit in desc.encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
        data.extend_from_slice(device_path);
        data
    }

    #[test]
    fn parse_boot_order_le_ids() {
        let data = [0x01, 0x00, 0x02, 0x00, 0x0A, 0x00];
        let mut out = [0u16; 8];
        assert_eq!(parse_boot_order(&data, &mut out), Some(3));
        assert_eq!(&out[..3], &[1, 2, 10]);
    }

    #[test]
    fn parse_boot_order_rejects_odd_length() {
        let data = [0x01, 0x00, 0x02];
        let mut out = [0u16; 8];
        assert_eq!(parse_boot_order(&data, &mut out), None);
    }

    #[test]
    fn parse_boot_order_rejects_overflow() {
        let data = [0u8; 6]; // 3 entries
        let mut out = [0u16; 2];
        assert_eq!(parse_boot_order(&data, &mut out), None);
    }

    #[test]
    fn parse_boot_option_active_preserves_first_char() {
        // Real UEFI layout: 4B attrs + 2B FilePathListLength + UTF-16LE desc + NUL + ACPI+HD DP.
        let dp: &[u8] = &[
            0x02, 0x01, 0x04, 0x00, // ACPI node (4B)
            0x04, 0x01, 0x04, 0x00, // Media HardDrive node (4B)
            0x7F, 0xFF, 0x04, 0x00, // EndOfHardwareDevicePath
        ];
        let data = make_load_option(LOAD_OPTION_ACTIVE, "Windows Boot Manager", dp);
        let opt = parse_boot_option(&data).unwrap();
        assert!(opt.active);
        let decoded = String::from_utf16(&opt.description[..opt.desc_len]).unwrap();
        assert_eq!(decoded, "Windows Boot Manager");
        assert_eq!(opt.file_path_list_len, dp.len() as u16);
        assert_eq!(opt.device_path_offset, 6 + (decoded.len() + 1) * 2);
        assert!(opt.looks_like_disk(&data));
    }

    #[test]
    fn parse_boot_option_empty_desc_with_device_path() {
        let dp = [0x04, 0x01, 0x04, 0x00, 0x7F, 0xFF, 0x04, 0x00];
        let data = make_load_option(0, "", &dp);
        let opt = parse_boot_option(&data).unwrap();
        assert!(!opt.active);
        assert_eq!(opt.desc_len, 0);
        assert_eq!(opt.device_path_offset, 8);
        assert!(opt.looks_like_disk(&data));
    }

    #[test]
    fn parse_boot_option_long_desc_finds_true_device_path_offset() {
        let long_desc = "A".repeat(80);
        let dp = [0x03, 0x17, 0x04, 0x00, 0x7F, 0xFF, 0x04, 0x00];
        let data = make_load_option(LOAD_OPTION_ACTIVE, &long_desc, &dp);
        let opt = parse_boot_option(&data).unwrap();
        assert_eq!(opt.desc_len, 64);
        assert_eq!(opt.device_path_offset, 6 + (80 + 1) * 2);
        assert_eq!(&data[opt.device_path_offset..], &dp);
        assert!(opt.looks_like_disk(&data));
    }

    #[test]
    fn parse_boot_option_rejects_missing_nul_and_truncated_path() {
        // Truncated header.
        assert_eq!(parse_boot_option(&[0x01, 0x00]), None);

        // Missing NUL terminator.
        let mut no_nul = vec![0u8; 8];
        no_nul[6..8].copy_from_slice(&u16::from(b'X').to_le_bytes());
        assert_eq!(parse_boot_option(&no_nul), None);

        // FilePathListLength exceeds remaining bytes.
        let mut trunc_dp = make_load_option(1, "Hi", &[0x02]);
        trunc_dp[4..6].copy_from_slice(&16u16.to_le_bytes());
        assert_eq!(parse_boot_option(&trunc_dp), None);
    }

    #[test]
    fn classify_efi_paths_is_case_and_slash_insensitive() {
        assert_eq!(
            classify_efi_path(r"\EFI\Microsoft\Boot\bootmgfw.efi"),
            BootloaderKind::WindowsBootManager
        );
        assert_eq!(
            classify_efi_path("EFI/BOOT/BOOTX64.EFI"),
            BootloaderKind::RemovableFallback
        );
        assert_eq!(
            classify_efi_path("efi/ubuntu/grubx64.efi"),
            BootloaderKind::Grub
        );
        assert_eq!(
            classify_efi_path("EFI/systemd/systemd-bootx64.efi"),
            BootloaderKind::SystemdBoot
        );
        assert_eq!(
            classify_efi_path("EFI/OC/OpenCore.efi"),
            BootloaderKind::OpenCore
        );
        assert_eq!(
            classify_efi_path("EFI/BareSwap/bareswap-uefi.efi"),
            BootloaderKind::BareSwap
        );
        assert_eq!(
            classify_efi_path("EFI/tools/shell.efi"),
            BootloaderKind::Unknown
        );
    }

    #[test]
    fn boot_order_encode_prepend_remove_and_free_id() {
        let mut out_ids = [0u16; 8];
        let n = prepend_boot_order(&[0, 2, 1], 2, &mut out_ids).unwrap();
        assert_eq!(&out_ids[..n], &[2, 0, 1]);

        let mut removed = [0u16; 8];
        let rn = remove_from_boot_order(&out_ids[..n], 2, &mut removed).unwrap();
        assert_eq!(&removed[..rn], &[0, 1]);

        assert_eq!(find_free_boot_id(&[0, 1, 3]), Some(2));

        let mut bytes = [0u8; 8];
        let bn = encode_boot_order(&[0x0002, 0x000A], &mut bytes).unwrap();
        assert_eq!(bn, 4);
        let mut roundtrip = [0u16; 4];
        assert_eq!(parse_boot_order(&bytes[..bn], &mut roundtrip), Some(2));
        assert_eq!(&roundtrip[..2], &[2, 10]);
    }

    #[test]
    fn build_load_option_roundtrips_with_parser() {
        let dp = [0x02, 0x01, 0x0C, 0x00];
        let mut buf = [0u8; 128];
        let len = build_load_option(true, "BareSwap", &dp, &mut buf).unwrap();
        let parsed = parse_boot_option(&buf[..len]).unwrap();
        assert!(parsed.active);
        let desc = String::from_utf16(&parsed.description[..parsed.desc_len]).unwrap();
        assert_eq!(desc, "BareSwap");
        assert_eq!(parsed.file_path_list_len, dp.len() as u16);
        assert_eq!(&buf[parsed.device_path_offset..len], &dp);
    }

    #[test]
    fn looks_like_disk_walks_uefi_device_path_nodes() {
        // ACPI PciRoot (len 12) + Media FilePath (len 8) + EndOfPath (0x7F/0xFF, len 4)
        let dp_disk: &[u8] = &[
            0x02, 0x01, 0x0C, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, // ACPI
            0x04, 0x04, 0x08, 0x00, b'\\', 0, 0, 0, // Media FilePath
            0x7F, 0xFF, 0x04, 0x00, // End
        ];
        let mut buf = [0u8; 128];
        let len = build_load_option(true, "Linux", dp_disk, &mut buf).unwrap();
        let parsed = parse_boot_option(&buf[..len]).unwrap();
        assert!(parsed.looks_like_disk(&buf[..len]));

        // PXE/MAC network-only device path (Messaging MAC 0x03/0x0B) must NOT look like disk
        let dp_net: &[u8] = &[
            0x03, 0x0B, 0x08, 0x00, 0, 0, 0, 0, // Messaging MAC
            0x7F, 0xFF, 0x04, 0x00, // End
        ];
        let len_net = build_load_option(true, "PXE", dp_net, &mut buf).unwrap();
        let parsed_net = parse_boot_option(&buf[..len_net]).unwrap();
        assert!(!parsed_net.looks_like_disk(&buf[..len_net]));

        // Malformed node length (< 4) must return false
        let dp_bad: &[u8] = &[0x04, 0x04, 0x02, 0x00];
        let len_bad = build_load_option(true, "Bad", dp_bad, &mut buf).unwrap();
        let parsed_bad = parse_boot_option(&buf[..len_bad]).unwrap();
        assert!(!parsed_bad.looks_like_disk(&buf[..len_bad]));
    }
}
