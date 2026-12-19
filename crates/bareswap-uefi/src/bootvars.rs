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
    /// `true` if the first device path node looks like a bootable storage path.
    ///
    /// UEFI §10.3.1 device path types:
    /// * `0x01` — Hardware (`PCI`, `MemoryMapped`, ...)
    /// * `0x02` — ACPI (most full disk paths start with `PciRoot(...)`)
    /// * `0x03` — Messaging (`NVMe`, `SATA`, `USB`, ...)
    /// * `0x04` — Media (`HD(...)`, `FilePath(...)`, ...)
    /// * `0x05` — BIOS Boot Specification
    ///
    /// TODO(stage-3): walk the full device path nodes properly instead.
    #[allow(dead_code)] // used by the stage-3 ESP scan
    #[must_use]
    pub fn looks_like_disk(&self, data: &[u8]) -> bool {
        if self.file_path_list_len == 0 {
            return false;
        }
        let Some(&first) = data.get(self.device_path_offset) else {
            return false;
        };
        matches!(first, 0x02..=0x04)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_load_option(attrs: u32, desc: &str, device_path: &[u8]) -> Vec<u8> {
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
        // Real UEFI layout: 4B attrs + 2B FilePathListLength + UTF-16LE desc + NUL + ACPI DP.
        let data = build_load_option(
            LOAD_OPTION_ACTIVE,
            "Windows Boot Manager",
            &[0x02, 0x01, 0x0C, 0x00],
        );
        let opt = parse_boot_option(&data).unwrap();
        assert!(opt.active);
        let decoded = String::from_utf16(&opt.description[..opt.desc_len]).unwrap();
        assert_eq!(decoded, "Windows Boot Manager");
        assert_eq!(opt.file_path_list_len, 4);
        assert_eq!(opt.device_path_offset, 6 + (decoded.len() + 1) * 2);
        assert!(opt.looks_like_disk(&data));
    }

    #[test]
    fn parse_boot_option_empty_desc_with_device_path() {
        let data = build_load_option(0, "", &[0x04, 0x01, 0x2A, 0x00]);
        let opt = parse_boot_option(&data).unwrap();
        assert!(!opt.active);
        assert_eq!(opt.desc_len, 0);
        assert_eq!(opt.device_path_offset, 8);
        assert!(opt.looks_like_disk(&data));
    }

    #[test]
    fn parse_boot_option_long_desc_finds_true_device_path_offset() {
        let long_desc = "A".repeat(80);
        let dp = [0x03, 0x17, 0x10, 0x00];
        let data = build_load_option(LOAD_OPTION_ACTIVE, &long_desc, &dp);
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
        let mut trunc_dp = build_load_option(1, "Hi", &[0x02]);
        trunc_dp[4..6].copy_from_slice(&16u16.to_le_bytes());
        assert_eq!(parse_boot_option(&trunc_dp), None);
    }
}
