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

/// A parsed `Boot####` variable (EFI_LOAD_OPTION).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootOption {
    /// Option id (from the variable name, e.g. `Boot0001` -> 1).
    pub id: u16,
    /// Raw attribute field.
    pub attributes: u32,
    /// `true` when `LOAD_OPTION_ACTIVE` is set.
    pub active: bool,
    /// Decoded UTF-16 description (zero-padded), length in `desc_len`.
    pub description: [u16; 64],
    /// Number of meaningful `u16` code units in `description`.
    pub desc_len: usize,
    /// Byte offset where the device path starts (after description NUL).
    pub device_path_offset: usize,
}

impl BootOption {
    /// `true` if this option points at a block device (HD*/SS*).
    ///
    /// Heuristic used by the ESP scan: real boot managers live on hard-disk
    /// device paths. TODO(stage-3): parse the device path properly instead.
    #[allow(dead_code)] // used by the stage-3 ESP scan
    #[must_use]
    pub fn looks_like_disk(&self, data: &[u8]) -> bool {
        let Some(&first) = data.get(self.device_path_offset) else {
            return false;
        };
        // 0x01 = ACPI, 0x02 = ATAPI, 0x03 = HARDWARE?, 0x04 = ...
        // Device path types we treat as "disk-ish":
        //   HARD_DRIVER (0x01 in some firmwares) is ambiguous; use media
        //   protocol instead in stage 3. Keep a conservative guess.
        first == 0x01 || first == 0x03 || first == 0x04
    }
}

/// Parse a `Boot####` variable payload.
///
/// Layout (UEFI spec §3.1.3, EFI_LOAD_OPTION):
///
/// * `0..4`   attributes (`u32 LE`)
/// * `4..8`   FilePathListSize (`u32 LE`)
/// * `8..`    Description (UTF-16LE, NUL-terminated)
/// * after    FilePathList (device path)
///
/// Returns `None` if the payload is truncated.
#[must_use]
pub fn parse_boot_option(data: &[u8]) -> Option<BootOption> {
    if data.len() < 8 {
        return None;
    }
    let attributes = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let _file_path_list_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);

    let mut description = [0u16; 64];
    let mut desc_len = 0usize;
    let mut offset = 8usize;
    while offset + 2 <= data.len() && desc_len < description.len() {
        let unit = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        if unit == 0 {
            break; // description terminator
        }
        description[desc_len] = unit;
        desc_len += 1;
    }
    // Device path starts right after the NUL (or at the end if truncated).
    let device_path_offset = if offset < data.len() {
        offset
    } else {
        data.len()
    };

    Some(BootOption {
        id: 0, // caller fills this in from the variable name
        attributes,
        active: attributes & LOAD_OPTION_ACTIVE != 0,
        description,
        desc_len,
        device_path_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn parse_boot_option_active() {
        // attributes=1 (active), path list size=4, desc "Hi", device path 1 byte.
        let mut data = vec![0u8; 0];
        data.extend_from_slice(&1u32.to_le_bytes()); // attributes
        data.extend_from_slice(&4u32.to_le_bytes()); // file path list size
        data.extend_from_slice(&[0x48, 0x00, 0x69, 0x00]); // "Hi" UTF-16LE
        data.push(0x00);
        data.push(0x00); // description NUL
        data.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]); // device path stub
        let opt = parse_boot_option(&data).unwrap();
        assert!(opt.active);
        assert_eq!(opt.desc_len, 2);
        assert_eq!(opt.description[..2], [0x48, 0x69]); // 'H', 'i'
        assert_eq!(opt.device_path_offset, 14);
        assert!(opt.looks_like_disk(&data));
    }

    #[test]
    fn parse_boot_option_inactive() {
        let mut data = vec![0u8; 0];
        data.extend_from_slice(&0u32.to_le_bytes()); // attributes=0 -> inactive
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&[0x00, 0x00]); // empty description, NUL
        let opt = parse_boot_option(&data).unwrap();
        assert!(!opt.active);
        assert_eq!(opt.desc_len, 0);
    }

    #[test]
    fn parse_boot_option_truncated() {
        assert_eq!(parse_boot_option(&[0x01, 0x00]), None);
    }
}
