// SPDX-License-Identifier: MIT OR Apache-2.0

//! OS profiles (spec §1): the binding between a boot slot and what the
//! hypervisor may give it (RAM quota, GPU, owned partitions).

use serde::{Deserialize, Serialize};

use crate::safety::OsFamily;

/// One OS slot profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsProfile {
    /// Slot id (1-based; 0 is reserved for "no OS").
    pub id: u32,
    /// Human-readable name ("Windows 11", "NixOS", ...).
    pub name: String,
    /// Explicit OS family for fail-closed safety auditing (APP-06).
    ///
    /// When `None` (legacy config), the safety auditor treats the slot as
    /// Windows unless the loader path explicitly identifies Linux.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_family: Option<OsFamily>,
    /// Path to the `.efi` loader on the ESP, relative to the ESP root
    /// (e.g. `EFI/Microsoft/Boot/bootmgfw.efi`).
    pub efi_path: String,
    /// RAM quota in bytes for this slot.
    pub ram_quota: u64,
    /// PCIe address of the GPU assigned to this slot (e.g. `01:00.0` or
    /// `0000:01:00.0`); `None` means "no GPU filtering for this slot".
    pub gpu_pcie: Option<String>,
    /// PCIe address of the NVMe controller holding this OS (HV-07). The
    /// hypervisor denies it (config space, BARs and DMA) to the other slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvme_pcie: Option<String>,
    /// Disk partitions this OS considers its own.
    ///
    /// Use cross-OS **GPT Partition GUIDs (`PARTUUID`)** (e.g.
    /// `12345678-1234-1234-1234-123456789abc`), NOT OS-specific paths like
    /// `/dev/nvme0n1p3` or `C:`, so conflict detection works across Windows
    /// and Linux.
    pub partitions: Vec<String>,
}

/// Normalize a partition identifier (trim whitespace and surrounding braces
/// from Windows GUID strings, compare ASCII case-insensitively).
fn canonical_partition_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed)
}

fn parse_hex_strict(s: &str, max_digits: usize) -> Option<u16> {
    if s.is_empty() || s.len() > max_digits || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(s, 16).ok()
}

/// Parse a PCIe BDF address (`"BB:DD.F"` or `"DDDD:BB:DD.F"`) into its
/// normalized `(domain, bus, device, function)` tuple (APP-04).
///
/// Rejects leading signs (`+`/`-`) and out-of-range fields.
pub(crate) fn parse_pcie_bdf(s: &str) -> Option<(u16, u8, u8, u8)> {
    let trimmed = s.trim();
    let (domain, bus_str, dev_fn) = match trimmed.split_once(':') {
        Some((first, rest)) => {
            if let Some((bus, df)) = rest.split_once(':') {
                let dom = parse_hex_strict(first, 4)?;
                (dom, bus, df)
            } else {
                (0u16, first, rest)
            }
        }
        None => return None,
    };
    let (dev_str, fn_str) = dev_fn.split_once('.')?;
    let bus = u8::try_from(parse_hex_strict(bus_str, 2)?).ok()?;
    let dev = u8::try_from(parse_hex_strict(dev_str, 2)?).ok()?;
    let func = u8::try_from(parse_hex_strict(fn_str, 1)?).ok()?;
    if dev < 32 && func < 8 {
        Some((domain, bus, dev, func))
    } else {
        None
    }
}

/// Validate canonical GPT `PARTUUID` format (`8-4-4-4-12` ASCII hex, optional `{...}`, APP-07).
fn is_valid_partuuid(raw: &str) -> bool {
    let s = canonical_partition_id(raw);
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

impl OsProfile {
    /// Validate profile invariants (spec §1, APP-06, APP-07).
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.id == 0 {
            return Err(ProfileError::ZeroId);
        }
        let name = self.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(ProfileError::EmptyName);
        }
        let efi = self.efi_path.trim();
        if efi.is_empty()
            || efi.len() > 127
            || efi.contains("..")
            || efi.contains(':')
            || efi.contains('\0')
            || efi.starts_with(r"\\")
        {
            return Err(ProfileError::EmptyEfiPath);
        }
        if self.ram_quota == 0 {
            return Err(ProfileError::ZeroQuota);
        }
        // The hypervisor filters PCI segment 0 only, so reject other domains.
        if let Some(gpu) = self.gpu_pcie.as_deref()
            && !parse_pcie_bdf(gpu).is_some_and(|b| b.0 == 0)
        {
            return Err(ProfileError::InvalidGpuPcie);
        }
        if let Some(nvme) = self.nvme_pcie.as_deref() {
            let Some(n) = parse_pcie_bdf(nvme).filter(|b| b.0 == 0) else {
                return Err(ProfileError::InvalidNvmePcie);
            };
            if self
                .gpu_pcie
                .as_deref()
                .and_then(parse_pcie_bdf)
                .is_some_and(|g| (g.1, g.2) == (n.1, n.2))
            {
                return Err(ProfileError::InvalidNvmePcie);
            }
        }
        if self.partitions.len() > 16 || !self.partitions.iter().all(|p| is_valid_partuuid(p)) {
            return Err(ProfileError::InvalidPartitionId);
        }
        // APP-06: reject explicit contradiction between `os_family` and `efi_path`.
        let lower_efi = efi.to_ascii_lowercase();
        if let Some(family) = self.os_family {
            let looks_win = lower_efi.contains("microsoft") || lower_efi.contains("bootmgfw");
            let looks_linux = lower_efi.contains("vmlinuz")
                || lower_efi.contains("grub")
                || lower_efi.contains("systemd-boot");
            if (family == OsFamily::Linux && looks_win)
                || (family == OsFamily::Windows && looks_linux)
            {
                return Err(ProfileError::OsFamilyMismatch);
            }
        }
        Ok(())
    }

    /// Detect partition overlaps with another profile (spec §1 warning:
    /// "both OSes mounting the same partition for write").
    ///
    /// Comparison strips optional `{...}` braces and ignores ASCII case so
    /// Windows and Linux representations of the same GPT `PARTUUID` match.
    /// Duplicate entries in the result are removed.
    #[must_use]
    pub fn overlapping_partitions(&self, other: &OsProfile) -> Vec<&str> {
        let mut overlaps: Vec<&str> = Vec::new();
        for p in &self.partitions {
            let cp = canonical_partition_id(p);
            let matches_other = other
                .partitions
                .iter()
                .any(|q| canonical_partition_id(q).eq_ignore_ascii_case(cp));
            let already_listed = overlaps
                .iter()
                .any(|existing| canonical_partition_id(existing).eq_ignore_ascii_case(cp));
            if matches_other && !already_listed {
                overlaps.push(p.as_str());
            }
        }
        overlaps
    }
}

/// Profile validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError {
    /// Slot id 0 is reserved.
    ZeroId,
    /// Name must not be empty.
    EmptyName,
    /// EFI loader path must not be empty.
    EmptyEfiPath,
    /// RAM quota must be positive.
    ZeroQuota,
    /// `gpu_pcie` is not a valid segment-0 `BB:DD.F` or `0000:BB:DD.F` address.
    InvalidGpuPcie,
    /// `nvme_pcie` is invalid, outside segment 0, or the same device as the GPU.
    InvalidNvmePcie,
    /// Partition list exceeds 16 entries or contains a non-GUID identifier (APP-07).
    InvalidPartitionId,
    /// Explicit `os_family` contradicts `efi_path` (APP-06).
    OsFamilyMismatch,
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::ZeroId => "slot id must be non-zero",
            Self::EmptyName => "OS name must be 1..=64 bytes",
            Self::EmptyEfiPath => "EFI loader path must not be empty",
            Self::ZeroQuota => "RAM quota must be positive",
            Self::InvalidGpuPcie => "GPU PCIe address must be BB:DD.F or 0000:BB:DD.F",
            Self::InvalidNvmePcie => {
                "NVMe PCIe address must be BB:DD.F or 0000:BB:DD.F and differ from the GPU"
            }
            Self::InvalidPartitionId => "partitions must be <= 16 canonical GPT PARTUUIDs",
            Self::OsFamilyMismatch => "explicit os_family contradicts efi_path",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for ProfileError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: u32) -> OsProfile {
        OsProfile {
            id,
            name: "Test OS".into(),
            os_family: None,
            efi_path: "EFI/Test/test.efi".into(),
            ram_quota: 16 * 1024 * 1024 * 1024,
            gpu_pcie: None,
            nvme_pcie: None,
            partitions: vec!["12345678-1234-1234-1234-123456789abc".into()],
        }
    }

    #[test]
    fn valid_profile_passes() {
        let mut p = profile(1);
        p.gpu_pcie = Some("01:00.0".into());
        assert_eq!(p.validate(), Ok(()));
        p.gpu_pcie = Some("0000:0a:1f.7".into());
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn invalid_gpu_pcie_rejected() {
        let mut p = profile(1);
        p.gpu_pcie = Some("01:20.0".into());
        assert_eq!(p.validate(), Err(ProfileError::InvalidGpuPcie));
        p.gpu_pcie = Some("not-a-bdf".into());
        assert_eq!(p.validate(), Err(ProfileError::InvalidGpuPcie));
        p.gpu_pcie = Some("0001:01:00.0".into());
        assert_eq!(p.validate(), Err(ProfileError::InvalidGpuPcie));
    }

    #[test]
    fn nvme_pcie_validated_and_distinct_from_gpu() {
        let mut p = profile(1);
        p.nvme_pcie = Some("02:00.0".into());
        assert_eq!(p.validate(), Ok(()));
        p.gpu_pcie = Some("02:00.1".into());
        assert_eq!(p.validate(), Err(ProfileError::InvalidNvmePcie));
        p.gpu_pcie = None;
        p.nvme_pcie = Some("zz".into());
        assert_eq!(p.validate(), Err(ProfileError::InvalidNvmePcie));
    }

    #[test]
    fn zero_id_rejected() {
        let mut p = profile(0);
        assert_eq!(p.validate(), Err(ProfileError::ZeroId));
        p.id = 1;
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn empty_name_rejected() {
        let mut p = profile(1);
        p.name = "   ".into();
        assert_eq!(p.validate(), Err(ProfileError::EmptyName));
    }

    #[test]
    fn empty_efi_path_rejected() {
        let mut p = profile(1);
        p.efi_path = String::new();
        assert_eq!(p.validate(), Err(ProfileError::EmptyEfiPath));
    }

    #[test]
    fn zero_quota_rejected() {
        let mut p = profile(1);
        p.ram_quota = 0;
        assert_eq!(p.validate(), Err(ProfileError::ZeroQuota));
    }

    #[test]
    fn overlapping_partitions_detected_case_insensitive_and_deduped() {
        let mut a = profile(1);
        a.partitions
            .push("{12345678-1234-1234-1234-123456789ABC}".into());
        let mut b = profile(2);
        b.partitions = vec![
            "{12345678-1234-1234-1234-123456789ABC}".into(),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
        ];
        assert_eq!(
            a.overlapping_partitions(&b),
            vec!["12345678-1234-1234-1234-123456789abc"]
        );
    }

    #[test]
    fn no_overlap_when_partitions_differ() {
        let a = profile(1);
        let mut b = profile(2);
        b.partitions = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into()];
        assert!(a.overlapping_partitions(&b).is_empty());
    }
}
