// SPDX-License-Identifier: MIT OR Apache-2.0

//! OS profiles (spec §1): the binding between a boot slot and what the
//! hypervisor may give it (RAM quota, GPU, owned partitions).

use serde::{Deserialize, Serialize};

/// One OS slot profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsProfile {
    /// Slot id (1-based; 0 is reserved for "no OS").
    pub id: u32,
    /// Human-readable name ("Windows 11", "NixOS", ...).
    pub name: String,
    /// Path to the `.efi` loader on the ESP, relative to the ESP root
    /// (e.g. `EFI/Microsoft/Boot/bootmgfw.efi`).
    pub efi_path: String,
    /// RAM quota in bytes for this slot.
    pub ram_quota: u64,
    /// PCIe address of the GPU assigned to this slot (e.g. `01:00.0` or
    /// `0000:01:00.0`); `None` means "no GPU filtering for this slot".
    pub gpu_pcie: Option<String>,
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

/// Validate a PCIe BDF address string (`"BB:DD.F"` or `"DDDD:BB:DD.F"`).
pub(crate) fn is_valid_pcie_bdf(s: &str) -> bool {
    let trimmed = s.trim();
    let (bus_str, dev_fn) = match trimmed.split_once(':') {
        Some((first, rest)) => {
            if let Some((bus, df)) = rest.split_once(':') {
                if u16::from_str_radix(first, 16).is_err() {
                    return false;
                }
                (bus, df)
            } else {
                (first, rest)
            }
        }
        None => return false,
    };
    let Some((dev_str, fn_str)) = dev_fn.split_once('.') else {
        return false;
    };
    let (Ok(_bus), Ok(dev), Ok(func)) = (
        u8::from_str_radix(bus_str, 16),
        u8::from_str_radix(dev_str, 16),
        u8::from_str_radix(fn_str, 16),
    ) else {
        return false;
    };
    dev < 32 && func < 8
}

impl OsProfile {
    /// Validate profile invariants (spec §1).
    ///
    /// Checks:
    /// * `id != 0` (slot 0 is reserved),
    /// * non-empty `name` and `efi_path`,
    /// * `ram_quota > 0`,
    /// * valid `gpu_pcie` BDF format when present.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.id == 0 {
            return Err(ProfileError::ZeroId);
        }
        if self.name.trim().is_empty() {
            return Err(ProfileError::EmptyName);
        }
        if self.efi_path.trim().is_empty() {
            return Err(ProfileError::EmptyEfiPath);
        }
        if self.ram_quota == 0 {
            return Err(ProfileError::ZeroQuota);
        }
        if let Some(gpu) = self.gpu_pcie.as_deref()
            && !is_valid_pcie_bdf(gpu)
        {
            return Err(ProfileError::InvalidGpuPcie);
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
    /// `gpu_pcie` is not a valid `BB:DD.F` or `DDDD:BB:DD.F` address.
    InvalidGpuPcie,
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::ZeroId => "slot id must be non-zero",
            Self::EmptyName => "OS name must not be empty",
            Self::EmptyEfiPath => "EFI loader path must not be empty",
            Self::ZeroQuota => "RAM quota must be positive",
            Self::InvalidGpuPcie => "GPU PCIe address must be BB:DD.F or DDDD:BB:DD.F",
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
            efi_path: "EFI/Test/test.efi".into(),
            ram_quota: 16 * 1024 * 1024 * 1024,
            gpu_pcie: None,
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
