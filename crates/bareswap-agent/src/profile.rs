// SPDX-License-Identifier: MIT OR Apache-2.0

//! OS profiles (spec §1): the binding between a boot slot and what the
//! hypervisor may give it (RAM quota, GPU, owned partitions).

/// One OS slot profile.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// PCIe address of the GPU assigned to this slot (e.g. `01:00.0`);
    /// `None` means "no GPU filtering for this slot".
    pub gpu_pcie: Option<String>,
    /// Disk partitions this OS considers its own. Used to warn when both
    /// OSes would mount the same partition for writing.
    pub partitions: Vec<String>,
}

impl OsProfile {
    /// Validate profile invariants (spec §1).
    ///
    /// Checks:
    /// * id != 0 (slot 0 is reserved),
    /// * non-empty name and efi_path,
    /// * ram_quota > 0.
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
        Ok(())
    }

    /// Detect partition overlaps with another profile (spec §1 warning:
    /// "both OSes mounting the same partition for write").
    #[must_use]
    pub fn overlapping_partitions(&self, other: &OsProfile) -> Vec<&str> {
        self.partitions
            .iter()
            .filter(|p| other.partitions.iter().any(|q| q == *p))
            .map(String::as_str)
            .collect()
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
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::ZeroId => "slot id must be non-zero",
            Self::EmptyName => "OS name must not be empty",
            Self::EmptyEfiPath => "EFI loader path must not be empty",
            Self::ZeroQuota => "RAM quota must be positive",
        };
        f.write_str(msg)
    }
}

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
            partitions: vec!["/dev/nvme0n1p3".into()],
        }
    }

    #[test]
    fn valid_profile_passes() {
        assert_eq!(profile(1).validate(), Ok(()));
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
    fn overlapping_partitions_detected() {
        let a = profile(1);
        let mut b = profile(2);
        b.partitions = vec!["/dev/nvme0n1p3".into(), "/dev/nvme0n1p5".into()];
        assert_eq!(a.overlapping_partitions(&b), vec!["/dev/nvme0n1p3"]);
    }

    #[test]
    fn no_overlap_when_partitions_differ() {
        let a = profile(1);
        let mut b = profile(2);
        b.partitions = vec!["/dev/sda1".into()];
        assert!(a.overlapping_partitions(&b).is_empty());
    }
}
