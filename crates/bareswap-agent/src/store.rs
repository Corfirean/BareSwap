// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serializable profile configuration, conflict reporting, and UEFI
//! `BootOrder` backup (stage 3 foundation).

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::profile::{OsProfile, ProfileError, parse_pcie_bdf};
use crate::safety::{DiskIsolationMode, OsFamily};

/// Current profile config schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum OS slots supported in v1 (spec §1).
pub const MAX_PROFILES_V1: usize = 2;

/// Preset or custom resource allocation policy across the two OS slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResourceSplitMode {
    /// Split RAM evenly (50% / 50%) between Slot 1 and Slot 2.
    #[default]
    Balanced,
    /// Favor Slot 1 (75% RAM) with a lean Slot 2 (25% RAM).
    PrimaryHeavy,
    /// Favor Slot 2 (25% Slot 1 / 75% Slot 2).
    SecondaryHeavy,
    /// Manual per-slot RAM quotas and PCIe bindings configured in Slots.
    Custom,
}

fn default_true() -> bool {
    true
}

/// Persistent anti-brick, watchdog, and logging settings synced across OSes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionConfig {
    /// Storage isolation strategy (`dedicated_pcie_nvme` or `shared_disk_partitions`).
    pub disk_mode: DiskIsolationMode,
    /// Resource splitting preset across Slot 1 and Slot 2.
    #[serde(default)]
    pub resource_split_mode: ResourceSplitMode,
    /// Hardware PM Timer watchdog timeout in seconds (`5..=60`).
    pub watchdog_timeout_secs: u32,
    /// Consecutive unconfirmed boots before Boot Guard auto-bypasses HV (`1..=5`).
    pub boot_guard_max_failures: u8,
    /// Global swap hotkey string (e.g. `"Ctrl+Alt+S"`).
    pub hotkey: String,
    /// Require an explicit confirmation click before triggering a hot-swap.
    #[serde(default = "default_true")]
    pub confirm_before_swap: bool,
    /// Write `\EFI\BARESWAP\BOOT.LOG` when ESP free space >= 4 MiB.
    pub esp_boot_logging: bool,
    /// Flush OS filesystem caches before triggering fake-S3 swap.
    pub pre_swap_sync: bool,
    /// User acknowledged BitLocker recovery key backup.
    pub bitlocker_recovery_key_backed_up: bool,
    /// Experimental: preserve `chainload_under_hv` across UI saves (BOOT-07).
    #[serde(default)]
    pub chainload_under_hv: bool,
    /// Optional path to mirror read-only `config.json` onto ESP/USB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_mirror_path: Option<String>,
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            disk_mode: DiskIsolationMode::DedicatedPcieNvme,
            resource_split_mode: ResourceSplitMode::Balanced,
            watchdog_timeout_secs: 15,
            boot_guard_max_failures: 2,
            hotkey: "Ctrl+Alt+S".into(),
            confirm_before_swap: true,
            esp_boot_logging: true,
            pre_swap_sync: true,
            bitlocker_recovery_key_backed_up: false,
            chainload_under_hv: false,
            esp_mirror_path: None,
        }
    }
}

/// Persistent OS profile configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    /// Schema version ([`CONFIG_SCHEMA_VERSION`]).
    pub version: u32,
    /// Configured OS slots (1..=2 in v1).
    pub profiles: Vec<OsProfile>,
    /// Anti-brick, watchdog, and logging preferences.
    #[serde(default)]
    pub protection: ProtectionConfig,
}

/// Non-fatal or blocking resource conflicts detected across OS slots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictReport {
    /// GPT `PARTUUID`s claimed by more than one slot.
    pub shared_partitions: Vec<String>,
    /// PCIe GPU address assigned to both slots, if any.
    pub shared_gpu: Option<String>,
    /// PCIe device (`DDDD:BB:DD`) given to one slot as NVMe and to the other
    /// as NVMe or GPU (HV-07): it cannot be isolated, so the HV refuses to start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_nvme: Option<String>,
}

impl ConflictReport {
    /// `true` when no partition or GPU conflict exists.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.shared_partitions.is_empty() && self.shared_gpu.is_none() && self.shared_nvme.is_none()
    }
}

/// Validate an optional ESP mirror path (APP-08).
///
/// Rejects UNC paths (both `\\host\share` and `//host/share`), device prefixes,
/// NUL bytes, parent directory traversal (`..`), and any path that does not end
/// with `EFI/BARESWAP/config.json` (ASCII case-insensitive).
#[must_use]
pub fn is_safe_esp_mirror_path(raw: &str) -> bool {
    use std::path::{Component, Prefix};
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('\0')
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with(r"\??\")
    {
        return false;
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() && !trimmed.starts_with('/') {
        return false;
    }
    let mut normals: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(_) => {}
                _ => return false,
            },
            Component::ParentDir => return false,
            Component::Normal(s) => {
                let Some(s_str) = s.to_str() else {
                    return false;
                };
                normals.push(s_str);
            }
            Component::RootDir | Component::CurDir => {}
        }
    }
    let n = normals.len();
    n >= 3
        && normals[n - 3].eq_ignore_ascii_case("efi")
        && normals[n - 2].eq_ignore_ascii_case("bareswap")
        && normals[n - 1].eq_ignore_ascii_case("config.json")
}

/// Validation errors for [`ProfileConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// Schema version does not match [`CONFIG_SCHEMA_VERSION`].
    UnsupportedVersion,
    /// More than [`MAX_PROFILES_V1`] profiles configured.
    TooManyProfiles,
    /// Two profiles share the same slot id.
    DuplicateSlotId,
    /// An individual profile failed validation.
    InvalidProfile(ProfileError),
    /// A protection setting (timeout, fail limit, or mirror path) is out of bounds (APP-07/08).
    InvalidProtectionConfig,
    /// No unused UEFI `Boot####` identifier (`0x0001..=0xFFFE`) is available (APP-10).
    NoFreeBootId,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported profile config version"),
            Self::TooManyProfiles => f.write_str("v1 supports at most two OS profiles"),
            Self::DuplicateSlotId => f.write_str("duplicate OS slot id"),
            Self::InvalidProfile(err) => write!(f, "invalid OS profile: {err}"),
            Self::InvalidProtectionConfig => {
                f.write_str("protection config out of bounds or unsafe mirror path")
            }
            Self::NoFreeBootId => f.write_str("no unused UEFI Boot#### identifier available"),
        }
    }
}

impl core::error::Error for ConfigError {}

impl ProfileConfig {
    /// Default two-slot configuration used on first launch / fallback mode.
    #[must_use]
    pub fn default_demo() -> Self {
        const GIB: u64 = 1024 * 1024 * 1024;
        Self {
            version: CONFIG_SCHEMA_VERSION,
            profiles: vec![
                OsProfile {
                    id: 1,
                    name: "Windows".into(),
                    os_family: Some(OsFamily::Windows),
                    efi_path: "EFI/Microsoft/Boot/bootmgfw.efi".into(),
                    ram_quota: 16 * GIB,
                    gpu_pcie: Some("01:00.0".into()),
                    nvme_pcie: None,
                    partitions: Vec::new(),
                },
                OsProfile {
                    id: 2,
                    name: "Linux".into(),
                    os_family: Some(OsFamily::Linux),
                    efi_path: "EFI/Linux/vmlinuz.efi".into(),
                    ram_quota: 16 * GIB,
                    gpu_pcie: None,
                    nvme_pcie: None,
                    partitions: Vec::new(),
                },
            ],
            protection: ProtectionConfig::default(),
        }
    }

    /// Validate all profiles and return a [`ConflictReport`] covering shared
    /// partitions and exclusive GPU bindings.
    pub fn validate_all(&self) -> Result<ConflictReport, ConfigError> {
        if self.version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedVersion);
        }
        if self.profiles.len() > MAX_PROFILES_V1 {
            return Err(ConfigError::TooManyProfiles);
        }
        if !(5..=60).contains(&self.protection.watchdog_timeout_secs)
            || !(1..=5).contains(&self.protection.boot_guard_max_failures)
        {
            return Err(ConfigError::InvalidProtectionConfig);
        }
        if let Some(mirror) = self.protection.esp_mirror_path.as_deref() {
            let trimmed = mirror.trim();
            // APP-08: reject UNC (both \\host and //host), device prefixes, parent traversal,
            // and any path not ending with `EFI/BARESWAP/config.json`.
            if !is_safe_esp_mirror_path(trimmed) {
                return Err(ConfigError::InvalidProtectionConfig);
            }
        }
        for (i, p) in self.profiles.iter().enumerate() {
            p.validate().map_err(ConfigError::InvalidProfile)?;
            if self.profiles[..i].iter().any(|prev| prev.id == p.id) {
                return Err(ConfigError::DuplicateSlotId);
            }
        }

        let mut report = ConflictReport::default();
        if self.profiles.len() == 2 {
            let a = &self.profiles[0];
            let b = &self.profiles[1];
            report.shared_partitions = a
                .overlapping_partitions(b)
                .into_iter()
                .map(str::to_owned)
                .collect();
            // APP-04: compare normalized (domain, bus, device) so 01:00.0,
            // 0000:01:00.0, 1:0.0, and 01:00.1 are all detected as the same GPU.
            if let (Some(ga), Some(gb)) = (
                a.gpu_pcie.as_deref().and_then(parse_pcie_bdf),
                b.gpu_pcie.as_deref().and_then(parse_pcie_bdf),
            ) && (ga.0, ga.1, ga.2) == (gb.0, gb.1, gb.2)
            {
                report.shared_gpu = Some(format!("{:04x}:{:02x}:{:02x}", ga.0, ga.1, ga.2));
            }
            // HV-07: an NVMe controller of one slot must not be any device of the other.
            let dev = |s: Option<&str>| s.and_then(parse_pcie_bdf).map(|b| (b.0, b.1, b.2));
            let (ga, na) = (dev(a.gpu_pcie.as_deref()), dev(a.nvme_pcie.as_deref()));
            let (gb, nb) = (dev(b.gpu_pcie.as_deref()), dev(b.nvme_pcie.as_deref()));
            let clash = [(na, nb), (na, gb), (ga, nb)]
                .into_iter()
                .find_map(|(x, y)| x.zip(y).filter(|(x, y)| x == y).map(|(x, _)| x));
            if let Some(d) = clash {
                report.shared_nvme = Some(format!("{:04x}:{:02x}:{:02x}", d.0, d.1, d.2));
            }
        }
        Ok(report)
    }

    /// Serialize this config as pretty JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a config from JSON.
    pub fn from_json(input: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(input)
    }

    /// Load a validated [`ProfileConfig`] from `path`.
    pub fn load_from_file(path: &Path) -> io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_json(&raw).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    /// Atomically write this config to `path` (write temp file, then rename).
    pub fn save_to_file_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let json = self
            .to_json()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        // BOOT-07: keep config within UEFI reader's 16 KiB limit.
        if json.len() > 16_384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized config exceeds 16 KiB UEFI limit",
            ));
        }
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write as _;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?; // APP-14: ensure durability before atomic rename.
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Saved UEFI `BootOrder` backup used to cleanly uninstall BareSwap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootBackup {
    /// The `Boot####` id created for BareSwap, if one was added.
    pub created_boot_id: Option<u16>,
    /// Original firmware `BootOrder` before BareSwap modified it.
    pub original_boot_order: Vec<u16>,
}

impl BootBackup {
    /// Serialize this backup as pretty JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a backup from JSON.
    pub fn from_json(input: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile(id: u32, name: &str, gpu: Option<&str>, part: &str) -> OsProfile {
        OsProfile {
            id,
            name: name.into(),
            os_family: None,
            efi_path: "EFI/Test/boot.efi".into(),
            ram_quota: 16 * 1024 * 1024 * 1024,
            gpu_pcie: gpu.map(str::to_owned),
            nvme_pcie: None,
            partitions: vec![part.into()],
        }
    }

    #[test]
    fn clean_two_os_config_roundtrips_json() {
        let cfg = ProfileConfig {
            version: CONFIG_SCHEMA_VERSION,
            profiles: vec![
                sample_profile(
                    1,
                    "Windows 11",
                    Some("01:00.0"),
                    "11111111-1111-1111-1111-111111111111",
                ),
                sample_profile(
                    2,
                    "Linux",
                    Some("0c:00.0"),
                    "22222222-2222-2222-2222-222222222222",
                ),
            ],
            protection: ProtectionConfig::default(),
        };
        let report = cfg.validate_all().unwrap();
        assert!(report.is_clean());

        let json = cfg.to_json().unwrap();
        let back = ProfileConfig::from_json(&json).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn detects_shared_partition_and_shared_gpu() {
        let cfg = ProfileConfig {
            version: CONFIG_SCHEMA_VERSION,
            profiles: vec![
                sample_profile(
                    1,
                    "Windows 11",
                    Some("01:00.0"),
                    "11111111-1111-1111-1111-111111111111",
                ),
                sample_profile(
                    2,
                    "Linux",
                    Some("01:00.0"),
                    "{11111111-1111-1111-1111-111111111111}",
                ),
            ],
            protection: ProtectionConfig::default(),
        };
        let report = cfg.validate_all().unwrap();
        assert!(!report.is_clean());
        assert_eq!(report.shared_partitions.len(), 1);
        assert_eq!(report.shared_gpu.as_deref(), Some("0000:01:00"));
        assert!(report.shared_nvme.is_none());

        let mut nv = cfg.clone();
        nv.profiles[0].gpu_pcie = None;
        nv.profiles[1].gpu_pcie = None;
        nv.profiles[0].nvme_pcie = Some("02:00.0".into());
        nv.profiles[1].nvme_pcie = Some("0000:02:00.0".into());
        let r = nv.validate_all().unwrap();
        assert_eq!(r.shared_nvme.as_deref(), Some("0000:02:00"));
        assert!(!r.is_clean());

        // APP-04: different notations and sibling functions of the same GPU must conflict.
        for (a, b) in [
            ("01:00.0", "0000:01:00.0"),
            ("1:0.0", "01:00.0"),
            ("01:00.0", "01:00.1"),
        ] {
            let c = ProfileConfig {
                version: CONFIG_SCHEMA_VERSION,
                profiles: vec![
                    sample_profile(1, "Win", Some(a), "11111111-1111-1111-1111-111111111111"),
                    sample_profile(2, "Lin", Some(b), "22222222-2222-2222-2222-222222222222"),
                ],
                protection: ProtectionConfig::default(),
            };
            assert!(
                c.validate_all().unwrap().shared_gpu.is_some(),
                "expected GPU conflict for {a} vs {b}"
            );
        }

        // APP-07/08: invalid watchdog timeout and UNC mirror path rejected.
        let mut bad = ProfileConfig::default_demo();
        bad.protection.watchdog_timeout_secs = 0;
        assert_eq!(
            bad.validate_all(),
            Err(ConfigError::InvalidProtectionConfig)
        );
        bad.protection.watchdog_timeout_secs = 15;
        bad.protection.esp_mirror_path = Some(r"\\attacker\share\config.json".into());
        assert_eq!(
            bad.validate_all(),
            Err(ConfigError::InvalidProtectionConfig)
        );
    }

    #[test]
    fn rejects_duplicate_ids_and_more_than_two_slots() {
        let dup = ProfileConfig {
            version: CONFIG_SCHEMA_VERSION,
            profiles: vec![
                sample_profile(1, "A", None, "11111111-1111-1111-1111-111111111111"),
                sample_profile(1, "B", None, "22222222-2222-2222-2222-222222222222"),
            ],
            protection: ProtectionConfig::default(),
        };
        assert_eq!(dup.validate_all(), Err(ConfigError::DuplicateSlotId));

        let too_many = ProfileConfig {
            version: CONFIG_SCHEMA_VERSION,
            profiles: vec![
                sample_profile(1, "A", None, "11111111-1111-1111-1111-111111111111"),
                sample_profile(2, "B", None, "22222222-2222-2222-2222-222222222222"),
                sample_profile(3, "C", None, "33333333-3333-3333-3333-333333333333"),
            ],
            protection: ProtectionConfig::default(),
        };
        assert_eq!(too_many.validate_all(), Err(ConfigError::TooManyProfiles));
    }

    #[test]
    fn boot_backup_roundtrips_json() {
        let backup = BootBackup {
            created_boot_id: Some(0x0004),
            original_boot_order: vec![0x0000, 0x0002, 0x0001],
        };
        let json = backup.to_json().unwrap();
        let back = BootBackup::from_json(&json).unwrap();
        assert_eq!(backup, back);
    }

    #[test]
    fn profile_config_atomic_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("bareswap_store_test_{}", std::process::id()));
        let path = dir.join("profiles.json");
        let cfg = ProfileConfig::default_demo();

        cfg.save_to_file_atomic(&path).unwrap();
        let loaded = ProfileConfig::load_from_file(&path).unwrap();
        assert_eq!(loaded, cfg);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn esp_mirror_path_rejects_unc_and_arbitrary_paths() {
        // APP-08: reject forward-slash UNC, backslash UNC, traversal, and non-ESP paths.
        assert!(!is_safe_esp_mirror_path("//evil/share/config.json"));
        assert!(!is_safe_esp_mirror_path(
            r"\\evil\share\EFI\BARESWAP\config.json"
        ));
        assert!(!is_safe_esp_mirror_path(r"C:\Windows\System32\cmd.exe"));
        assert!(!is_safe_esp_mirror_path(r"S:\EFI\BARESWAP\..\config.json"));
        assert!(!is_safe_esp_mirror_path(
            "/boot/efi/EFI/BARESWAP/../config.json"
        ));
        assert!(!is_safe_esp_mirror_path("/boot/efi/EFI/config.json"));
        // Valid ESP mirror paths pass.
        assert!(is_safe_esp_mirror_path(
            "/boot/efi/EFI/BARESWAP/config.json"
        ));
        // A drive-letter path is absolute only on Windows; elsewhere it is a
        // relative file name and must be rejected.
        assert_eq!(
            is_safe_esp_mirror_path(r"S:\EFI\BARESWAP\config.json"),
            cfg!(windows)
        );
    }
}
