// SPDX-License-Identifier: MIT OR Apache-2.0

//! Anti-brick and cross-OS safety auditor (`docs/safety-and-logging.md`).
//!
//! Pure, deterministic pre-flight evaluator covering all supported v1 OS
//! combinations (`Windows + Linux`, `Linux + Linux`, `Windows + Windows`)
//! and both storage isolation modes (dedicated NVMe PCIe BDF hiding and
//! shared-disk partition protection).

use serde::{Deserialize, Serialize};

/// Minimum ESP free space (4 MiB) before warning and disabling ESP boot logging.
pub const MIN_SAFE_ESP_FREE_BYTES: u64 = 4 * 1024 * 1024;

/// Guest OS family for a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    /// Microsoft Windows 10/11.
    Windows,
    /// Linux distribution (UEFI x86-64).
    Linux,
}

/// Storage isolation topology between the two OS slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskIsolationMode {
    /// Each OS owns a dedicated physical NVMe/SATA PCIe controller hidden from
    /// the other slot via ECAM filtering.
    DedicatedPcieNvme,
    /// Both OSes share a physical disk with separate partitions protected by
    /// pre-swap flush, unmount, and conflict blocking.
    SharedDiskPartitions,
}

/// Severity of a pre-flight safety check finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetySeverity {
    /// Hard blocker: swap / install MUST be refused until resolved.
    Blocker,
    /// Risk warning: requires user awareness or acknowledgement.
    Warning,
    /// Informational status.
    Info,
}

/// One structured safety audit finding for CLI/UI display and logging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyFinding {
    /// Stable machine-readable code (e.g. `WIN_FAST_STARTUP`).
    pub code: String,
    /// Severity level.
    pub severity: SafetySeverity,
    /// Short human-readable summary.
    pub title: String,
    /// Concrete remediation step for the user.
    pub remediation: String,
}

/// Captured host + profile safety inputs evaluated before install or swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSafetySnapshot {
    /// OS family in Slot 1.
    pub slot1_os: OsFamily,
    /// OS family in Slot 2.
    pub slot2_os: OsFamily,
    /// Storage isolation mode.
    pub disk_mode: DiskIsolationMode,
    /// Windows `HiberbootEnabled` (Fast Startup).
    pub windows_fast_startup: Option<bool>,
    /// Windows Hibernation (`hiberfil.sys` active).
    pub windows_hibernation: Option<bool>,
    /// Windows BitLocker protection active on system volume.
    pub windows_bitlocker_active: Option<bool>,
    /// User explicitly confirmed BitLocker recovery key is backed up.
    pub bitlocker_recovery_key_backed_up: bool,
    /// Platform supports ACPI S3 sleep (`powercfg /a` / `/sys/power/mem_sleep`).
    pub s3_sleep_supported: Option<bool>,
    /// Partitions currently claimed/mounted RW by both slots.
    pub shared_writable_partitions: Vec<String>,
    /// Both Linux slots share the same swap partition or `resume=` target;
    /// `None` when it could not be determined (APP-03).
    pub shared_linux_swap: Option<bool>,
    /// Linux currently has `/boot/efi` (ESP) mounted read-write.
    pub esp_mounted_rw_in_linux: bool,
    /// GPU PCIe BDF claimed by both slots.
    pub shared_gpu_bdf: Option<String>,
    /// Storage controller PCIe BDF claimed by both slots (Mode A).
    pub shared_nvme_bdf: Option<String>,
    /// Every slot has an `nvme_pcie` controller configured, so dedicated-disk
    /// mode actually hides one slot's disk from the other (HV-07 / APP-03).
    pub dedicated_nvme_configured: bool,
    /// Current `BareSwapBootState.fail_count`; `None` when unreadable (APP-03).
    pub boot_guard_fail_count: Option<u8>,
    /// Configured `BareSwapBootState.max_failures`.
    pub boot_guard_max_failures: u8,
    /// Free bytes on the EFI System Partition, if known.
    pub esp_free_bytes: Option<u64>,
    /// Profile/config validation error, if any (APP-03: never silently ignore).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_validation_error: Option<String>,
}

impl Default for HostSafetySnapshot {
    fn default() -> Self {
        Self {
            slot1_os: OsFamily::Windows,
            slot2_os: OsFamily::Linux,
            disk_mode: DiskIsolationMode::DedicatedPcieNvme,
            windows_fast_startup: Some(false),
            windows_hibernation: Some(false),
            windows_bitlocker_active: Some(false),
            bitlocker_recovery_key_backed_up: false,
            s3_sleep_supported: Some(true),
            shared_writable_partitions: Vec::new(),
            shared_linux_swap: Some(false),
            esp_mounted_rw_in_linux: false,
            shared_gpu_bdf: None,
            shared_nvme_bdf: None,
            dedicated_nvme_configured: true,
            boot_guard_fail_count: Some(0),
            boot_guard_max_failures: 2,
            esp_free_bytes: Some(64 * 1024 * 1024),
            config_validation_error: None,
        }
    }
}

/// Complete safety audit verdict returned to the agent and Tauri UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyReport {
    /// Human-readable OS pair label (e.g. `"Windows + Linux"`).
    pub combination: String,
    /// `true` iff there are zero `Blocker` findings.
    pub can_swap: bool,
    /// `true` iff installation / `BootNext` trial is safe to proceed.
    pub can_install: bool,
    /// All findings ordered from most severe to informational.
    pub findings: Vec<SafetyFinding>,
}

fn os_label(os: OsFamily) -> &'static str {
    match os {
        OsFamily::Windows => "Windows",
        OsFamily::Linux => "Linux",
    }
}

/// Run the full cross-OS anti-brick safety audit against `snap`.
#[must_use]
pub fn audit_safety(snap: &HostSafetySnapshot) -> SafetyReport {
    let mut findings = Vec::new();
    let has_windows = snap.slot1_os == OsFamily::Windows || snap.slot2_os == OsFamily::Windows;
    let both_linux = snap.slot1_os == OsFamily::Linux && snap.slot2_os == OsFamily::Linux;
    let has_linux = snap.slot1_os == OsFamily::Linux || snap.slot2_os == OsFamily::Linux;
    let both_windows = snap.slot1_os == OsFamily::Windows && snap.slot2_os == OsFamily::Windows;

    // 0. Configuration validity (APP-03).
    if let Some(err) = &snap.config_validation_error {
        findings.push(SafetyFinding {
            code: "CONFIG_INVALID".into(),
            severity: SafetySeverity::Blocker,
            title: format!("Configuration validation failed: {err}"),
            remediation: "Fix invalid profile or protection settings in the Slots/Protection tabs."
                .into(),
        });
    }

    // 1. Hardware PCIe exclusivity (GPU + dedicated NVMe).
    if let Some(gpu) = &snap.shared_gpu_bdf {
        findings.push(SafetyFinding {
            code: "SHARED_GPU_BDF".into(),
            severity: SafetySeverity::Blocker,
            title: format!("GPU {gpu} is assigned to both OS slots"),
            remediation: "Assign distinct GPU PCIe BDFs (e.g. dGPU vs iGPU) to each slot.".into(),
        });
    }
    if let Some(nvme) = &snap.shared_nvme_bdf {
        findings.push(SafetyFinding {
            code: "SHARED_NVME_BDF".into(),
            severity: SafetySeverity::Blocker,
            title: format!("NVMe controller {nvme} is assigned to both slots"),
            remediation:
                "Assign separate NVMe controllers per OS or switch to SharedDiskPartitions mode."
                    .into(),
        });
    }

    if snap.disk_mode == DiskIsolationMode::DedicatedPcieNvme && !snap.dedicated_nvme_configured {
        findings.push(SafetyFinding {
            code: "NVME_ISOLATION_UNCONFIGURED".into(),
            severity: SafetySeverity::Blocker,
            title: "Dedicated-NVMe mode is selected, but not every slot has an NVMe controller"
                .into(),
            remediation:
                "Set `nvme_pcie` for both slots (the hypervisor then hides each controller from the other slot) or switch to SharedDiskPartitions mode."
                    .into(),
        });
    }

    // 2. Filesystem & partition corruption guards.
    if !snap.shared_writable_partitions.is_empty() {
        findings.push(SafetyFinding {
            code: "SHARED_RW_PARTITION".into(),
            severity: SafetySeverity::Blocker,
            title: format!(
                "Shared writable partitions detected: {}",
                snap.shared_writable_partitions.join(", ")
            ),
            remediation:
                "Unmount shared partitions before swap or remove them from one slot's auto-mount."
                    .into(),
        });
    }

    if snap.disk_mode == DiskIsolationMode::SharedDiskPartitions {
        findings.push(SafetyFinding {
            code: "SHARED_DISK_MODE".into(),
            severity: SafetySeverity::Info,
            title: "Shared-disk partition mode active".into(),
            remediation:
                "Pre-swap hook will flush filesystems and enforce exclusive mounts before fake-S3."
                    .into(),
        });
    }

    // 3. Windows-specific guards (Windows + Linux or Windows + Windows).
    // APP-02: unknown (`None`) probe results MUST fail closed as Blockers.
    if has_windows {
        match snap.windows_fast_startup {
            Some(true) => findings.push(SafetyFinding {
                code: "WIN_FAST_STARTUP".into(),
                severity: SafetySeverity::Blocker,
                title: "Windows Fast Startup (Hiberboot) is enabled".into(),
                remediation: "Disable Fast Startup in Power Options or run `powercfg /h off` as Administrator.".into(),
            }),
            None => findings.push(SafetyFinding {
                code: "WIN_FAST_STARTUP_UNKNOWN".into(),
                severity: SafetySeverity::Blocker,
                title: "Unable to verify Windows Fast Startup state".into(),
                remediation: "Run BareSwap with permissions to query HiberbootEnabled before swapping.".into(),
            }),
            Some(false) => {}
        }
        match snap.windows_hibernation {
            Some(true) => findings.push(SafetyFinding {
                code: "WIN_HIBERNATION".into(),
                severity: SafetySeverity::Blocker,
                title: "Windows Hibernation (hiberfil.sys) is enabled".into(),
                remediation:
                    "Run `powercfg /h off` so Windows does not lock NTFS volumes across swaps."
                        .into(),
            }),
            None => findings.push(SafetyFinding {
                code: "WIN_HIBERNATION_UNKNOWN".into(),
                severity: SafetySeverity::Blocker,
                title: "Unable to verify Windows Hibernation state".into(),
                remediation: "Verify HibernateEnabled is 0 (`powercfg /h off`) before swapping."
                    .into(),
            }),
            Some(false) => {}
        }
        if !snap.bitlocker_recovery_key_backed_up {
            match snap.windows_bitlocker_active {
                Some(true) => findings.push(SafetyFinding {
                    code: "WIN_BITLOCKER_UNACKED".into(),
                    severity: SafetySeverity::Blocker,
                    title: "BitLocker is active without recovery-key backup confirmation".into(),
                    remediation: "Back up your 48-digit BitLocker recovery key (hypervisor chainload alters TPM PCR4/7) and confirm in Protection.".into(),
                }),
                None => findings.push(SafetyFinding {
                    code: "WIN_BITLOCKER_UNKNOWN".into(),
                    severity: SafetySeverity::Blocker,
                    title: "Unable to verify Windows BitLocker status".into(),
                    remediation: "Run as Administrator to check BitLocker or confirm recovery-key backup in Protection.".into(),
                }),
                Some(false) => {}
            }
        }
        if both_windows && snap.disk_mode == DiskIsolationMode::SharedDiskPartitions {
            findings.push(SafetyFinding {
                code: "DUAL_WINDOWS_SHARED_DISK".into(),
                severity: SafetySeverity::Warning,
                title: "Windows + Windows on a single shared disk".into(),
                remediation: "Use separate physical NVMe drives or ensure each Windows install hides the other's C: volume.".into(),
            });
        }
    }

    // 4. Linux-specific guards (Windows + Linux or Linux + Linux).
    if has_linux && snap.esp_mounted_rw_in_linux {
        findings.push(SafetyFinding {
            code: "LINUX_ESP_RW".into(),
            severity: SafetySeverity::Warning,
            title: "Linux has /boot/efi (ESP) mounted read-write".into(),
            remediation: "Mount /boot/efi read-only (`ro`) or let the pre-swap hook remount/unmount it before swap.".into(),
        });
    }
    if both_linux {
        match snap.shared_linux_swap {
            Some(true) => findings.push(SafetyFinding {
                code: "SHARED_LINUX_SWAP".into(),
                severity: SafetySeverity::Blocker,
                title: "Both Linux slots share the same swap partition".into(),
                remediation: "Give each Linux slot its own swap partition/file and separate `resume=` kernel parameters.".into(),
            }),
            None => findings.push(SafetyFinding {
                code: "SHARED_LINUX_SWAP_UNKNOWN".into(),
                severity: SafetySeverity::Warning,
                title: "Could not verify that the two Linux slots use separate swap".into(),
                remediation: "Check `/proc/swaps` and `resume=` in both slots; a shared swap area corrupts hibernation images.".into(),
            }),
            Some(false) => {}
        }
    }

    // 5. Platform sleep & firmware guards (APP-02: unknown S3 fails closed).
    match snap.s3_sleep_supported {
        Some(false) => findings.push(SafetyFinding {
            code: "NO_ACPI_S3".into(),
            severity: SafetySeverity::Blocker,
            title: "Platform does not expose ACPI S3 sleep (S0ix only)".into(),
            remediation:
                "Enable S3 sleep in BIOS/UEFI; fake-S3 swap requires PM1a_CNT_BLK S3 entry.".into(),
        }),
        None => findings.push(SafetyFinding {
            code: "ACPI_S3_UNKNOWN".into(),
            severity: SafetySeverity::Blocker,
            title: "Unable to verify ACPI S3 sleep availability".into(),
            remediation:
                "Verify `Standby (S3)` is available in `powercfg /a` (or `deep` in `/sys/power/mem_sleep`)."
                    .into(),
        }),
        Some(true) => {}
    }
    match snap.esp_free_bytes {
        Some(free) if free < MIN_SAFE_ESP_FREE_BYTES => findings.push(SafetyFinding {
            code: "ESP_LOW_SPACE".into(),
            severity: SafetySeverity::Warning,
            title: format!("ESP free space is low ({} KiB < 4096 KiB)", free / 1024),
            remediation: "Free space on the EFI System Partition; ESP boot logging is automatically paused below 4 MiB.".into(),
        }),
        None => findings.push(SafetyFinding {
            code: "ESP_FREE_UNKNOWN".into(),
            severity: SafetySeverity::Warning,
            title: "Could not determine free space on the EFI System Partition".into(),
            remediation: "Make sure the ESP has at least 4 MiB free; BOOT.LOG is skipped below that.".into(),
        }),
        Some(_) => {}
    }
    match snap.boot_guard_fail_count {
        Some(0) => {}
        Some(n) => findings.push(SafetyFinding {
            code: "BOOT_GUARD_UNCONFIRMED".into(),
            severity: SafetySeverity::Warning,
            title: format!(
                "Boot Guard recorded {}/{} unconfirmed boots",
                n,
                snap.boot_guard_max_failures.max(1)
            ),
            remediation: "Inspect recent boot logs before swapping; reaching the limit automatically bypasses the hypervisor.".into(),
        }),
        None => findings.push(SafetyFinding {
            code: "BOOT_GUARD_UNKNOWN".into(),
            severity: SafetySeverity::Warning,
            title: "Boot Guard state (BareSwapBootState) is unreadable or not installed".into(),
            remediation: "Run as Administrator/root, or install BareSwap so the Boot Guard counter exists.".into(),
        }),
    }

    let has_blocker = findings
        .iter()
        .any(|f| f.severity == SafetySeverity::Blocker);

    SafetyReport {
        combination: format!("{} + {}", os_label(snap.slot1_os), os_label(snap.slot2_os)),
        can_swap: !has_blocker,
        can_install: !has_blocker,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_windows_linux_dedicated_nvme_passes() {
        let report = audit_safety(&HostSafetySnapshot::default());
        assert_eq!(report.combination, "Windows + Linux");
        assert!(report.can_swap);
        assert!(report.can_install);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn windows_linux_blocks_fast_startup_bitlocker_and_shared_partitions() {
        let snap = HostSafetySnapshot {
            windows_fast_startup: Some(true),
            windows_bitlocker_active: Some(true),
            bitlocker_recovery_key_backed_up: false,
            shared_writable_partitions: vec!["PARTUUID-1234".into()],
            ..HostSafetySnapshot::default()
        };
        let report = audit_safety(&snap);
        assert!(!report.can_swap);
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"WIN_FAST_STARTUP"));
        assert!(codes.contains(&"WIN_BITLOCKER_UNACKED"));
        assert!(codes.contains(&"SHARED_RW_PARTITION"));
    }

    #[test]
    fn linux_linux_blocks_shared_swap_and_warns_esp_rw() {
        let snap = HostSafetySnapshot {
            slot1_os: OsFamily::Linux,
            slot2_os: OsFamily::Linux,
            shared_linux_swap: Some(true),
            esp_mounted_rw_in_linux: true,
            ..HostSafetySnapshot::default()
        };
        let report = audit_safety(&snap);
        assert_eq!(report.combination, "Linux + Linux");
        assert!(!report.can_swap);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "SHARED_LINUX_SWAP")
        );
        assert!(report.findings.iter().any(|f| f.code == "LINUX_ESP_RW"));
    }

    #[test]
    fn windows_windows_shared_disk_warns_and_s0ix_blocks() {
        let snap = HostSafetySnapshot {
            slot1_os: OsFamily::Windows,
            slot2_os: OsFamily::Windows,
            disk_mode: DiskIsolationMode::SharedDiskPartitions,
            s3_sleep_supported: Some(false),
            esp_free_bytes: Some(1024 * 1024),
            ..HostSafetySnapshot::default()
        };
        let report = audit_safety(&snap);
        assert_eq!(report.combination, "Windows + Windows");
        assert!(!report.can_swap);
        assert!(report.findings.iter().any(|f| f.code == "NO_ACPI_S3"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "DUAL_WINDOWS_SHARED_DISK")
        );
        assert!(report.findings.iter().any(|f| f.code == "ESP_LOW_SPACE"));
    }

    #[test]
    fn unknown_probes_fail_closed_as_blockers() {
        // APP-02 PoC: all None probes MUST block swap and install.
        let snap = HostSafetySnapshot {
            windows_fast_startup: None,
            windows_hibernation: None,
            windows_bitlocker_active: None,
            s3_sleep_supported: None,
            ..HostSafetySnapshot::default()
        };
        let report = audit_safety(&snap);
        assert!(!report.can_swap);
        assert!(!report.can_install);
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"WIN_FAST_STARTUP_UNKNOWN"));
        assert!(codes.contains(&"WIN_HIBERNATION_UNKNOWN"));
        assert!(codes.contains(&"WIN_BITLOCKER_UNKNOWN"));
        assert!(codes.contains(&"ACPI_S3_UNKNOWN"));
    }

    #[test]
    fn unknown_host_facts_warn_and_missing_nvme_isolation_blocks() {
        // APP-03: unknown swap / ESP / Boot Guard facts are reported, never
        // silently treated as "fine".
        let snap = HostSafetySnapshot {
            slot1_os: OsFamily::Linux,
            slot2_os: OsFamily::Linux,
            shared_linux_swap: None,
            esp_free_bytes: None,
            boot_guard_fail_count: None,
            ..HostSafetySnapshot::default()
        };
        let report = audit_safety(&snap);
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"SHARED_LINUX_SWAP_UNKNOWN"));
        assert!(codes.contains(&"ESP_FREE_UNKNOWN"));
        assert!(codes.contains(&"BOOT_GUARD_UNKNOWN"));
        assert!(report.can_swap, "unknowns are warnings");

        let snap = HostSafetySnapshot {
            dedicated_nvme_configured: false,
            ..HostSafetySnapshot::default()
        };
        let report = audit_safety(&snap);
        assert!(!report.can_swap);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "NVME_ISOLATION_UNCONFIGURED")
        );
    }
}
