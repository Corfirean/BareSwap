// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure, side-effect-free hypervisor install/uninstall planner (Stage 3).
//!
//! Computes the exact sequence of ESP/NVRAM operations, allocates a free
//! `Boot####` id, produces a [`BootBackup`] for clean rollback, and flags
//! safety blockers (Windows Fast Startup, shared partitions, shared GPU)
//! before anything touches firmware variables.

use serde::{Deserialize, Serialize};

use crate::store::{BootBackup, ConfigError, ProfileConfig};

/// Default ESP destination path for the BareSwap UEFI hypervisor binary.
pub const BARESWAP_ESP_PATH: &str = r"\EFI\BareSwap\bareswap-uefi.efi";

/// Default UEFI `Boot####` entry description.
pub const BARESWAP_BOOT_LABEL: &str = "BareSwap Hypervisor";

/// One atomic step in a hypervisor installation plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum InstallStep {
    /// Copy the signed/built `bareswap-uefi.efi` binary onto the ESP.
    CopyHypervisorEfi {
        /// Local source artifact path.
        source: String,
        /// Target path on the EFI System Partition.
        destination: String,
    },
    /// Initialize the anti-brick Boot Guard NVRAM counter before first boot (APP-10).
    CreateBootGuardState {
        /// Consecutive unconfirmed boots allowed before auto-bypass.
        max_failures: u8,
    },
    /// Create a new `Boot####` UEFI variable pointing to the ESP binary.
    CreateBootEntry {
        /// Allocated `Boot####` id.
        boot_id: u16,
        /// Human-readable boot menu label.
        label: String,
        /// ESP-relative path.
        efi_path: String,
    },
    /// Schedule a one-shot `BootNext` trial boot before altering `BootOrder` (APP-10).
    SetBootNext {
        /// Allocated `Boot####` id to test on the next reboot only.
        boot_id: u16,
    },
    /// Prepend the new `Boot####` id to firmware `BootOrder` after trial boot succeeds.
    PrependBootOrder {
        /// Resulting `BootOrder` list.
        new_order: Vec<u16>,
    },
    /// Register the elevated boot-guard confirmation task/service running
    /// `bareswap-app --confirm-boot` from a protected machine-wide path (NEW-03).
    RegisterBootConfirmService {
        /// Machine-wide executable path (e.g. `C:\Program Files\BareSwap\bareswap-app.exe`
        /// or `/usr/bin/bareswap-app`).
        executable_path: String,
    },
    /// Persist the [`BootBackup`] JSON so uninstall can restore `BootOrder`.
    WriteBootBackup {
        /// Local path where the backup JSON will be stored.
        path: String,
    },
}

/// Complete dry-run installation plan for UI review and execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
    /// `true` when there are no blocking warnings and at least one OS profile.
    pub ready: bool,
    /// Human-readable safety warnings / blockers (Fast Startup, shared GPU/disk).
    pub warnings: Vec<String>,
    /// Backup snapshot to save before modifying `BootOrder`.
    pub backup: BootBackup,
    /// Phase 1 steps: backup, copy EFI, initialize Boot Guard, create entry, and
    /// schedule one-shot `BootNext` trial boot (does NOT alter `BootOrder`, APP-10).
    pub steps: Vec<InstallStep>,
    /// Phase 2 steps executed ONLY after the one-shot `BootNext` trial boot succeeds
    /// and the guest agent confirms healthy boot (APP-10).
    pub post_trial_steps: Vec<InstallStep>,
}

/// Complete rollback / uninstall plan derived from a saved [`BootBackup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallPlan {
    /// Original `BootOrder` to restore in UEFI NVRAM.
    pub restore_boot_order: Vec<u16>,
    /// BareSwap `Boot####` entry to delete, if one was created.
    pub delete_boot_id: Option<u16>,
    /// Delete the `BareSwapBootState` NVRAM variable on uninstall (APP-10).
    pub delete_boot_guard_state: bool,
    /// ESP file to remove.
    pub remove_efi_path: String,
}

/// Pick the lowest unused `Boot####` id (`0x0001..=0xFFFE`) not present in
/// `current_boot_order` or `existing_boot_ids`.
#[must_use]
pub fn find_free_boot_id(current_boot_order: &[u16], existing_boot_ids: &[u16]) -> Option<u16> {
    (1u16..=0xFFFE).find(|id| !current_boot_order.contains(id) && !existing_boot_ids.contains(id))
}

/// Build a side-effect-free [`InstallPlan`] for the given firmware state and
/// [`ProfileConfig`].
pub fn plan_install(
    current_boot_order: &[u16],
    existing_boot_ids: &[u16],
    config: &ProfileConfig,
    fast_startup_enabled: Option<bool>,
    backup_path: &str,
) -> Result<InstallPlan, ConfigError> {
    let conflicts = config.validate_all()?;
    let mut warnings = Vec::new();

    if config.profiles.is_empty() {
        warnings.push("No OS profiles configured.".into());
    }
    match fast_startup_enabled {
        Some(true) => {
            warnings.push(
                "Windows Fast Startup (HiberbootEnabled) is enabled; disable it before installing."
                    .into(),
            );
        }
        None => {
            warnings.push(
                "Windows Fast Startup state could not be verified; confirm HiberbootEnabled = 0 before installing."
                    .into(),
            );
        }
        Some(false) => {}
    }
    if let Some(gpu) = conflicts.shared_gpu {
        warnings.push(format!(
            "GPU {gpu} is assigned to both OS slots; assign exclusive GPUs or leave one unset."
        ));
    }
    if !conflicts.shared_partitions.is_empty() {
        warnings.push(format!(
            "Shared partitions claimed by both slots: {}",
            conflicts.shared_partitions.join(", ")
        ));
    }

    let boot_id = find_free_boot_id(current_boot_order, existing_boot_ids)
        .ok_or(ConfigError::NoFreeBootId)?;
    let mut new_order = Vec::with_capacity(current_boot_order.len() + 1);
    new_order.push(boot_id);
    for &id in current_boot_order {
        if id != boot_id {
            new_order.push(id);
        }
    }

    let backup = BootBackup {
        created_boot_id: Some(boot_id),
        original_boot_order: current_boot_order.to_vec(),
    };

    let steps = vec![
        InstallStep::WriteBootBackup {
            path: backup_path.into(),
        },
        InstallStep::CopyHypervisorEfi {
            source: "bareswap-uefi.efi".into(),
            destination: BARESWAP_ESP_PATH.into(),
        },
        InstallStep::CreateBootGuardState {
            max_failures: config.protection.boot_guard_max_failures,
        },
        InstallStep::CreateBootEntry {
            boot_id,
            label: BARESWAP_BOOT_LABEL.into(),
            efi_path: BARESWAP_ESP_PATH.into(),
        },
        InstallStep::RegisterBootConfirmService {
            executable_path: if cfg!(windows) {
                r"C:\Program Files\BareSwap\bareswap-app.exe".into()
            } else {
                "/usr/bin/bareswap-app".into()
            },
        },
        InstallStep::SetBootNext { boot_id },
    ];
    let post_trial_steps = vec![InstallStep::PrependBootOrder { new_order }];

    Ok(InstallPlan {
        ready: warnings.is_empty(),
        warnings,
        backup,
        steps,
        post_trial_steps,
    })
}

/// Build an [`UninstallPlan`] that cleanly removes only BareSwap's own
/// `Boot####` entry from `current_boot_order` (preserving any OS boot entries
/// added after installation, APP-10).
///
/// If `current_boot_order` is empty, falls back to `backup.original_boot_order`.
#[must_use]
pub fn plan_uninstall(backup: &BootBackup, current_boot_order: &[u16]) -> UninstallPlan {
    let restore_boot_order = if current_boot_order.is_empty() {
        backup.original_boot_order.clone()
    } else if let Some(bs_id) = backup.created_boot_id {
        current_boot_order
            .iter()
            .copied()
            .filter(|&id| id != bs_id)
            .collect()
    } else {
        current_boot_order.to_vec()
    };
    UninstallPlan {
        restore_boot_order,
        delete_boot_id: backup.created_boot_id,
        delete_boot_guard_state: true,
        remove_efi_path: BARESWAP_ESP_PATH.into(),
    }
}

/// Generate a Windows Task Scheduler XML manifest that runs
/// `<exe_path> --confirm-boot` as `NT AUTHORITY\SYSTEM` at OS boot to disarm
/// the UEFI `BareSwapBootState` failure counter unattended (NEW-03).
#[must_use]
pub fn generate_windows_boot_confirm_task_xml(exe_path: &str) -> String {
    let escaped = exe_path
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>BareSwap Boot Guard healthy-boot confirmation (resets UEFI fail_count)</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escaped}</Command>
      <Arguments>--confirm-boot</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Generate a Linux `systemd` oneshot unit that runs `<exe_path> --confirm-boot`
/// as `root` at `multi-user.target` to disarm `BareSwapBootState` via `efivarfs`
/// unattended (NEW-03).
#[must_use]
pub fn generate_linux_boot_confirm_systemd_unit(exe_path: &str) -> String {
    let clean = exe_path.replace(['\r', '\n', '"'], "");
    format!(
        "[Unit]\n\
Description=BareSwap Boot Guard healthy-boot confirmation\n\
After=local-fs.target\n\
\n\
[Service]\n\
Type=oneshot\n\
User=root\n\
ExecStart=\"{clean}\" --confirm-boot\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_install_and_uninstall_plan_roundtrip() {
        let cfg = ProfileConfig::default_demo();
        let plan = plan_install(
            &[0x0001, 0x0002],
            &[0x0000, 0x0001, 0x0002],
            &cfg,
            Some(false),
            "boot_backup.json",
        )
        .unwrap();

        assert!(plan.ready);
        assert!(plan.warnings.is_empty());
        assert_eq!(plan.backup.created_boot_id, Some(0x0003));
        assert_eq!(plan.backup.original_boot_order, vec![0x0001, 0x0002]);
        assert_eq!(plan.steps.len(), 6);
        assert_eq!(plan.post_trial_steps.len(), 1);
        assert!(matches!(
            plan.steps[2],
            InstallStep::CreateBootGuardState { max_failures: 2 }
        ));
        assert!(matches!(
            plan.steps[4],
            InstallStep::RegisterBootConfirmService { .. }
        ));
        assert!(matches!(
            plan.steps[5],
            InstallStep::SetBootNext { boot_id: 0x0003 }
        ));
        assert!(matches!(
            plan.post_trial_steps[0],
            InstallStep::PrependBootOrder { .. }
        ));

        // Uninstall removes only BareSwap's id while keeping newly added OS entries (0x0004).
        let uninstall = plan_uninstall(&plan.backup, &[0x0003, 0x0001, 0x0004, 0x0002]);
        assert_eq!(uninstall.delete_boot_id, Some(0x0003));
        assert!(uninstall.delete_boot_guard_state);
        assert_eq!(uninstall.restore_boot_order, vec![0x0001, 0x0004, 0x0002]);
    }

    #[test]
    fn fast_startup_and_shared_gpu_mark_plan_not_ready() {
        let mut cfg = ProfileConfig::default_demo();
        cfg.profiles[1].gpu_pcie = Some("01:00.0".into());

        let plan = plan_install(&[0x0001], &[0x0001], &cfg, Some(true), "backup.json").unwrap();
        assert!(!plan.ready);
        assert_eq!(plan.warnings.len(), 2);
    }

    #[test]
    fn exhausted_boot_ids_return_error_instead_of_clobbering_00ff() {
        let cfg = ProfileConfig::default_demo();
        let all_ids: Vec<u16> = (1u16..=0xFFFE).collect();
        let err = plan_install(&[], &all_ids, &cfg, Some(false), "backup.json").unwrap_err();
        assert_eq!(err, ConfigError::NoFreeBootId);
    }

    #[test]
    fn boot_confirm_service_manifests_contain_system_and_confirm_flag() {
        let xml =
            generate_windows_boot_confirm_task_xml(r"C:\Program Files\BareSwap\bareswap-app.exe");
        assert!(xml.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
        assert!(xml.contains("<Arguments>--confirm-boot</Arguments>"));
        assert!(xml.contains("<BootTrigger>"));

        let unit = generate_linux_boot_confirm_systemd_unit("/usr/bin/bareswap-app");
        assert!(unit.contains("User=root"));
        assert!(unit.contains("ExecStart=\"/usr/bin/bareswap-app\" --confirm-boot"));
        assert!(unit.contains("Type=oneshot"));
    }
}
