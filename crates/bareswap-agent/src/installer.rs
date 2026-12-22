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
            executable_path: default_installed_app_path(),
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

/// Machine-wide path where the perMachine installer puts `bareswap-app`
/// (`%ProgramFiles%\BareSwap\bareswap-app.exe` / `/usr/bin/bareswap-app`).
#[must_use]
pub fn default_installed_app_path() -> String {
    if cfg!(windows) {
        let pf = std::env::var("ProgramW6432")
            .or_else(|_| std::env::var("ProgramFiles"))
            .unwrap_or_else(|_| r"C:\Program Files".into());
        format!(r"{pf}\BareSwap\bareswap-app.exe")
    } else {
        "/usr/bin/bareswap-app".into()
    }
}

/// Directories only administrators / root can write to. The elevated boot
/// confirmation task runs its executable as SYSTEM / root, so the binary must
/// live in one of them (NEW-03).
#[must_use]
pub fn protected_install_roots() -> Vec<String> {
    if cfg!(windows) {
        let mut roots = Vec::new();
        for var in [
            "ProgramW6432",
            "ProgramFiles",
            "ProgramFiles(x86)",
            // Not `%SystemRoot%`: `C:\Windows\Temp` and `C:\Windows\Tasks`
            // are writable by standard users.
        ] {
            if let Ok(v) = std::env::var(var)
                && !v.is_empty()
            {
                roots.push(v);
            }
        }
        roots
    } else {
        [
            "/usr/bin",
            "/usr/local/bin",
            "/usr/lib",
            "/usr/libexec",
            "/opt",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
}

/// `true` when `path` is an absolute path strictly inside one of `roots`
/// with no `..` / `.` components. Comparison is ASCII case-insensitive when
/// `case_insensitive` (Windows). Pure string check; see
/// [`register_boot_confirm_service`] for the filesystem checks.
#[must_use]
pub fn is_under_protected_root(path: &str, roots: &[String], case_insensitive: bool) -> bool {
    let sep = |c: char| c == '/' || (case_insensitive && c == '\\');
    if path.contains('\0') || path.split(sep).any(|c| c == ".." || c == ".") {
        return false;
    }
    let norm = |s: &str| {
        let t: String = s
            .chars()
            .map(|c| if sep(c) { '/' } else { c })
            .collect::<String>()
            .trim_end_matches('/')
            .to_owned();
        if case_insensitive {
            t.to_ascii_lowercase()
        } else {
            t
        }
    };
    let p = norm(path);
    roots.iter().any(|r| {
        let r = norm(r);
        !r.is_empty() && p.len() > r.len() + 1 && p.starts_with(&r) && p.as_bytes()[r.len()] == b'/'
    })
}

/// Encode `text` as UTF-16LE with a byte-order mark, the encoding
/// `schtasks /XML` expects.
#[must_use]
pub fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Errors from [`register_boot_confirm_service`].
#[derive(Debug)]
pub enum RegisterError {
    /// The executable is not inside an admin/root-only directory.
    UnprotectedExecutable(String),
    /// Filesystem or process error.
    Io(std::io::Error),
    /// The registration tool exited with a failure status.
    ToolFailed(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnprotectedExecutable(p) => write!(
                f,
                "refusing to register {p}: the boot confirmation task runs as SYSTEM/root, so the executable must be installed in a protected directory"
            ),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::ToolFailed(m) => write!(f, "registration failed: {m}"),
        }
    }
}

impl std::error::Error for RegisterError {}

impl From<std::io::Error> for RegisterError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Execute [`InstallStep::RegisterBootConfirmService`]: register a task that
/// runs `<exe> --confirm-boot` as SYSTEM (Windows Task Scheduler) or root
/// (systemd oneshot) at every boot (NEW-03).
///
/// `exe` must be the canonical path of an installed binary inside
/// [`protected_install_roots`]; on Linux it must also be root-owned and not
/// group/world-writable. Requires administrator / root rights.
///
/// # Errors
/// [`RegisterError`] when the path is unprotected, a file cannot be written,
/// or `schtasks` / `systemctl` fails.
pub fn register_boot_confirm_service(exe: &std::path::Path) -> Result<(), RegisterError> {
    let canonical = std::fs::canonicalize(exe)?;
    let shown = canonical.display().to_string();
    // `canonicalize` on Windows yields a `\\?\` verbatim path; compare without it.
    let plain = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_owned();
    if !canonical.is_file()
        || !is_under_protected_root(&plain, &protected_install_roots(), cfg!(windows))
    {
        return Err(RegisterError::UnprotectedExecutable(plain));
    }
    platform_register(&plain)
}

#[cfg(windows)]
fn platform_register(exe: &str) -> Result<(), RegisterError> {
    use crate::platform::CommandTimeoutExt as _;
    use std::io::Write as _;
    let xml = generate_windows_boot_confirm_task_xml(exe).replacen(
        r#"encoding="UTF-8""#,
        r#"encoding="UTF-16""#,
        1,
    );
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let schtasks = format!(r"{system_root}\System32\schtasks.exe");
    let xml_path =
        std::env::temp_dir().join(format!("bareswap-boot-confirm-{}.xml", std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&xml_path)?;
        f.write_all(&encode_utf16le_bom(&xml))?;
    }
    let out = std::process::Command::new(&schtasks)
        .args(["/Create", "/TN", r"BareSwap\BootConfirm", "/F", "/XML"])
        .arg(&xml_path)
        .output_timeout();
    let _ = std::fs::remove_file(&xml_path);
    let out = out?;
    if out.status.success() {
        Ok(())
    } else {
        Err(RegisterError::ToolFailed(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }
}

#[cfg(unix)]
fn platform_register(exe: &str) -> Result<(), RegisterError> {
    use crate::platform::CommandTimeoutExt as _;
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    // The binary and every directory above it must be root-owned and not
    // group/world-writable, or an unprivileged user could swap the file that
    // later runs as root.
    let mut cur = Some(std::path::Path::new(exe));
    while let Some(p) = cur {
        let meta = std::fs::metadata(p)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(RegisterError::UnprotectedExecutable(format!(
                "{exe} (not root-only: {})",
                p.display()
            )));
        }
        cur = p.parent();
    }
    let unit_path = "/etc/systemd/system/bareswap-boot-confirm.service";
    let tmp_path = format!("{unit_path}.tmp");
    let _ = std::fs::remove_file(&tmp_path);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp_path)?;
        f.write_all(generate_linux_boot_confirm_systemd_unit(exe).as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, unit_path)?;
    let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .ok_or_else(|| RegisterError::ToolFailed("systemctl not found".into()))?;
    for args in [
        &["daemon-reload"][..],
        &["enable", "bareswap-boot-confirm.service"][..],
    ] {
        let out = std::process::Command::new(systemctl)
            .args(args)
            .output_timeout()?;
        if !out.status.success() {
            return Err(RegisterError::ToolFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn platform_register(_exe: &str) -> Result<(), RegisterError> {
    Err(RegisterError::ToolFailed("unsupported platform".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_root_check_and_utf16_encoding() {
        let win = vec![r"C:\Program Files".to_string(), r"C:\Windows".to_string()];
        assert!(is_under_protected_root(
            r"C:\Program Files\BareSwap\bareswap-app.exe",
            &win,
            true
        ));
        assert!(is_under_protected_root(
            r"c:/program files/BareSwap/a.exe",
            &win,
            true
        ));
        assert!(!is_under_protected_root(r"C:\Program Files", &win, true));
        assert!(!is_under_protected_root(
            r"C:\Program FilesX\a.exe",
            &win,
            true
        ));
        assert!(!is_under_protected_root(
            r"C:\Program Files\..\Users\a.exe",
            &win,
            true
        ));
        assert!(!is_under_protected_root(
            r"C:\Users\me\AppData\a.exe",
            &win,
            true
        ));
        let unix = vec!["/usr/bin".to_string()];
        assert!(is_under_protected_root(
            "/usr/bin/bareswap-app",
            &unix,
            false
        ));
        assert!(!is_under_protected_root(
            "/usr/BIN/bareswap-app",
            &unix,
            false
        ));
        assert!(!is_under_protected_root(
            "/home/u/bareswap-app",
            &unix,
            false
        ));

        assert_eq!(
            encode_utf16le_bom("A\u{44f}"),
            vec![0xFF, 0xFE, 0x41, 0x00, 0x4F, 0x04]
        );
        assert!(default_installed_app_path().contains("bareswap-app"));
    }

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
