// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap tray application (Tauri 2).
//!
//! Stage-3 skeleton: system tray icon, left-click popover with the OS list
//! and a Swap button, right-click menu (Settings / Real Sleep / Reboot to
//! UEFI / Quit). All hypervisor interactions go through
//! [`bareswap_agent::client`] and currently run in fallback mode (no
//! hypervisor installed yet).

use std::path::PathBuf;
use std::sync::Mutex;

use bareswap_agent::{
    client::{ClientError, HvClient, auto_client},
    dto::{AgentStatus, ConfigSnapshot, DiagnosticsBundle, OsStatus},
    eventlog::{SwapEvent, SwapEventKind, SwapEventLog},
    installer::{InstallPlan, plan_install},
    platform::{CurrentPlatform, PlatformOps},
    safety::{HostSafetySnapshot, OsFamily, SafetyReport, audit_safety},
    store::{ConflictReport, ProfileConfig},
};
use tauri::{
    Manager,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

/// Bytes in one gibibyte.
const GIB: u64 = 1024 * 1024 * 1024;

/// Shared application state.
pub struct AppState {
    client: Mutex<Box<dyn HvClient + Send>>,
    config: Mutex<ProfileConfig>,
    config_path: Mutex<Option<PathBuf>>,
    /// Non-empty when an existing `profiles.json` on disk failed to load/validate (APP-14).
    config_load_error: Mutex<Option<String>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            client: Mutex::new(auto_client()),
            config: Mutex::new(ProfileConfig::default_demo()),
            config_path: Mutex::new(None),
            config_load_error: Mutex::new(None),
        }
    }
}

/// Build an [`AgentStatus`] snapshot from any [`HvClient`], [`PlatformOps`],
/// and [`ProfileConfig`].
fn build_status(
    client: &mut dyn HvClient,
    platform: &dyn PlatformOps,
    config: &ProfileConfig,
) -> AgentStatus {
    let hv_status = client.status();
    let hv_ready = hv_status.is_ok();
    let inactive_state = if hv_ready { "sleeping in RAM" } else { "cold" };
    let oses = config
        .profiles
        .iter()
        .enumerate()
        .map(|(idx, p)| OsStatus {
            id: p.id,
            name: p.name.clone(),
            state: if idx == 0 {
                "active".into()
            } else {
                inactive_state.into()
            },
            ram_gib: p.ram_quota / GIB,
            gpu: p.gpu_pcie.clone(),
        })
        .collect();
    AgentStatus {
        oses,
        hv_ready,
        fast_startup_enabled: platform.fast_startup_enabled(),
    }
}

/// Validate and store a new [`ProfileConfig`], returning its [`ConflictReport`].
#[cfg(test)]
fn apply_config(store: &mut ProfileConfig, next: ProfileConfig) -> Result<ConflictReport, String> {
    let report = next.validate_all().map_err(|e| e.to_string())?;
    *store = next;
    Ok(report)
}

/// Build a JSON [`DiagnosticsBundle`] snapshot (APP-03: propagates validation error).
fn build_diagnostics_json(
    client: &mut dyn HvClient,
    platform: &dyn PlatformOps,
    config: &ProfileConfig,
) -> Result<String, String> {
    let status = build_status(client, platform, config);
    let conflicts = config.validate_all().map_err(|e| e.to_string())?;
    let bundle = DiagnosticsBundle {
        agent_version: env!("CARGO_PKG_VERSION").into(),
        protocol_version: bareswap_agent::protocol::PROTOCOL_VERSION,
        status,
        config: config.clone(),
        conflicts,
    };
    bundle.to_json().map_err(|e| e.to_string())
}

/// Return the current status (called by the popover UI).
#[tauri::command]
fn get_status(state: tauri::State<AppState>) -> Result<AgentStatus, String> {
    let mut client = state.client.lock().map_err(|e| e.to_string())?;
    let config = state.config.lock().map_err(|e| e.to_string())?;
    let platform = CurrentPlatform::default();
    Ok(build_status(client.as_mut(), &platform, &config))
}

/// Return the current profile configuration and conflict report.
#[tauri::command]
fn get_config(state: tauri::State<AppState>) -> Result<ConfigSnapshot, String> {
    let config = state.config.lock().map_err(|e| e.to_string())?;
    let conflicts = config.validate_all().map_err(|e| e.to_string())?;
    Ok(ConfigSnapshot {
        config: config.clone(),
        conflicts,
    })
}

/// Validate and save updated OS slot profiles (persisting atomically when
/// `config_path` is configured).
#[tauri::command]
fn save_config(
    state: tauri::State<AppState>,
    config: ProfileConfig,
) -> Result<ConflictReport, String> {
    let report = config.validate_all().map_err(|e| e.to_string())?;
    // NEW-06 & APP-14: write primary file first, then update in-memory state so
    // local disk and memory are always consistent; optional ESP mirror is updated
    // last and reports any failure clearly without desyncing local config.
    if let Ok(path_guard) = state.config_path.lock()
        && let Some(path) = path_guard.as_deref()
    {
        config
            .save_to_file_atomic(path)
            .map_err(|e| format!("failed to persist config: {e}"))?;
    }
    {
        let mut store = state.config.lock().map_err(|e| e.to_string())?;
        *store = config.clone();
    }
    if let Ok(mut load_err) = state.config_load_error.lock() {
        *load_err = None;
    }
    if let Some(mirror) = config.protection.esp_mirror_path.as_deref()
        && !mirror.trim().is_empty()
    {
        // APP-08: only ever write onto a real EFI System Partition.
        let mirror_path = std::path::Path::new(mirror.trim());
        let on_esp = mirror_path
            .parent()
            .is_some_and(|dir| CurrentPlatform::default().is_on_esp(dir) == Some(true));
        if !on_esp {
            return Err(format!(
                "saved local config, but refused ESP mirror: {} is not on a mounted EFI System Partition",
                mirror_path.display()
            ));
        }
        config
            .save_to_file_atomic(mirror_path)
            .map_err(|e| format!("saved local config, but ESP mirror failed: {e}"))?;
    }
    Ok(report)
}

/// Export a JSON diagnostics report (status, Fast Startup check, profiles, conflicts).
#[tauri::command]
fn export_diagnostics(state: tauri::State<AppState>) -> Result<String, String> {
    let mut client = state.client.lock().map_err(|e| e.to_string())?;
    let config = state.config.lock().map_err(|e| e.to_string())?;
    let platform = CurrentPlatform::default();
    build_diagnostics_json(client.as_mut(), &platform, &config)
}

/// Build a dry-run [`InstallPlan`] preview without modifying firmware or ESP.
#[tauri::command]
fn preview_install_plan(state: tauri::State<AppState>) -> Result<InstallPlan, String> {
    let config = state.config.lock().map_err(|e| e.to_string())?;
    let platform = CurrentPlatform::default();
    let backup_path = state
        .config_path
        .lock()
        .ok()
        .and_then(|p| {
            p.as_ref()
                .and_then(|pb| pb.parent().map(|d| d.join("boot_backup.json")))
        })
        .map_or_else(
            || "boot_backup.json".into(),
            |p| p.to_string_lossy().into_owned(),
        );
    // APP-10: plan against the real firmware BootOrder and Boot#### entries.
    let boot_order = platform
        .read_efi_global_var("BootOrder")
        .and_then(|raw| bareswap_agent::platform::decode_boot_order(&raw));
    let mut existing: Vec<u16> = boot_order.clone().unwrap_or_default();
    for id in 0u16..0x80 {
        if !existing.contains(&id)
            && platform
                .read_efi_global_var(&format!("Boot{id:04X}"))
                .is_some()
        {
            existing.push(id);
        }
    }
    let mut plan = plan_install(
        boot_order.as_deref().unwrap_or(&[]),
        &existing,
        &config,
        platform.fast_startup_enabled(),
        &backup_path,
    )
    .map_err(|e| e.to_string())?;
    if boot_order.is_none() {
        plan.warnings.push(
            "Firmware BootOrder could not be read (run as Administrator/root on a UEFI system); the plan cannot be trusted."
                .into(),
        );
        plan.ready = false;
    }
    Ok(plan)
}

/// Resolve OS family fail-closed (APP-06): honor explicit `profile.os_family`
/// first; when absent, classify as Linux only if the loader path explicitly
/// identifies a Linux bootloader, otherwise default to Windows (strictest
/// safety checks) so renaming a Windows profile can never bypass checks.
fn resolve_os_family(explicit: Option<OsFamily>, efi_path: &str) -> OsFamily {
    if let Some(family) = explicit {
        return family;
    }
    let lower_path = efi_path.to_ascii_lowercase();
    if lower_path.contains("microsoft") || lower_path.contains("bootmgfw") {
        OsFamily::Windows
    } else if lower_path.contains("vmlinuz")
        || lower_path.contains("grub")
        || lower_path.contains("systemd-boot")
        || lower_path.contains("/linux/")
        || lower_path.contains("\\linux\\")
        || lower_path.contains("ubuntu")
        || lower_path.contains("nixos")
        || lower_path.contains("fedora")
        || lower_path.contains("debian")
    {
        OsFamily::Linux
    } else {
        OsFamily::Windows
    }
}

/// Build a live [`SafetyReport`] from the active config and host probes.
fn build_safety_report(
    platform: &dyn PlatformOps,
    config: &ProfileConfig,
    load_error: Option<String>,
) -> SafetyReport {
    let (conflicts, config_validation_error) = match config.validate_all() {
        Ok(c) => (c, load_error),
        Err(e) => (ConflictReport::default(), Some(e.to_string())),
    };
    let slot1_os = config.profiles.first().map_or(OsFamily::Windows, |p| {
        resolve_os_family(p.os_family, &p.efi_path)
    });
    let slot2_os = config.profiles.get(1).map_or(OsFamily::Linux, |p| {
        resolve_os_family(p.os_family, &p.efi_path)
    });
    let snap = HostSafetySnapshot {
        slot1_os,
        slot2_os,
        disk_mode: config.protection.disk_mode,
        windows_fast_startup: platform.fast_startup_enabled(),
        windows_hibernation: platform.hibernation_enabled(),
        windows_bitlocker_active: platform.bitlocker_active(),
        bitlocker_recovery_key_backed_up: config.protection.bitlocker_recovery_key_backed_up,
        s3_sleep_supported: platform.s3_sleep_supported(),
        shared_writable_partitions: conflicts.shared_partitions,
        // APP-03: not probed yet -> reported as unknown, never assumed safe.
        shared_linux_swap: None,
        esp_mounted_rw_in_linux: platform.esp_mounted_rw_in_linux(),
        shared_gpu_bdf: conflicts.shared_gpu,
        shared_nvme_bdf: conflicts.shared_nvme,
        dedicated_nvme_configured: config.profiles.len() == 2
            && config.profiles.iter().all(|p| p.nvme_pcie.is_some()),
        boot_guard_fail_count: platform.boot_guard_fail_count(),
        boot_guard_max_failures: config.protection.boot_guard_max_failures,
        esp_free_bytes: None,
        config_validation_error,
    };
    audit_safety(&snap)
}

/// Resolve the rotating JSONL swap event log path next to `profiles.json`.
fn resolve_event_log(state: &AppState) -> Option<SwapEventLog> {
    state
        .config_path
        .lock()
        .ok()
        .and_then(|p| {
            p.as_ref()
                .and_then(|pb| pb.parent().map(|d| d.join("swap-events.jsonl")))
        })
        .map(SwapEventLog::new)
}

/// Run the live cross-OS anti-brick safety audit.
#[tauri::command]
fn get_safety_audit(state: tauri::State<AppState>) -> Result<SafetyReport, String> {
    let config = state.config.lock().map_err(|e| e.to_string())?;
    let load_err = state.config_load_error.lock().ok().and_then(|g| g.clone());
    let platform = CurrentPlatform::default();
    Ok(build_safety_report(&platform, &config, load_err))
}

/// Headless CLI entry point for elevated boot-guard confirmation
/// (`bareswap-app --confirm-boot`, invoked by Windows SYSTEM Scheduled Task
/// or Linux systemd oneshot service, NEW-03).
pub fn run_confirm_boot_cli() -> Result<String, String> {
    confirm_boot_healthy()
}

/// Headless CLI entry point that registers the elevated boot confirmation task
/// (`bareswap-app --register-boot-confirm`, run by the perMachine installer or
/// an administrator, NEW-03). Registers the running, installed executable.
pub fn run_register_boot_confirm_cli() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    bareswap_agent::installer::register_boot_confirm_service(&exe)
        .map(|()| "Boot confirmation task registered.".into())
        .map_err(|e| e.to_string())
}

/// Confirm a healthy OS boot and reset Boot Guard NVRAM failure counter (NEW-03).
#[tauri::command]
fn confirm_boot_healthy() -> Result<String, String> {
    let platform = CurrentPlatform::default();
    platform
        .confirm_healthy_boot()
        .map(|()| "Boot Guard confirmed healthy (fail_count reset).".into())
        .map_err(|e| match e {
            bareswap_agent::platform::PlatformError::PermissionDenied => {
                "Administrator privileges required (SeSystemEnvironmentPrivilege on Windows / root on Linux) to reset Boot Guard NVRAM.".into()
            }
            other => format!("Failed to confirm Boot Guard state: {other}"),
        })
}

/// Return recent swap/boot events from `swap-events.jsonl`.
#[tauri::command]
fn get_swap_events(state: tauri::State<AppState>) -> Result<Vec<SwapEvent>, String> {
    let Some(log) = resolve_event_log(&state) else {
        return Ok(Vec::new());
    };
    log.read_recent(25).map_err(|e| e.to_string())
}

/// Read at most 64 KiB of a UTF-8 log file (APP-12).
fn read_capped_log(path: &std::path::Path) -> Option<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(65_536).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Locate and read `\EFI\BARESWAP\BOOT.LOG` from a mounted ESP/USB volume
/// (read-only, capped at 64 KiB) so the Safety & Logs tab can display bare-metal UEFI logs.
#[tauri::command]
fn get_esp_boot_log(state: tauri::State<AppState>) -> Result<Option<String>, String> {
    // APP-12: only read BOOT.LOG from a volume that is an EFI System Partition.
    let platform = CurrentPlatform::default();
    let read_from_esp = |p: &std::path::Path| -> Option<String> {
        if !p.is_file() || platform.is_on_esp(p) != Some(true) {
            return None;
        }
        read_capped_log(p)
    };
    let mirror_dir = state.config.lock().ok().and_then(|cfg| {
        cfg.protection.esp_mirror_path.as_deref().and_then(|m| {
            std::path::Path::new(m)
                .parent()
                .map(std::path::Path::to_path_buf)
        })
    });
    if let Some(parent) = mirror_dir {
        let candidate = parent.join("BOOT.LOG");
        if let Some(text) = read_from_esp(&candidate) {
            return Ok(Some(format!("[{}]\n{}", candidate.display(), text)));
        }
    }
    #[cfg(target_os = "linux")]
    {
        for p in [
            "/boot/efi/EFI/BARESWAP/BOOT.LOG",
            "/efi/EFI/BARESWAP/BOOT.LOG",
        ] {
            if let Some(text) = read_from_esp(std::path::Path::new(p)) {
                return Ok(Some(format!("[{p}]\n{text}")));
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        for letter in b'D'..=b'Z' {
            let p = format!("{}:\\EFI\\BARESWAP\\BOOT.LOG", letter as char);
            if let Some(text) = read_from_esp(std::path::Path::new(&p)) {
                return Ok(Some(format!("[{p}]\n{text}")));
            }
        }
    }
    Ok(None)
}

/// Request a swap to `target_os` after verifying confirmation, the pre-swap
/// safety audit, target slot validity, and flushing filesystems (APP-05).
#[tauri::command]
fn request_swap(
    state: tauri::State<AppState>,
    target_os: u32,
    confirmed: Option<bool>,
) -> Result<String, String> {
    let platform = CurrentPlatform::default();
    let load_err = state.config_load_error.lock().ok().and_then(|g| g.clone());
    let (report, target_exists, pre_swap_sync, require_confirm) = {
        let config = state.config.lock().map_err(|e| e.to_string())?;
        let exists = config.profiles.iter().any(|p| p.id == target_os);
        (
            build_safety_report(&platform, &config, load_err),
            exists,
            config.protection.pre_swap_sync,
            config.protection.confirm_before_swap,
        )
    };
    if require_confirm && confirmed != Some(true) {
        return Err("Swap confirmation required (confirm_before_swap is enabled)".into());
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    if !target_exists {
        return Err(format!("Unknown target OS slot {target_os}"));
    }
    if !report.can_swap {
        let blockers: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.severity == bareswap_agent::safety::SafetySeverity::Blocker)
            .map(|f| f.code.as_str())
            .collect();
        let msg = format!("Swap blocked by safety audit: {}", blockers.join(", "));
        if let Some(log) = resolve_event_log(&state) {
            let _ = log.append(&SwapEvent {
                timestamp_ms: now_ms,
                kind: SwapEventKind::PreSwapBlocked,
                slot_from: 0,
                slot_to: target_os,
                summary: msg.clone(),
                details: None,
            });
        }
        return Err(msg);
    }
    if pre_swap_sync && let Err(err) = platform.sync_filesystems() {
        let msg = format!("Pre-swap filesystem sync failed: {err}");
        if let Some(log) = resolve_event_log(&state) {
            let _ = log.append(&SwapEvent {
                timestamp_ms: now_ms,
                kind: SwapEventKind::PreSwapBlocked,
                slot_from: 0,
                slot_to: target_os,
                summary: msg.clone(),
                details: None,
            });
        }
        return Err(msg);
    }
    if let Some(log) = resolve_event_log(&state) {
        let _ = log.append(&SwapEvent {
            timestamp_ms: now_ms,
            kind: SwapEventKind::SwapRequested,
            slot_from: 0,
            slot_to: target_os,
            summary: format!("Swap requested to slot {target_os}"),
            details: None,
        });
    }
    let status = {
        let mut client = state.client.lock().map_err(|e| e.to_string())?;
        client
            .request_swap(target_os)
            .map_err(|err: ClientError| err.to_string())?
    };
    if status != bareswap_agent::protocol::status::HvStatus::Ok {
        return Err(format!("Hypervisor rejected swap: {status}"));
    }
    // APP-11: the hypervisor has armed S3 interception; the swap happens when this
    // OS enters ACPI S3. Without this call an accepted swap would never run.
    platform.enter_sleep_s3().map_err(|err| {
        let msg = format!("Hypervisor accepted the swap, but entering S3 failed: {err}");
        if let Some(log) = resolve_event_log(&state) {
            let _ = log.append(&SwapEvent {
                timestamp_ms: now_ms,
                kind: SwapEventKind::PreSwapBlocked,
                slot_from: 0,
                slot_to: target_os,
                summary: msg.clone(),
                details: None,
            });
        }
        msg
    })?;
    Ok(status.to_string())
}

/// Heartbeat period: a third of the configured watchdog timeout, so two
/// heartbeats can be lost before the hypervisor rolls back (HV-15).
fn heartbeat_interval(watchdog_timeout_secs: u32) -> std::time::Duration {
    std::time::Duration::from_secs(u64::from((watchdog_timeout_secs / 3).max(1)))
}

/// Run the desktop + tray application (blocking).
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_config,
            save_config,
            export_diagnostics,
            preview_install_plan,
            get_safety_audit,
            confirm_boot_healthy,
            get_swap_events,
            get_esp_boot_log,
            request_swap
        ])
        .setup(|app| {
            // Load persisted profiles from app config dir if present (APP-14: never silently
            // discard a corrupt config — record the error so safety audit blocks swap).
            if let Ok(dir) = app.path().app_config_dir() {
                let path = dir.join("profiles.json");
                let state = app.state::<AppState>();
                if path.exists() {
                    match ProfileConfig::load_from_file(&path) {
                        Ok(loaded) => match loaded.validate_all() {
                            Ok(_) => {
                                if let Ok(mut cfg) = state.config.lock() {
                                    *cfg = loaded;
                                }
                            }
                            Err(err) => {
                                if let Ok(mut le) = state.config_load_error.lock() {
                                    *le = Some(format!("Invalid profiles.json: {err}"));
                                }
                            }
                        },
                        Err(err) => {
                            if let Ok(mut le) = state.config_load_error.lock() {
                                *le = Some(format!("Corrupt profiles.json: {err}"));
                            }
                        }
                    }
                }
                if let Ok(mut cp) = state.config_path.lock() {
                    *cp = Some(path);
                }
            }
            // HV-15: keep the hypervisor watchdog fed for as long as the agent runs.
            let hb_handle = app.handle().clone();
            std::thread::spawn(move || {
                loop {
                    let state = hb_handle.state::<AppState>();
                    let timeout = state
                        .config
                        .lock()
                        .map_or(15, |c| c.protection.watchdog_timeout_secs);
                    std::thread::sleep(heartbeat_interval(timeout));
                    if let Ok(mut client) = state.client.lock() {
                        let _ = client.heartbeat();
                    }
                }
            });

            // NEW-03: when actually running inside live BareSwap HV, automatically
            // confirm healthy boot so Boot Guard resets `fail_count = 0`.
            if let Ok(mut client) = app.state::<AppState>().client.lock()
                && client.status().is_ok()
            {
                let _ = CurrentPlatform::default().confirm_healthy_boot();
            }

            let menu = Menu::with_items(
                app,
                &[
                    &MenuItem::with_id(app, "settings", "Settings", true, None::<&str>)?,
                    &PredefinedMenuItem::separator(app)?,
                    &MenuItem::with_id(app, "real_sleep", "Real Sleep", true, None::<&str>)?,
                    &MenuItem::with_id(app, "uefi", "Reboot to UEFI", true, None::<&str>)?,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::quit(app, None)?,
                ],
            )?;

            let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))
                .expect("tray icon must be a valid PNG");

            let _tray = TrayIconBuilder::new()
                .icon(icon)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "settings" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                            let _ = win.eval("window.openTab && window.openTab('slots')");
                        }
                    }
                    "real_sleep" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                            let _ = win.eval(
                                "window.showHint && window.showHint('Real Sleep: requires installed hypervisor driver (Stage 3).')",
                            );
                        }
                    }
                    "uefi" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                            let _ = win.eval(
                                "window.showHint && window.showHint('Reboot to UEFI (BootNext): dry-run safe mode active.')",
                            );
                        }
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let (
                        Some(win),
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        },
                    ) = (tray.app_handle().get_webview_window("main"), event)
                    {
                        let _ = win.show();
                        let _ = win.unminimize();
                        let _ = win.set_focus();
                    }
                })
                .build(app)?;

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running BareSwap tray app");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_interval_is_a_third_of_the_watchdog() {
        assert_eq!(heartbeat_interval(15), std::time::Duration::from_secs(5));
        assert_eq!(heartbeat_interval(1), std::time::Duration::from_secs(1));
    }

    #[test]
    fn fallback_status_marks_inactive_os_cold() {
        let mut client = bareswap_agent::client::FallbackClient;
        let platform = bareswap_agent::platform::UnsupportedPlatform;
        let cfg = ProfileConfig::default_demo();
        let status = build_status(&mut client, &platform, &cfg);
        assert!(!status.hv_ready);
        assert_eq!(status.fast_startup_enabled, None);
        assert_eq!(status.oses.len(), 2);
        assert_eq!(status.oses[0].state, "active");
        assert_eq!(status.oses[1].state, "cold");
        assert_eq!(status.oses[0].ram_gib, 16);
        assert_eq!(status.oses[0].gpu.as_deref(), Some("01:00.0"));
    }

    #[test]
    fn default_app_state_uses_fallback_client() {
        let state = AppState::default();
        let mut client = state.client.lock().expect("mutex not poisoned");
        let cfg = state.config.lock().expect("mutex not poisoned");
        let platform = bareswap_agent::platform::UnsupportedPlatform;
        assert!(!build_status(client.as_mut(), &platform, &cfg).hv_ready);
    }

    #[test]
    fn apply_config_validates_and_reports_shared_gpu_conflict() {
        let mut store = ProfileConfig::default_demo();
        let mut next = store.clone();
        next.profiles[0].ram_quota = 24 * GIB;
        next.profiles[1].gpu_pcie = Some("01:00.0".into());

        let report = apply_config(&mut store, next).expect("valid config with conflict warning");
        assert_eq!(report.shared_gpu.as_deref(), Some("0000:01:00"));
        assert_eq!(store.profiles[0].ram_quota, 24 * GIB);

        // Invalid BDF must be rejected without clobbering `store`.
        let mut bad = store.clone();
        bad.profiles[1].gpu_pcie = Some("not-a-bdf".into());
        assert!(apply_config(&mut store, bad).is_err());
        assert_eq!(store.profiles[1].gpu_pcie.as_deref(), Some("01:00.0"));
    }

    #[test]
    fn diagnostics_bundle_contains_protocol_and_profiles() {
        let mut client = bareswap_agent::client::FallbackClient;
        let platform = bareswap_agent::platform::UnsupportedPlatform;
        let cfg = ProfileConfig::default_demo();
        let json = build_diagnostics_json(&mut client, &platform, &cfg).unwrap();
        assert!(json.contains("\"protocol_version\": 1"));
        assert!(json.contains("\"Windows\""));
        assert!(json.contains("\"Linux\""));
    }

    #[test]
    fn resolve_os_family_is_fail_closed_when_explicit_missing() {
        // Explicit os_family always wins.
        assert_eq!(
            resolve_os_family(Some(OsFamily::Linux), "EFI/Custom/loader.efi"),
            OsFamily::Linux
        );
        // Unknown renamed profile defaults to Windows (strictest safety checks, APP-06).
        assert_eq!(
            resolve_os_family(None, "EFI/Custom/workstation.efi"),
            OsFamily::Windows
        );
        // Explicit Linux loader path resolves to Linux.
        assert_eq!(
            resolve_os_family(None, "EFI/ubuntu/grubx64.efi"),
            OsFamily::Linux
        );
    }
}
