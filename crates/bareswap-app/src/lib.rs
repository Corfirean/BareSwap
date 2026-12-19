// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap tray application (Tauri 2).
//!
//! Stage-3 skeleton: system tray icon, left-click popover with the OS list
//! and a Swap button, right-click menu (Settings / Real Sleep / Reboot to
//! UEFI / Quit). All hypervisor interactions go through
//! [`bareswap_agent::client`] and currently run in fallback mode (no
//! hypervisor installed yet).

use std::sync::Mutex;

use bareswap_agent::client::{ClientError, FallbackClient, HvClient};
use tauri::{
    Manager,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{TrayIconBuilder, TrayIconEvent},
};

/// Shared application state.
#[derive(Default)]
pub struct AppState {
    client: Mutex<FallbackClient>,
}

/// Status snapshot for the UI.
#[derive(serde::Serialize)]
pub struct AgentStatus {
    /// Per-OS cards.
    pub oses: Vec<OsStatus>,
    /// `true` = hypervisor active (green dot), `false` = fallback mode
    /// (yellow dot, only BootNext reboot available).
    pub hv_ready: bool,
}

/// One OS card in the popover (spec §4: name, status, RAM/GPU bar only).
#[derive(serde::Serialize)]
pub struct OsStatus {
    /// Slot id.
    pub id: u32,
    /// Display name.
    pub name: String,
    /// `"active"` | `"sleeping in RAM"` | `"cold"`.
    pub state: String,
    /// Allocated RAM in GiB.
    pub ram_gib: u64,
    /// Bound GPU PCIe address, if any.
    pub gpu: Option<String>,
}

/// Return the current status (called by the popover UI).
#[tauri::command]
fn get_status(state: tauri::State<AppState>) -> Result<AgentStatus, String> {
    let mut client = state.client.lock().map_err(|e| e.to_string())?;
    let hv_status = client.status();
    Ok(AgentStatus {
        oses: vec![
            OsStatus {
                id: 1,
                name: "Windows".into(),
                state: "active".into(),
                ram_gib: 16,
                gpu: Some("01:00.0".into()),
            },
            OsStatus {
                id: 2,
                name: "Linux".into(),
                state: "sleeping in RAM".into(),
                ram_gib: 16,
                gpu: None,
            },
        ],
        hv_ready: hv_status.is_ok(),
    })
}

/// Request a swap to `target_os` (stub until the stage-2 driver exists).
#[tauri::command]
fn request_swap(state: tauri::State<AppState>, target_os: u32) -> Result<String, String> {
    let mut client = state.client.lock().map_err(|e| e.to_string())?;
    client
        .request_swap(target_os)
        .map(|status| status.to_string())
        .map_err(|err: ClientError| err.to_string())
}

/// Run the tray application (blocking).
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![get_status, request_swap])
        .on_window_event(|window, event| {
            // Hide the popover when it loses focus (spec §4: compact popover).
            if let (true, tauri::WindowEvent::Focused(false)) = (window.label() == "popover", event)
            {
                let _ = window.hide();
            }
        })
        .setup(|app| {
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
                        // TODO(stage-3): open the settings window (RAM slider,
                        // GPU/monitor binding, disk conflict checks, log export).
                        let _ = app;
                    }
                    "real_sleep" => {
                        // TODO(stage-3): platform::CurrentPlatform::enter_sleep_s3.
                    }
                    "uefi" => {
                        // TODO(stage-3): BootNext + reboot fallback path.
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    // Left click toggles the popover (spec §4).
                    if let (
                        Some(win),
                        TrayIconEvent::Click {
                            button: tauri::tray::MouseButton::Left,
                            ..
                        },
                    ) = (tray.app_handle().get_webview_window("popover"), event)
                    {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                })
                .build(app)?;

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running BareSwap tray app");
}
