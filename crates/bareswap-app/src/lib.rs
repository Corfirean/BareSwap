// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap tray application (Tauri 2).
//!
//! Stage-3 skeleton: system tray icon, left-click popover with the OS list
//! and a Swap button, right-click menu (Settings / Real Sleep / Reboot to
//! UEFI / Quit). All hypervisor interactions go through
//! [`bareswap_agent::client`] and currently run in fallback mode (no
//! hypervisor installed yet).

use std::sync::Mutex;

use bareswap_agent::{
    client::{ClientError, FallbackClient, HvClient},
    dto::{AgentStatus, OsStatus},
    platform::{CurrentPlatform, PlatformOps},
};
use tauri::{
    Manager, PhysicalPosition,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

/// Shared application state.
pub struct AppState {
    client: Mutex<Box<dyn HvClient + Send>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            client: Mutex::new(Box::new(FallbackClient)),
        }
    }
}

/// Build an [`AgentStatus`] snapshot from any [`HvClient`] and [`PlatformOps`].
fn build_status(client: &mut dyn HvClient, platform: &dyn PlatformOps) -> AgentStatus {
    let hv_status = client.status();
    let hv_ready = hv_status.is_ok();
    let inactive_state = if hv_ready { "sleeping in RAM" } else { "cold" };
    AgentStatus {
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
                state: inactive_state.into(),
                ram_gib: 16,
                gpu: None,
            },
        ],
        hv_ready,
        fast_startup_enabled: platform.fast_startup_enabled(),
    }
}

/// Return the current status (called by the popover UI).
#[tauri::command]
fn get_status(state: tauri::State<AppState>) -> Result<AgentStatus, String> {
    let mut client = state.client.lock().map_err(|e| e.to_string())?;
    let platform = CurrentPlatform::default();
    Ok(build_status(client.as_mut(), &platform))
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

/// Position the popover window near the tray click position (clamped above
/// negative coordinates).
fn position_popover(win: &tauri::WebviewWindow, click: PhysicalPosition<f64>) {
    if let Ok(size) = win.outer_size() {
        let w = i32::try_from(size.width).unwrap_or(340);
        let h = i32::try_from(size.height).unwrap_or(250);
        let x = (click.x as i32 - w / 2).max(0);
        let y = (click.y as i32 - h - 8).max(0);
        let _ = win.set_position(PhysicalPosition::new(x, y));
    }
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
                    // Toggle the popover on left mouse button release.
                    if let (
                        Some(win),
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            position,
                            ..
                        },
                    ) = (tray.app_handle().get_webview_window("popover"), event)
                    {
                        if win.is_visible().unwrap_or(false) {
                            let _ = win.hide();
                        } else {
                            position_popover(&win, position);
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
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
    fn fallback_status_marks_inactive_os_cold() {
        let mut client = FallbackClient;
        let platform = bareswap_agent::platform::UnsupportedPlatform;
        let status = build_status(&mut client, &platform);
        assert!(!status.hv_ready);
        assert_eq!(status.fast_startup_enabled, None);
        assert_eq!(status.oses.len(), 2);
        assert_eq!(status.oses[0].state, "active");
        assert_eq!(status.oses[1].state, "cold");
    }

    #[test]
    fn default_app_state_uses_fallback_client() {
        let state = AppState::default();
        let mut client = state.client.lock().expect("mutex not poisoned");
        let platform = bareswap_agent::platform::UnsupportedPlatform;
        assert!(!build_status(client.as_mut(), &platform).hv_ready);
    }
}
