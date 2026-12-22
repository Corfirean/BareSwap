// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap tray application binary entry point.
//!
//! The real logic lives in the lib crate (so `cargo test` can load it);
//! this binary only starts the Tauri runtime. In release builds the
//! console subsystem is disabled so no terminal window flashes.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let cli: Option<fn() -> Result<String, String>> =
        if std::env::args().any(|a| a == "--confirm-boot") {
            Some(bareswap_app_lib::run_confirm_boot_cli)
        } else if std::env::args().any(|a| a == "--register-boot-confirm") {
            Some(bareswap_app_lib::run_register_boot_confirm_cli)
        } else {
            None
        };
    if let Some(run_cli) = cli {
        match run_cli() {
            Ok(msg) => {
                println!("{msg}");
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
    }
    bareswap_app_lib::run();
}
