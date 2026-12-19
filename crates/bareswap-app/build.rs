// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tauri build script: generates the Windows resource file, capability
//! schemas and the app manifest from `tauri.conf.json`.

fn main() {
    tauri_build::build();
}
