// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap UEFI application (stage 1 prototype).
//!
//! The crate splits in two:
//!
//! * [`bootvars`] — pure `BootOrder`/`Boot####` byte-level parsing, unit
//!   tested on the host (`cargo test -p bareswap-uefi`).
//! * [`uefi_app`] — the actual UEFI binary entry point, compiled only for
//!   the `x86_64-unknown-uefi` target.

#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

extern crate alloc;

pub mod bootguard;
pub mod bootvars;
pub mod fb_console;

#[cfg(target_os = "uefi")]
mod uefi_app;

/// Host stub so `cargo build`/`cargo test` on the dev host has a bin entry
/// point. The real entry lives in [`uefi_app`] (UEFI target only).
#[cfg(not(target_os = "uefi"))]
fn main() {}
