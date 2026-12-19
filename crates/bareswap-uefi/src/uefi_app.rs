// SPDX-License-Identifier: MIT OR Apache-2.0

//! UEFI binary entry point: COM1 self-check, console banner, SVM probe,
//! and BootOrder dump.
//!
//! Compiled only for the `x86_64-unknown-uefi` target (see `main.rs`).
//!
//! What it does today:
//!
//! 1. Initializes COM1 via the 16550 UART driver and writes a single `[COM1]`
//!    self-check line directly over port I/O.
//! 2. Prints the banner, CPUID SVM feature probe, `BootOrder`, and every
//!    `Boot####` option through UEFI `stdout` (OVMF mirrors `ConOut` to COM1
//!    automatically, avoiding duplicate serial lines).
//!
//! Stage 2 switches exclusively to `bareswap_hv::com::Uart` after
//! `ExitBootServices`, once UEFI `stdout` is no longer available.
//!
//! What lands later (see `docs/roadmap.md`):
//!
//! * TODO(stage-3): ESP auto-scan (SimpleFileSystem handles, `EFI/*/`
//!   bootloaders: Windows Boot Manager, GRUB, systemd-boot, OpenCore).
//! * TODO(stage-3): hypervisor installation on the ESP + BootOrder rewrite
//!   with a full-rollback button.
//! * TODO(stage-4): handoff into the thin hypervisor (VMCB setup, NPT).

use alloc::string::String;
use core::fmt::Write as _;
use uefi::data_types::CStr16;
use uefi::prelude::*;
use uefi::runtime::VariableVendor;

use crate::bootvars;

/// Firmware variable namespace for `BootOrder` / `Boot####`.
const EFI_GLOBAL: VariableVendor = VariableVendor::GLOBAL_VARIABLE;

#[entry]
fn main() -> Status {
    // SAFETY: UEFI applications run in ring 0; COM1 is the standard ISA UART
    // port and is safe to initialize for polled TX in the QEMU stage-1
    // prototype. Stage 4 re-checks port availability via ACPI/ECAM first.
    let uart = unsafe { bareswap_hv::com::Uart::new(bareswap_hv::com::COM1) };
    uart.init();
    uart.write_str("[COM1] 16550 UART initialized (115200 8N1)\r\n");

    // 1) Banner (UEFI stdout; OVMF mirrors ConOut to COM1 automatically).
    log_line("");
    log_line("=== BareSwap UEFI stage-1 prototype ===");
    log_line(&alloc::format!("hv version: {}", bareswap_hv::HV_VERSION));

    // 2) SVM capability probe (CPUID only; safe on any x86_64 CPU).
    let svm = bareswap_hv::svm::svm_supported();
    log_line(&alloc::format!(
        "cpu svm={} npt={} nrips={}",
        svm.svm,
        svm.npt,
        svm.nrips
    ));
    log_line("");

    // 3) BootOrder dump.
    let mut order_ids = [0u16; bootvars::MAX_BOOT_ENTRIES];
    let order_count = dump_boot_order(&mut order_ids);

    // 4) Boot#### details.
    for id in &order_ids[..order_count] {
        dump_boot_option(*id);
    }

    // 5) ESP scan: TODO(stage-3) — enumerate SimpleFileSystem handles and
    //    classify EFI/\* bootloaders.

    Status::SUCCESS
}

/// Read and print `BootOrder`. Returns the number of ids printed.
fn dump_boot_order(order_ids: &mut [u16; bootvars::MAX_BOOT_ENTRIES]) -> usize {
    let mut buf = [0u8; 1024];
    let mut name_buf = [0u16; 16];
    let Ok(name) = CStr16::from_str_with_buf("BootOrder", &mut name_buf) else {
        log_err("BootOrder: name conversion failed");
        return 0;
    };
    let data = match uefi::runtime::get_variable(name, &EFI_GLOBAL, &mut buf) {
        Ok((data, _attrs)) => data,
        Err(err) => {
            log_err(&alloc::format!(
                "BootOrder: unreadable ({:?})",
                err.status()
            ));
            return 0;
        }
    };

    match bootvars::parse_boot_order(data, order_ids) {
        Some(n) => {
            log_line(&alloc::format!("BootOrder ({n} entries):"));
            for id in &order_ids[..n] {
                log_line(&alloc::format!("  Boot{id:04X}"));
            }
            n
        }
        None => {
            log_err("BootOrder: malformed payload");
            0
        }
    }
}

/// Read and print one `Boot####` variable.
fn dump_boot_option(id: u16) {
    let name = alloc::format!("Boot{id:04X}");
    let mut name_buf = [0u16; 16];
    let Ok(name) = CStr16::from_str_with_buf(&name, &mut name_buf) else {
        log_err(&alloc::format!("Boot{id:04X}: name conversion failed"));
        return;
    };
    let mut buf = [0u8; 2048];
    let (data, _attrs) = match uefi::runtime::get_variable(name, &EFI_GLOBAL, &mut buf) {
        Ok(val) => val,
        Err(err) => {
            log_err(&alloc::format!(
                "Boot{id:04X}: unreadable ({:?})",
                err.status()
            ));
            return;
        }
    };
    let Some(mut opt) = bootvars::parse_boot_option(data) else {
        log_err(&alloc::format!("Boot{id:04X}: malformed"));
        return;
    };
    opt.id = id;
    let state = if opt.active { "ACTIVE" } else { "inactive" };
    let desc_str = String::from_utf16_lossy(&opt.description[..opt.desc_len]);
    log_line(&alloc::format!("Boot{id:04X}: {state} - \"{desc_str}\""));
}

/// Write `msg` followed by a newline to the UEFI console (`stdout`).
///
/// Post-`ExitBootServices` (stage 2), hypervisor logging switches exclusively
/// to `bareswap_hv::com::Uart`.
fn log_line(msg: &str) {
    uefi::system::with_stdout(|out| {
        let _ = writeln!(out, "{msg}");
    });
}

/// Write an error line to the UEFI console (`stdout`).
fn log_err(msg: &str) {
    uefi::system::with_stdout(|out| {
        let _ = writeln!(out, "ERROR: {msg}");
    });
}
