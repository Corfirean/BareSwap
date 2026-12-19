// SPDX-License-Identifier: MIT OR Apache-2.0

//! UEFI binary entry point: console banner, COM1 output, BootOrder dump.
//!
//! Compiled only for the `x86_64-unknown-uefi` target (see `main.rs`).
//!
//! What it does today:
//!
//! 1. Prints a banner to the UEFI console and to COM1 (16550), so the QEMU
//!    prototype can be observed with `-serial mon:stdio`.
//! 2. Reads `BootOrder` from NVRAM and dumps every `Boot####` option
//!    (id, active flag, description).
//!
//! What lands later (see `docs/roadmap.md`):
//!
//! * TODO(stage-3): ESP auto-scan (SimpleFileSystem handles, `EFI/*/`
//!   bootloaders: Windows Boot Manager, GRUB, systemd-boot, OpenCore).
//! * TODO(stage-3): hypervisor installation on the ESP + BootOrder rewrite
//!   with a full-rollback button.
//! * TODO(stage-4): handoff into the thin hypervisor (VMCB setup, NPT).

use alloc::string::String;
use uefi::data_types::CStr16;
use uefi::prelude::*;
use uefi::runtime::VariableVendor;

use crate::bootvars;

/// Firmware variable namespace for `BootOrder` / `Boot####`.
const EFI_GLOBAL: VariableVendor = VariableVendor::GLOBAL_VARIABLE;

#[entry]
fn main() -> Status {
    let banner = alloc::format!(
        "\r\n=== BareSwap UEFI stage-1 prototype ===\r\nhv version: {}\r\n",
        bareswap_hv::HV_VERSION
    );

    // 1) Console banner.
    print_line(&banner);

    // 2) COM1 banner (visible in QEMU with -serial mon:stdio).
    com_banner(&banner);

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

/// Print the banner to COM1 as well. Never fatal: a missing/broken UART
/// must not stop the app.
fn com_banner(banner: &str) {
    let uart = bareswap_hv::com::Uart::new(bareswap_hv::com::COM1);
    // SAFETY: we run as a UEFI application in ring 0; COM1 is the standard
    // ISA port and is free in the QEMU prototype environment. On real
    // hardware stage 4 re-checks port availability via ACPI/ECAM first.
    unsafe {
        uart.init();
        uart.write_str(banner);
    }
}

/// Read and print `BootOrder`. Returns the number of ids printed.
fn dump_boot_order(order_ids: &mut [u16; bootvars::MAX_BOOT_ENTRIES]) -> usize {
    let mut buf = [0u8; 1024];
    let mut name_buf = [0u16; 16];
    let Ok(name) = CStr16::from_str_with_buf("BootOrder", &mut name_buf) else {
        print_err("BootOrder: name conversion failed");
        return 0;
    };
    let data = match uefi::runtime::get_variable(name, &EFI_GLOBAL, &mut buf) {
        Ok((data, _attrs)) => data,
        Err(_) => {
            print_err("BootOrder: not found or unreadable");
            return 0;
        }
    };

    match bootvars::parse_boot_order(data, order_ids) {
        Some(n) => {
            print_line(&alloc::format!("BootOrder ({n} entries):"));
            for id in &order_ids[..n] {
                print_line(&alloc::format!("  Boot{id:04X}"));
            }
            n
        }
        None => {
            print_err("BootOrder: malformed payload");
            0
        }
    }
}

/// Read and print one `Boot####` variable.
fn dump_boot_option(id: u16) {
    let name = alloc::format!("Boot{id:04X}");
    let mut name_buf = [0u16; 16];
    let Ok(name) = CStr16::from_str_with_buf(&name, &mut name_buf) else {
        return;
    };
    let mut buf = [0u8; 2048];
    let Ok((data, _attrs)) = uefi::runtime::get_variable(name, &EFI_GLOBAL, &mut buf) else {
        return;
    };
    let Some(mut opt) = bootvars::parse_boot_option(data) else {
        print_err(&alloc::format!("Boot{id:04X}: malformed"));
        return;
    };
    opt.id = id;
    let state = if opt.active { "ACTIVE" } else { "inactive" };
    let desc_str = String::from_utf16_lossy(&opt.description[..opt.desc_len]);
    print_line(&alloc::format!("Boot{id:04X}: {state} - \"{desc_str}\""));
}

// Tiny helpers so call sites stay readable. The real `println!` macro would
// need a logging backend; these go straight to the UEFI console. UEFI output
// only accepts UTF-16 NUL-terminated strings, hence the conversion buffers.

/// Print `msg` followed by a newline to the UEFI console.
fn print_line(msg: &str) {
    uefi::system::with_stdout(|out| {
        output_cstr(out, msg);
        output_cstr(out, "\r\n");
    });
}

/// Print an error line to the UEFI console.
fn print_err(msg: &str) {
    uefi::system::with_stdout(|out| {
        output_cstr(out, "ERROR: ");
        output_cstr(out, msg);
        output_cstr(out, "\r\n");
    });
}

/// Write one UTF-16 string to the console output (best effort).
fn output_cstr(out: &mut uefi::proto::console::text::Output, msg: &str) {
    let mut buf = [0u16; 256];
    if let Ok(cstr) = CStr16::from_str_with_buf(msg, &mut buf) {
        let _ = out.output_string(cstr);
    }
}
