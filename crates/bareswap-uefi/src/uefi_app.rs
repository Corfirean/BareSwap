// SPDX-License-Identifier: MIT OR Apache-2.0

//! UEFI binary entry point:
//!
//! 1. Stage 1: COM1 16550 self-check, console banner, CPUID SVM probe, and
//!    `BootOrder`/`Boot####` dump.
//! 2. Stage 2.1: allocate page-aligned `HSAVE`, `VMCB`, and micro-guest pages,
//!    call `ExitBootServices`, switch exclusively to COM1, normalize the EFI
//!    memory map, and carve two 64 MiB guest RAM slots.
//! 3. Stage 2.2: enable AMD SVM, initialize a long-mode VMCB, run the
//!    14-byte micro-guest (`VMMCALL` + `HLT`), and verify both VMEXITs.
//!
//! Compiled only for the `x86_64-unknown-uefi` target (see `main.rs`).

use alloc::string::String;
use core::fmt::Write as _;
use uefi::boot::{AllocateType, MemoryType};
use uefi::data_types::CStr16;
use uefi::mem::memory_map::{MemoryMap as _, MemoryMapOwned};
use uefi::prelude::*;
use uefi::runtime::VariableVendor;

use bareswap_hv::e820::{MAX_NORMALIZED_REGIONS, Region, RegionType, normalize_regions};
use bareswap_hv::npt::PAGE_SIZE;
use bareswap_hv::slot::{QuotaRequest, allocate_slots};
use bareswap_hv::svm::{
    self, GuestRegs, MICRO_GUEST_CODE, MICRO_GUEST_RBX_MAGIC, Vmcb, exit_codes,
};

use crate::bootvars;

/// Firmware variable namespace for `BootOrder` / `Boot####`.
const EFI_GLOBAL: VariableVendor = VariableVendor::GLOBAL_VARIABLE;

/// Stage-2 test quota per guest slot (64 MiB fits comfortably in QEMU's 256 MiB).
const STAGE2_SLOT_QUOTA: u64 = 64 * 1024 * 1024;

#[entry]
fn main() -> Status {
    // SAFETY: UEFI applications run in ring 0; COM1 is the standard ISA UART
    // port and is safe to initialize for polled TX in QEMU prototypes.
    // Stage 4 re-checks port availability via ACPI/ECAM first.
    let mut uart = unsafe { bareswap_hv::com::Uart::new(bareswap_hv::com::COM1) };
    uart.init();
    uart.write_str("[COM1] 16550 UART initialized (115200 8N1)\r\n");

    // 1) Banner (UEFI stdout; OVMF mirrors ConOut to COM1 automatically).
    log_line("");
    log_line("=== BareSwap UEFI stage-1 prototype ===");
    log_line(&alloc::format!("hv version: {}", bareswap_hv::HV_VERSION));

    // 2) SVM capability probe (CPUID only; safe on any x86_64 CPU).
    let svm_caps = svm::svm_supported();
    log_line(&alloc::format!(
        "cpu svm={} npt={} nrips={}",
        svm_caps.svm,
        svm_caps.npt,
        svm_caps.nrips
    ));
    log_line("");

    // 3) BootOrder dump.
    let mut order_ids = [0u16; bootvars::MAX_BOOT_ENTRIES];
    let order_count = dump_boot_order(&mut order_ids);

    // 4) Boot#### details.
    for id in &order_ids[..order_count] {
        dump_boot_option(*id);
    }

    // 5) Stage 2.1/2.2 gate: leave the normal boot chain untouched if SVM is absent.
    if !svm_caps.svm {
        log_line("[HV] SVM unavailable; skipping stage-2 bring-up");
        return Status::SUCCESS;
    }

    // Pre-allocate 4 KiB-aligned backing pages before ExitBootServices.
    let (Ok(hsave_ptr), Ok(vmcb_ptr), Ok(guest_ptr)) = (
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1),
    ) else {
        log_err("[HV] failed to allocate SVM backing pages");
        return Status::OUT_OF_RESOURCES;
    };

    let hsave_pa = hsave_ptr.as_ptr() as u64;
    let vmcb_pa = vmcb_ptr.as_ptr() as u64;
    let guest_pa = guest_ptr.as_ptr() as u64;

    // SAFETY: each pointer owns one freshly allocated 4 KiB page.
    unsafe {
        core::ptr::write_bytes(hsave_ptr.as_ptr(), 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(vmcb_ptr.as_ptr(), 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(guest_ptr.as_ptr(), 0, PAGE_SIZE as usize);
        core::ptr::copy_nonoverlapping(
            MICRO_GUEST_CODE.as_ptr(),
            guest_ptr.as_ptr(),
            MICRO_GUEST_CODE.len(),
        );
    }

    log_line("[HV] exiting UEFI boot services -> switching to COM1 only");

    // SAFETY: after this call, boot services and UEFI stdout are gone forever;
    // all remaining code uses zero heap allocations and logs only via COM1.
    let mmap = unsafe { uefi::boot::exit_boot_services(None) };

    // SAFETY: ring 0, we own the CPU post-ExitBootServices.
    unsafe { svm::cli() };

    stage2_main(&mut uart, &mmap, hsave_pa, vmcb_pa, guest_pa);

    loop {
        // SAFETY: ring 0 halt loop after stage-2 prototype finishes.
        unsafe { svm::hlt() };
    }
}

/// Post-`ExitBootServices` entry (zero heap allocations, COM1 logging only).
fn stage2_main(
    uart: &mut bareswap_hv::com::Uart,
    mmap: &MemoryMapOwned,
    hsave_pa: u64,
    vmcb_pa: u64,
    guest_pa: u64,
) {
    let _ = writeln!(uart, "[HV] post-ExitBootServices active on COM1");

    // Convert EFI memory map entries into Region structs on the stack.
    let mut raw = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; MAX_NORMALIZED_REGIONS];
    let mut raw_count = 0usize;
    for desc in mmap.entries() {
        if raw_count == raw.len() {
            let _ = writeln!(uart, "[HV] WARN: EFI memory map truncated at {raw_count}");
            break;
        }
        let size = desc.page_count.saturating_mul(PAGE_SIZE);
        raw[raw_count] = Region {
            start: desc.phys_start,
            end: desc.phys_start.saturating_add(size),
            kind: RegionType::from_efi(desc.ty.0),
        };
        raw_count += 1;
    }

    let mut usable = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; MAX_NORMALIZED_REGIONS];
    let Ok(usable_count) = normalize_regions(&raw[..raw_count], &mut usable) else {
        let _ = writeln!(uart, "[HV] ERROR: memory map normalization failed");
        return;
    };
    let total_usable_bytes: u64 = usable[..usable_count].iter().map(Region::size).sum();
    let _ = writeln!(
        uart,
        "[HV] memory map: {raw_count} EFI desc -> {usable_count} usable regions ({} MiB)",
        total_usable_bytes / (1024 * 1024)
    );

    // Stage 2.1: carve two 64 MiB guest RAM slots.
    let quotas = [
        QuotaRequest {
            id: 1,
            size: STAGE2_SLOT_QUOTA,
        },
        QuotaRequest {
            id: 2,
            size: STAGE2_SLOT_QUOTA,
        },
    ];
    match allocate_slots(&usable[..usable_count], &quotas) {
        Ok(slots) => {
            for ext in slots.extents.iter() {
                let _ = writeln!(
                    uart,
                    "[HV] slot {} extent: base=0x{:x} size={} MiB",
                    ext.id,
                    ext.base,
                    ext.size / (1024 * 1024)
                );
            }
            let _ = writeln!(
                uart,
                "[HV] slot allocation shortfall: {} MiB",
                slots.shortfall / (1024 * 1024)
            );
        }
        Err(err) => {
            let _ = writeln!(uart, "[HV] ERROR: slot allocation failed: {err:?}");
            return;
        }
    }

    // Stage 2.2: enable SVM and execute the micro-guest.
    // SAFETY: `hsave_pa` is a dedicated zeroed 4 KiB page; ring 0, IF=0.
    if let Err(err) = unsafe { svm::enable_svm(hsave_pa) } {
        let _ = writeln!(uart, "[HV] ERROR: enable_svm failed: {err:?}");
        return;
    }
    let _ = writeln!(uart, "[HV] SVM enabled (HSAVE=0x{hsave_pa:x})");

    // SAFETY: ring 0 in 64-bit long mode.
    let host = unsafe { svm::capture_host_state() };
    // SAFETY: `vmcb_pa` owns a dedicated 4 KiB-aligned page, uniquely borrowed here.
    let vmcb = unsafe { &mut *(vmcb_pa as *mut Vmcb) };
    svm::init_long_mode_vmcb(vmcb, &host, guest_pa, guest_pa + PAGE_SIZE);

    let mut guest_regs = GuestRegs::default();
    let _ = writeln!(
        uart,
        "[HV] entering micro-guest (VMCB=0x{vmcb_pa:x} RIP=0x{guest_pa:x})"
    );

    let mut vmmcall_ok = false;
    for step in 0..8u32 {
        // SAFETY: ring 0, IF=0, SVM enabled, valid initialized VMCB.
        unsafe { svm::vmrun_with_regs(vmcb_pa, &mut guest_regs) };

        let code = vmcb.exitcode();
        let rip = vmcb.rip();
        let nrip = vmcb.nrip();
        let rax = vmcb.rax();
        let _ = writeln!(
            uart,
            "[HV] vmexit#{step} code=0x{code:x} rip=0x{rip:x} nrip=0x{nrip:x} rax=0x{rax:x} rbx=0x{:x}",
            guest_regs.rbx
        );

        match code {
            exit_codes::VMMCALL => {
                let magic_ok = rax == u64::from(bareswap_hv::protocol::MAGIC)
                    && guest_regs.rbx == MICRO_GUEST_RBX_MAGIC;
                if magic_ok {
                    vmmcall_ok = true;
                    let _ = writeln!(uart, "[HV] VMMCALL verified!");
                } else {
                    let _ = writeln!(uart, "[HV] ERROR: unexpected VMMCALL registers");
                    return;
                }
                let next_rip = if nrip != 0 { nrip } else { rip + 3 };
                vmcb.set_rip(next_rip);
            }
            exit_codes::HLT => {
                if vmmcall_ok {
                    let _ = writeln!(uart, "[HV] Stage 2.2 micro-guest VMRUN/VMMCALL/HLT OK!");
                } else {
                    let _ = writeln!(uart, "[HV] ERROR: HLT reached before VMMCALL");
                }
                return;
            }
            _ => {
                let _ = writeln!(
                    uart,
                    "[HV] ERROR: unexpected vmexit info1=0x{:x} info2=0x{:x} cr0=0x{:x} cr4=0x{:x} efer=0x{:x}",
                    vmcb.exitinfo1(),
                    vmcb.exitinfo2(),
                    host.cr0,
                    host.cr4,
                    host.efer
                );
                return;
            }
        }
    }

    let _ = writeln!(uart, "[HV] ERROR: exceeded micro-guest vmexit budget");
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
