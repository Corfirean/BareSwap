// SPDX-License-Identifier: MIT OR Apache-2.0

//! UEFI binary entry point:
//!
//! 1. Stage 1: COM1 16550 self-check, console banner, CPUID SVM probe, and
//!    `BootOrder`/`Boot####` dump.
//! 2. Stage 2.1: allocate backing pages, call `ExitBootServices`, switch
//!    exclusively to COM1, normalize the EFI memory map, and carve two
//!    64 MiB guest RAM slots.
//! 3. Stage 2.2: enable AMD SVM and initialize per-slot long-mode VMCBs.
//! 4. Stage 2.3: build isolated 4-level AMD NPTs per slot (`NP_ENABLE`,
//!    `N_CR3`) and prove Slot 2 triggers `VMEXIT_NPF` when reading Slot 1 RAM.
//! 5. Stage 2.4: intercept `PM1a_CNT_BLK` (`0x0604`) via `IOPM` and perform
//!    RAM-resident fake-S3 swaps (`Slot 1 -> Slot 2 -> Slot 1`), verifying
//!    Slot 1's RAM sentinel survives untouched.
//! 6. Stage 2.5: arm the `Watchdog` on swap and prove automatic rollback to
//!    Slot 1 when Slot 2 hangs without heartbeats.
//!
//! Compiled only for the `x86_64-unknown-uefi` target (see `main.rs`).

use alloc::string::String;
use core::fmt::Write as _;
use uefi::boot::{AllocateType, MemoryType};
use uefi::data_types::CStr16;
use uefi::mem::memory_map::{MemoryMap as _, MemoryMapOwned};
use uefi::prelude::*;
use uefi::runtime::VariableVendor;

use bareswap_hv::acpi::{PmAction, decide_pm_action};
use bareswap_hv::e820::{MAX_NORMALIZED_REGIONS, Region, RegionType, normalize_regions};
use bareswap_hv::npt::{
    GUEST_RAM_FLAGS, NptPool, PAGE_SIZE, PageTable, build_guest_identity_pt, create_root,
    map_identity_range,
};
use bareswap_hv::protocol::abi::{HYPERCALL_HEARTBEAT, HYPERCALL_REQUEST_SWAP};
use bareswap_hv::slot::{QuotaRequest, allocate_slots};
use bareswap_hv::svm::{
    self, GuestRegs, IoioExitInfo, Iopm, QEMU_Q35_PM1A_CNT_PORT, QEMU_S3_SLP_TYP, SLOT1_GUEST_CODE,
    SLOT1_SENTINEL, SLOT2_GUEST_CODE, Vmcb, exit_codes, vmcb_ctrl,
};
use bareswap_hv::watchdog::{DEFAULT_TIMEOUT_MS, Watchdog, WatchdogEvent};

use crate::bootvars;

/// Firmware variable namespace for `BootOrder` / `Boot####`.
const EFI_GLOBAL: VariableVendor = VariableVendor::GLOBAL_VARIABLE;

/// Stage-2 test quota per guest slot (64 MiB fits comfortably in QEMU's 256 MiB).
const STAGE2_SLOT_QUOTA: u64 = 64 * 1024 * 1024;

/// Number of 4 KiB pages reserved for both slots' NPT tables (128 KiB).
const NPT_POOL_PAGES: usize = 32;

/// Backing pages pre-allocated before `ExitBootServices`.
struct BackingPages {
    hsave_pa: u64,
    vmcb1_pa: u64,
    vmcb2_pa: u64,
    iopm_pa: u64,
    npt_pool_pa: u64,
}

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

    // 2) SVM + NPT capability probe (CPUID only; safe on any x86_64 CPU).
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

    // 5) Stage 2 gate: leave the normal boot chain untouched if SVM+NPT absent.
    if !svm_caps.svm || !svm_caps.npt {
        log_line("[HV] SVM+NPT unavailable; skipping stage-2 bring-up");
        return Status::SUCCESS;
    }

    // Pre-allocate 4 KiB-aligned backing pages before ExitBootServices.
    let (Ok(hsave_ptr), Ok(vmcb1_ptr), Ok(vmcb2_ptr), Ok(iopm_ptr), Ok(npt_ptr)) = (
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 3),
        uefi::boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::LOADER_DATA,
            NPT_POOL_PAGES,
        ),
    ) else {
        log_err("[HV] failed to allocate SVM/NPT/IOPM backing pages");
        return Status::OUT_OF_RESOURCES;
    };

    // SAFETY: each pointer owns its freshly allocated contiguous 4 KiB pages.
    unsafe {
        core::ptr::write_bytes(hsave_ptr.as_ptr(), 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(vmcb1_ptr.as_ptr(), 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(vmcb2_ptr.as_ptr(), 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(iopm_ptr.as_ptr(), 0, 3 * PAGE_SIZE as usize);
        core::ptr::write_bytes(npt_ptr.as_ptr(), 0, NPT_POOL_PAGES * PAGE_SIZE as usize);
    }

    let pages = BackingPages {
        hsave_pa: hsave_ptr.as_ptr() as u64,
        vmcb1_pa: vmcb1_ptr.as_ptr() as u64,
        vmcb2_pa: vmcb2_ptr.as_ptr() as u64,
        iopm_pa: iopm_ptr.as_ptr() as u64,
        npt_pool_pa: npt_ptr.as_ptr() as u64,
    };

    log_line("[HV] exiting UEFI boot services -> switching to COM1 only");

    // SAFETY: after this call, boot services and UEFI stdout are gone forever;
    // all remaining code uses zero heap allocations and logs only via COM1.
    let mmap = unsafe { uefi::boot::exit_boot_services(None) };

    // SAFETY: ring 0, we own the CPU post-ExitBootServices.
    unsafe { svm::cli() };

    stage2_main(&mut uart, &mmap, &pages);

    loop {
        // SAFETY: ring 0 halt loop after stage-2 prototype finishes.
        unsafe { svm::hlt() };
    }
}

/// Lay out one slot's private guest page tables, code page, and scratch page.
///
/// Returns `(guest_cr3, guest_rip, guest_rsp, scratch_pa)`.
///
/// # Safety
/// Caller guarantees `[slot_base, slot_base + 0x7000)` is valid, owned RAM.
unsafe fn setup_slot_memory(slot_base: u64, code: &[u8]) -> (u64, u64, u64, u64) {
    let pt_ptr = slot_base as *mut [PageTable; 3];
    // SAFETY: slot_base is 4 KiB-aligned and exclusively owned by this slot.
    let pt_tables = unsafe { &mut *pt_ptr };
    let guest_cr3 = build_guest_identity_pt(pt_tables, slot_base);

    let code_pa = slot_base + 0x4000;
    let scratch_pa = slot_base + 0x5000;
    let stack_top_pa = slot_base + 0x7000;

    // SAFETY: code and scratch pages lie inside the slot's 64 MiB extent.
    unsafe {
        core::ptr::write_bytes(code_pa as *mut u8, 0, PAGE_SIZE as usize);
        core::ptr::copy_nonoverlapping(code.as_ptr(), code_pa as *mut u8, code.len());
        core::ptr::write_bytes(scratch_pa as *mut u8, 0, PAGE_SIZE as usize);
    }

    (guest_cr3, code_pa, stack_top_pa, scratch_pa)
}

/// Post-`ExitBootServices` entry (zero heap allocations, COM1 logging only).
fn stage2_main(uart: &mut bareswap_hv::com::Uart, mmap: &MemoryMapOwned, pages: &BackingPages) {
    let _ = writeln!(uart, "[HV] post-ExitBootServices active on COM1");

    // 1) Convert & normalize EFI memory map.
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

    // 2) Carve two 64 MiB guest RAM slots.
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
    let Ok(slots) = allocate_slots(&usable[..usable_count], &quotas) else {
        let _ = writeln!(uart, "[HV] ERROR: slot allocation failed");
        return;
    };
    for ext in slots.extents.iter() {
        let _ = writeln!(
            uart,
            "[HV] slot {} extent: base=0x{:x} size={} MiB",
            ext.id,
            ext.base,
            ext.size / (1024 * 1024)
        );
    }
    let (Some(slot1), Some(slot2)) = (slots.extents.get(0), slots.extents.get(1)) else {
        let _ = writeln!(uart, "[HV] ERROR: expected two contiguous slot extents");
        return;
    };
    if slot1.base + slot1.size > (1024 * 1024 * 1024)
        || slot2.base + slot2.size > (1024 * 1024 * 1024)
    {
        let _ = writeln!(uart, "[HV] ERROR: slot exceeds 1 GiB guest identity PT");
        return;
    }
    let slot1_base = slot1.base;
    let slot2_base = slot2.base;

    // 3) Build isolated 4-level AMD NPT per slot.
    // SAFETY: `npt_pool_pa` owns `NPT_POOL_PAGES` contiguous 4 KiB-aligned tables.
    let npt_frames = unsafe {
        core::slice::from_raw_parts_mut(pages.npt_pool_pa as *mut PageTable, NPT_POOL_PAGES)
    };
    let mut pool = NptPool::new(npt_frames, pages.npt_pool_pa);
    let (Ok(npt1), Ok(npt2)) = (create_root(&mut pool), create_root(&mut pool)) else {
        let _ = writeln!(uart, "[HV] ERROR: failed to create NPT roots");
        return;
    };
    if map_identity_range(&mut pool, npt1, slot1_base, slot1.size, GUEST_RAM_FLAGS).is_err()
        || map_identity_range(&mut pool, npt2, slot2_base, slot2.size, GUEST_RAM_FLAGS).is_err()
    {
        let _ = writeln!(uart, "[HV] ERROR: failed to map slot NPTs");
        return;
    }
    let _ = writeln!(
        uart,
        "[HV] NPT built: slot1=0x{:x} slot2=0x{:x} ({}/{} pool pages used)",
        npt1.phys,
        npt2.phys,
        pool.used_pages(),
        NPT_POOL_PAGES
    );

    // 4) Configure shared IOPM intercepting QEMU Q35 PM1a_CNT_BLK (0x0604..=0x0605).
    // SAFETY: `iopm_pa` owns 3 contiguous zeroed 4 KiB pages.
    let iopm = unsafe { &mut *(pages.iopm_pa as *mut Iopm) };
    iopm.zero();
    iopm.set_port(QEMU_Q35_PM1A_CNT_PORT);
    iopm.set_port(QEMU_Q35_PM1A_CNT_PORT + 1);

    // 5) Enable SVM and set up private guest memory + VMCBs.
    // SAFETY: `hsave_pa` is a dedicated zeroed 4 KiB page; ring 0, IF=0.
    if let Err(err) = unsafe { svm::enable_svm(pages.hsave_pa) } {
        let _ = writeln!(uart, "[HV] ERROR: enable_svm failed: {err:?}");
        return;
    }
    let _ = writeln!(uart, "[HV] SVM enabled (HSAVE=0x{:x})", pages.hsave_pa);

    // SAFETY: both slot extents are owned 64 MiB RAM regions.
    let (cr3_1, rip_1, rsp_1, scratch_1) =
        unsafe { setup_slot_memory(slot1_base, &SLOT1_GUEST_CODE) };
    let (cr3_2, rip_2, rsp_2, _scratch_2) =
        unsafe { setup_slot_memory(slot2_base, &SLOT2_GUEST_CODE) };

    // SAFETY: ring 0 in 64-bit long mode.
    let host = unsafe { svm::capture_host_state() };
    // SAFETY: `vmcb1_pa` and `vmcb2_pa` own distinct 4 KiB-aligned pages.
    let vmcb1 = unsafe { &mut *(pages.vmcb1_pa as *mut Vmcb) };
    let vmcb2 = unsafe { &mut *(pages.vmcb2_pa as *mut Vmcb) };

    svm::init_long_mode_vmcb(vmcb1, &host, rip_1, rsp_1);
    vmcb1.set_guest_asid(1);
    vmcb1.set_cr3(cr3_1);
    vmcb1.enable_npt(npt1.phys);
    vmcb1.enable_iopm(pages.iopm_pa);

    svm::init_long_mode_vmcb(vmcb2, &host, rip_2, rsp_2);
    vmcb2.set_guest_asid(2);
    vmcb2.set_cr3(cr3_2);
    vmcb2.enable_npt(npt2.phys);
    vmcb2.enable_iopm(pages.iopm_pa);

    let mut regs1 = GuestRegs {
        rdx: u64::from(QEMU_Q35_PM1A_CNT_PORT),
        r8: scratch_1,
        ..GuestRegs::default()
    };
    let mut regs2 = GuestRegs {
        rdx: u64::from(QEMU_Q35_PM1A_CNT_PORT),
        r9: slot1_base, // forbidden foreign-slot address for NPT isolation proof
        ..GuestRegs::default()
    };

    // 6) Run the two-slot scheduler loop.
    let mut active_slot = 1u32;
    let mut pending_swap_target: Option<u32> = None;
    let mut watchdog = Watchdog::new(DEFAULT_TIMEOUT_MS);
    let mut sim_time_ms = 1_000u64;

    let mut npt_isolation_ok = false;
    let mut swap_1_to_2_ok = false;
    let mut swap_2_to_1_ok = false;
    let mut slot1_ram_preserved_ok = false;
    let mut watchdog_rollback_ok = false;

    for step in 0..32u32 {
        let (vmcb, vmcb_pa, regs) = if active_slot == 1 {
            (&mut *vmcb1, pages.vmcb1_pa, &mut regs1)
        } else {
            (&mut *vmcb2, pages.vmcb2_pa, &mut regs2)
        };

        // SAFETY: ring 0, IF=0, SVM enabled, valid initialized VMCB.
        unsafe { svm::vmrun_with_regs(vmcb_pa, regs) };

        let code = vmcb.exitcode();
        let rip = vmcb.rip();
        let nrip = vmcb.nrip();
        let rax = vmcb.rax();

        match code {
            exit_codes::VMMCALL => {
                let next_rip = if nrip != 0 { nrip } else { rip + 3 };
                vmcb.set_rip(next_rip);
                match rax as u32 {
                    HYPERCALL_REQUEST_SWAP => {
                        let target = regs.rbx as u32;
                        pending_swap_target = Some(target);
                        let _ = writeln!(
                            uart,
                            "[HV] step={step} slot {active_slot} VMMCALL REQUEST_SWAP -> slot {target}"
                        );
                    }
                    HYPERCALL_HEARTBEAT => {
                        let seq = regs.rbx as u32;
                        sim_time_ms += 1_000;
                        let accepted = watchdog.heartbeat(active_slot, seq, sim_time_ms);
                        if active_slot == 1 && regs.rcx as u32 == SLOT1_SENTINEL {
                            slot1_ram_preserved_ok = true;
                            let _ = writeln!(
                                uart,
                                "[HV] step={step} slot 1 HEARTBEAT seq={seq} accepted={accepted} sentinel=0x{:x} (RAM preserved!)",
                                regs.rcx as u32
                            );
                        } else {
                            let _ = writeln!(
                                uart,
                                "[HV] step={step} slot {active_slot} HEARTBEAT seq={seq} accepted={accepted}"
                            );
                        }
                    }
                    other => {
                        let _ = writeln!(
                            uart,
                            "[HV] ERROR: unexpected hypercall {other} from slot {active_slot}"
                        );
                        return;
                    }
                }
            }
            exit_codes::NPF => {
                let fault_pa = vmcb.exitinfo2();
                if active_slot == 2 && fault_pa == slot1_base {
                    npt_isolation_ok = true;
                    let _ = writeln!(
                        uart,
                        "[HV] step={step} NPT isolation OK: slot 2 blocked from slot 1 PA 0x{fault_pa:x}"
                    );
                    // Skip the 3-byte `mov rcx, [r9]` instruction (49 8B 09).
                    vmcb.set_rip(if nrip != 0 { nrip } else { rip + 3 });
                } else {
                    let _ = writeln!(
                        uart,
                        "[HV] ERROR: unexpected #NPF slot={active_slot} rip=0x{rip:x} info1=0x{:x} info2=0x{fault_pa:x}",
                        vmcb.exitinfo1()
                    );
                    return;
                }
            }
            exit_codes::IOIO => {
                let io = IoioExitInfo::decode(vmcb.exitinfo1(), vmcb.exitinfo2());
                let action = if !io.is_read && io.port == QEMU_Q35_PM1A_CNT_PORT {
                    decide_pm_action(rax as u16, QEMU_S3_SLP_TYP, pending_swap_target.is_some())
                } else {
                    PmAction::Passthrough
                };
                if action == PmAction::InterceptSwap
                    && let Some(target) = pending_swap_target.take()
                {
                    let next_rip = if io.next_rip > rip {
                        io.next_rip
                    } else {
                        rip + 2
                    };
                    vmcb.set_rip(next_rip);
                    let prev = active_slot;
                    watchdog.disarm();
                    if let Err(err) = watchdog.arm(target, prev, sim_time_ms) {
                        let _ = writeln!(uart, "[HV] ERROR: watchdog.arm failed: {err:?}");
                        return;
                    }
                    if prev == 1 && target == 2 {
                        swap_1_to_2_ok = true;
                    } else if prev == 2 && target == 1 {
                        swap_2_to_1_ok = true;
                    }
                    active_slot = target;
                    let next_vmcb = if active_slot == 1 {
                        &mut *vmcb1
                    } else {
                        &mut *vmcb2
                    };
                    next_vmcb.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                    let _ = writeln!(
                        uart,
                        "[HV] step={step} fake S3 swap (PM1a 0x{:x}=0x{:x}): slot {prev} -> slot {target} (watchdog armed)",
                        io.port, rax as u16
                    );
                } else {
                    let _ = writeln!(
                        uart,
                        "[HV] ERROR: unexpected IOIO slot={active_slot} port=0x{:x} read={} val=0x{:x}",
                        io.port, io.is_read, rax as u16
                    );
                    return;
                }
            }
            exit_codes::HLT => {
                if active_slot == 2 {
                    sim_time_ms += 10_000;
                    if let WatchdogEvent::Expired {
                        failed_slot,
                        rollback_to,
                    } = watchdog.tick(sim_time_ms)
                    {
                        watchdog_rollback_ok = failed_slot == 2 && rollback_to == 1;
                        let _ = writeln!(
                            uart,
                            "[HV] step={step} WATCHDOG EXPIRED (slot {failed_slot} hung) -> rolling back to slot {rollback_to}!"
                        );
                        active_slot = rollback_to;
                        vmcb1.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                    }
                } else if npt_isolation_ok
                    && swap_1_to_2_ok
                    && swap_2_to_1_ok
                    && slot1_ram_preserved_ok
                    && watchdog_rollback_ok
                {
                    let _ = writeln!(
                        uart,
                        "[HV] Stage 2.3-2.5 FULL DEMO OK (NPT + Fake-S3 Swap + Watchdog Rollback)!"
                    );
                    return;
                } else {
                    let _ = writeln!(
                        uart,
                        "[HV] ERROR: incomplete milestones npt={npt_isolation_ok} s12={swap_1_to_2_ok} s21={swap_2_to_1_ok} ram={slot1_ram_preserved_ok} wd={watchdog_rollback_ok}"
                    );
                    return;
                }
            }
            _ => {
                let _ = writeln!(
                    uart,
                    "[HV] ERROR: unexpected vmexit code=0x{code:x} slot={active_slot} rip=0x{rip:x} info1=0x{:x} info2=0x{:x}",
                    vmcb.exitinfo1(),
                    vmcb.exitinfo2()
                );
                return;
            }
        }
    }

    let _ = writeln!(uart, "[HV] ERROR: exceeded scheduler loop budget");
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
