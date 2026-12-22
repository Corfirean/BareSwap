// SPDX-License-Identifier: MIT OR Apache-2.0

//! UEFI binary entry point:
//!
//! 1. Stage 1: COM1 16550 self-check, console banner, CPUID SVM probe, and
//!    `BootOrder`/`Boot####` dump.
//! 2. Stage 2.1: allocate backing pages, locate ACPI RSDP, call
//!    `ExitBootServices`, switch exclusively to COM1, parse real ACPI tables
//!    (`RSDP -> XSDT/RSDT -> FADT/DSDT/MCFG`), normalize the EFI memory map,
//!    and carve two 64 MiB guest RAM slots.
//! 3. Stage 2.2: enable AMD SVM and initialize per-slot long-mode VMCBs.
//! 4. Stage 2.3: build isolated 4-level AMD NPTs per slot (`NP_ENABLE`,
//!    `N_CR3`) and prove Slot 2 triggers `VMEXIT_NPF` when reading Slot 1 RAM.
//! 5. Stage 2.4: intercept discovered `PM1a_CNT_BLK` via `IOPM` and perform
//!    RAM-resident fake-S3 swaps (`Slot 1 -> Slot 2 -> Slot 1`), verifying
//!    Slot 1's RAM sentinel survives untouched.
//! 6. Stage 2.5: drive the `Watchdog` from the real hardware ACPI PM Timer
//!    and prove automatic rollback to Slot 1 when Slot 2 hangs without
//!    heartbeats.
//!
//! Compiled only for the `x86_64-unknown-uefi` target (see `main.rs`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use uefi::boot::{AllocateType, LoadImageSource, MemoryType, SearchType};
use uefi::data_types::CStr16;
use uefi::mem::memory_map::{MemoryMap as _, MemoryMapOwned};
use uefi::prelude::*;
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::proto::console::text::{Key, ScanCode};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{Directory, File as _, FileAttribute, FileMode, FileSystemInfo};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::proto::pi::mp::MpServices;
use uefi::runtime::{VariableAttributes, VariableVendor};
use uefi::table::cfg::ConfigTableEntry;

use bareswap_hv::acpi::{
    self, FadtInfo, McfgAllocation, PM_TIMER_FREQ_HZ, PmAction, PmTimerClock, decide_pm_action,
    pm1_cnt,
};
use bareswap_hv::bluepill::{self, BLUEPILL_STOP_MAGIC, BluepillContext};
use bareswap_hv::e820::{MAX_NORMALIZED_REGIONS, Region, RegionType, normalize_regions};
use bareswap_hv::host_env::{self, HostDescriptorTables};
use bareswap_hv::iommu::{self, Dte, IOMMU_MMIO_WINDOW_BYTES, IvrsInfo};
use bareswap_hv::linux_boot::{BootParams, init_linux_guest_vmcb, parse_bzimage};
use bareswap_hv::mailbox::{self, HvMailboxState, MailboxAction, SharedPage};
use bareswap_hv::npt::{
    GUEST_RAM_FLAGS, NptPool, PAGE_SIZE, PageTable, ProtectedRanges, build_guest_identity_pt_4gib,
    build_host_identity_cr3_1gib, build_host_identity_cr3_2mib, create_root,
    map_host_cr3_high_1gib, map_identity_range, map_page_4k, npt_pte, translate_guest_va_4level,
};
use bareswap_hv::pcie::{BarTrapTable, Bdf, EcamAction, PcieFilter};
use bareswap_hv::protocol::SLOT_NONE;
use bareswap_hv::protocol::abi::{HYPERCALL_HEARTBEAT, HvRequest, HvResponse};
use bareswap_hv::protocol::shared::{SharedHeader, shared_flags};
use bareswap_hv::protocol::status::HvStatus;
use bareswap_hv::slot::{QuotaRequest, SlotExtent, allocate_slots};
use bareswap_hv::smp::SmpCoordinator;
use bareswap_hv::svm::{
    self, ExtendedCpuState, GuestRegs, HV_VENDOR_EBX, IoioExitInfo, Iopm, MAX_SMP_CPUS, MsrAction,
    Msrpm, PAGES_PER_CPU, PerCpuPages, QEMU_Q35_PM1A_CNT_PORT, QEMU_S3_SLP_TYP, SLOT1_MAILBOX_CODE,
    SLOT1_SENTINEL, SLOT2_MAILBOX_CODE, Vmcb, exit_codes, msr, vmcb_ctrl,
};
use bareswap_hv::watchdog::{Watchdog, WatchdogEvent};

use crate::bootguard::{
    self, BOOT_GUARD_SIZE, BootDecision, BootGuardState, BootLogBuffer, MIN_ESP_FREE_BYTES_FOR_LOG,
};
use crate::bootvars;
use crate::fb_console::{FbConsole, GopFb};

/// Firmware variable namespace for `BootOrder` / `Boot####`.
const EFI_GLOBAL: VariableVendor = VariableVendor::GLOBAL_VARIABLE;
/// Private UEFI NVRAM vendor GUID for `BareSwapBootState`.
const BARESWAP_VENDOR: VariableVendor =
    VariableVendor(uefi::guid!("8b4a1e20-7c3f-4d9a-9e11-524153574150"));

/// Stage-2 test quota per guest slot (64 MiB fits comfortably in QEMU's 256 MiB).
const STAGE2_SLOT_QUOTA: u64 = 64 * 1024 * 1024;

/// Number of 4 KiB pages reserved for both slots' NPT tables (512 KiB).
const NPT_POOL_PAGES: usize = 128;

/// Maximum Linux `bzImage` size supported by the UEFI loader (16 MiB).
const MAX_LINUX_KERNEL_BYTES: usize = 16 * 1024 * 1024;

/// Pre-loaded Linux `bzImage` buffer allocated before `ExitBootServices`.
#[derive(Clone, Copy)]
struct LoadedKernel {
    pa: u64,
    len: usize,
}

/// Short real-time watchdog timeout for the QEMU hang drill (1.5 seconds).
const DEMO_WATCHDOG_TIMEOUT_MS: u64 = 1_500;

/// Capture GOP framebuffer parameters before `ExitBootServices` (returns `None`
/// on headless / `-nographic` systems).
fn capture_gop_fb() -> Option<GopFb> {
    let handle = uefi::boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let mut gop = uefi::boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let info = gop.current_mode_info();
    let is_bgr = match info.pixel_format() {
        PixelFormat::Bgr => true,
        PixelFormat::Rgb => false,
        _ => return None,
    };
    let (width, height) = info.resolution();
    let stride = info.stride();
    let base = gop.frame_buffer().as_mut_ptr() as u64;
    if base == 0 || width < 64 || height < 32 || stride < width {
        return None;
    }
    Some(GopFb {
        base,
        width,
        height,
        stride,
        is_bgr,
    })
}

/// Draw a 28 px status banner along the top edge of the GOP framebuffer with
/// `blocks` white 16x16 progress squares on the right.
fn draw_status_bar(fb: Option<GopFb>, rgb: u32, blocks: u32) {
    let Some(fb) = fb else { return };
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    let pixel = if fb.is_bgr {
        (r << 16) | (g << 8) | b
    } else {
        (b << 16) | (g << 8) | r
    };
    let white = 0x00FF_FFFFu32;
    let bar_h = 28usize.min(fb.height);
    let ptr = fb.base as *mut u32;

    for y in 0..bar_h {
        let row = y * fb.stride;
        for x in 0..fb.width {
            // SAFETY: `fb` was validated from UEFI GOP and remains identity-mapped.
            unsafe { core::ptr::write_volatile(ptr.add(row + x), pixel) };
        }
    }

    let count = (blocks as usize).min(10);
    for idx in 0..count {
        let x0 = fb.width.saturating_sub((idx + 1) * 24 + 8);
        for y in 6..22 {
            let row = y * fb.stride;
            for x in x0..(x0 + 16).min(fb.width) {
                // SAFETY: bounds checked within `(width, bar_h)`.
                unsafe { core::ptr::write_volatile(ptr.add(row + x), white) };
            }
        }
    }
}

/// Backing pages and firmware pointers captured before `ExitBootServices`.
struct BackingPages {
    rsdp_pa: Option<u64>,
    gop_fb: Option<GopFb>,
    hsave_pa: u64,
    host_vmcb_pa: u64,
    vmcb1_pa: u64,
    vmcb2_pa: u64,
    per_cpu_base_pa: u64,
    per_cpu_bytes: u64,
    iopm_pa: u64,
    msrpm_pa: u64,
    npt_pool_pa: u64,
    hv_stack_top_pa: u64,
    hv_stack_base_pa: u64,
    hv_stack_bytes: u64,
    host_tables_pa: u64,
    host_tables_bytes: u64,
    ist1_stack_top_pa: u64,
    hv_image_base_pa: u64,
    hv_image_bytes: u64,
    shadow_lapic1_pa: u64,
    shadow_lapic2_pa: u64,
    host_cr3_pa: u64,
    iommu_buf_pa: u64,
    smp_cpus: usize,
    smp_aps_ready: usize,
    watchdog_timeout_ms: u64,
    /// Devices owned by Slot 1 / Slot 2 (HV-07); each slot is denied the other's.
    slot_devices: [bootguard::SlotDevices; 2],
    /// Malformed or shared device assignment in config.json (NEW-09).
    devices_invalid: bool,
    linux_kernel: Option<LoadedKernel>,
    linux_initrd: Option<LoadedKernel>,
}

/// Maximum `(bus, device)` pairs denied to one slot: its peer's GPU + NVMe.
const MAX_DENIED_DEVS: usize = 2;

impl BackingPages {
    /// `(bus, device)` pairs that `slot` (1 or 2) must not see: the other
    /// slot's GPU and NVMe. With no devices configured at all, the demo
    /// default hides `01:00` from Slot 2 only (HV-07).
    fn denied_devices(&self, slot: u32) -> ([(u8, u8); MAX_DENIED_DEVS], usize) {
        let mut out = [(0u8, 0u8); MAX_DENIED_DEVS];
        let none_configured = self
            .slot_devices
            .iter()
            .all(|d| d.gpu.is_none() && d.nvme.is_none());
        if none_configured {
            if slot == 2 {
                out[0] = (0x01, 0x00);
                return (out, 1);
            }
            return (out, 0);
        }
        let peer = if slot == 1 { 1 } else { 0 };
        let mut n = 0;
        for bd in self.slot_devices[peer].bus_devs() {
            if n < MAX_DENIED_DEVS {
                out[n] = bd;
                n += 1;
            }
        }
        (out, n)
    }
}

/// Discovered platform ACPI parameters (with Q35 fallbacks if absent).
struct AcpiPlatform {
    pm1a_cnt_port: u16,
    pm1b_cnt_port: Option<u16>,
    reset_reg_port: Option<u16>,
    pm_tmr_port: Option<u16>,
    pm_tmr_32bit: bool,
    s3_slp_typ: u8,
    mcfg: Option<McfgAllocation>,
    ivrs: Option<IvrsInfo>,
}

/// Locate the ACPI RSDP pointer from the UEFI Configuration Table.
fn find_rsdp_pa() -> Option<u64> {
    uefi::system::with_config_table(|entries| {
        entries
            .iter()
            .find(|e| e.guid == ConfigTableEntry::ACPI2_GUID)
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.guid == ConfigTableEntry::ACPI_GUID)
            })
            .map(|e| e.address as u64)
    })
}

/// Safely borrow an ACPI SDT table slice from identity-mapped physical RAM.
///
/// # Safety
/// Caller guarantees `pa` points to a valid mapped ACPI table header.
unsafe fn slice_acpi_table(pa: u64) -> Option<&'static [u8]> {
    if pa == 0 {
        return None;
    }
    // SAFETY: read the 36-byte header first to obtain the table length.
    let hdr_bytes = unsafe { core::slice::from_raw_parts(pa as *const u8, acpi::SDT_HEADER_LEN) };
    let hdr = acpi::parse_sdt_header(hdr_bytes)?;
    let len = hdr.length as usize;
    if len > 4 * 1024 * 1024 {
        return None;
    }
    // SAFETY: firmware ACPI table spans `len` bytes in identity-mapped memory.
    Some(unsafe { core::slice::from_raw_parts(pa as *const u8, len) })
}

/// Walk `RSDP -> XSDT/RSDT -> FADT + MCFG + DSDT` in identity-mapped RAM.
///
/// # Safety
/// Must be called post-`ExitBootServices` with firmware ACPI tables intact.
unsafe fn discover_acpi(uart: &mut bareswap_hv::com::Uart, rsdp_pa: Option<u64>) -> AcpiPlatform {
    let mut platform = AcpiPlatform {
        pm1a_cnt_port: QEMU_Q35_PM1A_CNT_PORT,
        pm1b_cnt_port: None,
        reset_reg_port: None,
        pm_tmr_port: None,
        pm_tmr_32bit: false,
        s3_slp_typ: QEMU_S3_SLP_TYP,
        mcfg: None,
        ivrs: None,
    };

    let Some(rsdp_addr) = rsdp_pa.filter(|&a| a != 0) else {
        let _ = writeln!(uart, "[HV] ACPI: RSDP not found, using Q35 defaults");
        return platform;
    };

    // SAFETY: RSDP pointer came from the UEFI configuration table.
    let rsdp_slice = unsafe { core::slice::from_raw_parts(rsdp_addr as *const u8, 36) };
    let Some(rsdp) = acpi::parse_rsdp(rsdp_slice) else {
        let _ = writeln!(uart, "[HV] ACPI: invalid RSDP at 0x{rsdp_addr:x}");
        return platform;
    };

    let mut fadt_info: Option<FadtInfo> = None;
    let mut handle_entry = |table_pa: u64| {
        // SAFETY: table pointer came from validated XSDT/RSDT.
        let Some(table) = (unsafe { slice_acpi_table(table_pa) }) else {
            return;
        };
        if fadt_info.is_none()
            && let Some(f) = acpi::parse_fadt(table)
        {
            fadt_info = Some(f);
        } else if platform.mcfg.is_none()
            && let Some(m) = acpi::parse_mcfg_first(table)
        {
            platform.mcfg = Some(m);
        } else if platform.ivrs.is_none()
            && let Ok(ivrs) = iommu::parse_ivrs(table)
        {
            platform.ivrs = Some(ivrs);
        }
    };

    if let Some(xsdt_pa) = rsdp.xsdt_pa {
        // SAFETY: XSDT address came from validated ACPI 2.0+ RSDP.
        if let Some(xsdt) = unsafe { slice_acpi_table(xsdt_pa) } {
            for addr in acpi::xsdt_table_addrs(xsdt) {
                handle_entry(addr);
            }
        }
    } else if rsdp.rsdt_pa != 0 {
        // SAFETY: RSDT address came from validated ACPI 1.0 RSDP.
        if let Some(rsdt) = unsafe { slice_acpi_table(u64::from(rsdp.rsdt_pa)) } {
            for addr in acpi::rsdt_table_addrs(rsdt) {
                handle_entry(addr);
            }
        }
    }

    if let Some(fadt) = fadt_info {
        platform.pm1a_cnt_port = fadt.pm1a_cnt_port;
        platform.pm1b_cnt_port = fadt.pm1b_cnt_port;
        platform.reset_reg_port = fadt.reset_reg_port;
        platform.pm_tmr_port = fadt.pm_tmr_port;
        platform.pm_tmr_32bit = fadt.pm_tmr_32bit;
        // SAFETY: DSDT address came from validated FADT.
        if let Some(dsdt) = unsafe { slice_acpi_table(fadt.dsdt_pa) }
            && let Some(s3) = acpi::parse_dsdt_s3_slp_typ(dsdt)
        {
            platform.s3_slp_typ = s3;
        } else {
            let _ = writeln!(uart, "[HV] ACPI: \\_S3 not found in DSDT, defaulting to 1");
        }
    }

    let _ = writeln!(
        uart,
        "[HV] ACPI: RSDP=0x{rsdp_addr:x} PM1a=0x{:x} PM_TMR=0x{:x} ({}-bit) S3_SLP_TYP={} MCFG=0x{:x} IVRS={}",
        platform.pm1a_cnt_port,
        platform.pm_tmr_port.unwrap_or(0),
        if platform.pm_tmr_32bit { 32 } else { 24 },
        platform.s3_slp_typ,
        platform.mcfg.map_or(0, |m| m.base_address),
        platform.ivrs.map_or(0, |i| i.count),
    );
    if let Some(ivrs) = platform.ivrs {
        for (idx, unit) in ivrs.units().iter().enumerate() {
            let _ = writeln!(
                uart,
                "[HV] ACPI IVRS: IOMMU[{idx}] mmio=0x{:x} seg={} dev=0x{:04x} type=0x{:02x}",
                unit.mmio_base, unit.pci_segment, unit.device_id, unit.ivhd_type
            );
        }
    }
    platform
}

#[entry]
fn main() -> Status {
    // SAFETY: UEFI applications run in ring 0; COM1 is the standard ISA UART
    // port and is safe to initialize for polled TX in QEMU prototypes.
    // Stage 4 re-checks port availability via ACPI/ECAM first.
    let mut uart = unsafe { bareswap_hv::com::Uart::new(bareswap_hv::com::COM1) };
    uart.init();
    uart.write_str("[COM1] 16550 UART initialized (115200 8N1)\r\n");

    let mut boot_log = BootLogBuffer::new();
    let _ = writeln!(boot_log, "=== BareSwap UEFI boot log ===");
    let _ = writeln!(boot_log, "hv_version={}", bareswap_hv::HV_VERSION);

    // 1) Banner (UEFI stdout; OVMF mirrors ConOut to COM1 automatically).
    log_line("");
    log_line("=== BareSwap UEFI stage-1 prototype ===");
    log_line(&alloc::format!("hv version: {}", bareswap_hv::HV_VERSION));

    // 2) SVM + NPT + SMP capability probe (CPUID only; safe on any x86_64 CPU).
    let svm_caps = svm::svm_supported();
    let logical_cpus = svm::detect_logical_cpus();
    let _ = writeln!(
        boot_log,
        "cpu svm={} npt={} nrips={} logical_cpus={}",
        svm_caps.svm, svm_caps.npt, svm_caps.nrips, logical_cpus
    );
    log_line(&alloc::format!(
        "cpu svm={} npt={} nrips={} logical_cpus={}",
        svm_caps.svm,
        svm_caps.npt,
        svm_caps.nrips,
        logical_cpus
    ));
    log_line("");

    // 2.5) Optional ESP config.json overrides + Anti-brick Boot Guard.
    let esp_cfg = load_esp_config_overrides();
    let esp_logging_enabled = esp_cfg.esp_boot_logging.unwrap_or(true);
    // BOOT-02: an installed BareSwap only runs the real-OS path or an explicitly
    // requested demo. Otherwise boot the original OS (or hand control back to
    // firmware BootOrder) before touching the Boot Guard fail counter, instead of
    // parking the machine in a self-test.
    if !esp_cfg.chainload_under_hv && !esp_cfg.demo_mode {
        log_line("[GUARD] neither chainload_under_hv nor demo_mode set -> booting original OS");
        let _ = writeln!(boot_log, "mode=none -> fallback");
        if let Some(loaded_path) = chainload_fallback_os(esp_cfg.fallback_efi_path(), &mut boot_log)
        {
            let _ = writeln!(boot_log, "chainloaded={loaded_path}");
        }
        if esp_logging_enabled {
            write_esp_boot_log(boot_log.as_bytes());
        }
        return Status::ABORTED;
    }
    let safe_key = poll_safe_key();
    let guard_decision = evaluate_nvram_boot_guard(safe_key, esp_cfg.boot_guard_max_failures);
    let _ = writeln!(
        boot_log,
        "boot_guard={guard_decision:?} cfg_watchdog_s={:?} cfg_max_fail={:?}",
        esp_cfg.watchdog_timeout_secs, esp_cfg.boot_guard_max_failures
    );
    match guard_decision {
        BootDecision::LaunchHv => {}
        BootDecision::BypassSafeKey
        | BootDecision::BypassOnceFlag
        | BootDecision::BypassFailLimit { .. } => {
            log_line(&alloc::format!(
                "[GUARD] {guard_decision:?} -> bypassing hypervisor, attempting fallback chainload"
            ));
            let target = esp_cfg.fallback_efi_path();
            if let Some(loaded_path) = chainload_fallback_os(target, &mut boot_log) {
                let _ = writeln!(boot_log, "chainloaded={loaded_path}");
            }
            if esp_logging_enabled {
                write_esp_boot_log(boot_log.as_bytes());
            }
            // BOOT-02: return error status so firmware continues walking BootOrder.
            return Status::ABORTED;
        }
    }

    // 3) BootOrder dump.
    let mut order_ids = [0u16; bootvars::MAX_BOOT_ENTRIES];
    let order_count = dump_boot_order(&mut order_ids);

    // 4) Boot#### details.
    for id in &order_ids[..order_count] {
        dump_boot_option(*id);
    }

    // 5) Read-only ESP bootloader scan (stage 3 discovery; zero writes).
    scan_esp();
    // BOOT-08: a kernel on the ESP runs only with an explicit `linux_demo` opt-in,
    // and never under Secure Boot (BareSwap cannot verify its signature).
    let linux_kernel = if !esp_cfg.demo_mode || !esp_cfg.linux_demo {
        None
    } else if secure_boot_enabled() {
        log_err(
            "[ESP] BLOCKED (BOOT-08): Secure Boot is on; refusing unsigned EFI\\BARESWAP\\VMLINUZ",
        );
        None
    } else {
        load_esp_linux_kernel()
    };
    let linux_initrd = if linux_kernel.is_some() {
        load_esp_optional_blob(r"EFI\BARESWAP\INITRD", MAX_LINUX_KERNEL_BYTES)
    } else {
        None
    };

    // 6) Stage 2 gate: leave the normal boot chain untouched if SVM+NPT absent (BOOT-02).
    if !svm_caps.svm || !svm_caps.npt {
        log_line("[HV] SVM+NPT unavailable; returning UNSUPPORTED to firmware");
        return Status::UNSUPPORTED;
    }

    let rsdp_pa = find_rsdp_pa();
    let gop_fb = capture_gop_fb();

    // Query UEFI MP Services for SMP CPU count (Stage 4 per-CPU SVM pages).
    let (smp_cpus, smp_total_cpus) = match uefi::boot::get_handle_for_protocol::<MpServices>()
        .and_then(uefi::boot::open_protocol_exclusive::<MpServices>)
        .and_then(|mp| mp.get_number_of_processors())
    {
        Ok(counts) => {
            let enabled = counts.enabled.clamp(1, MAX_SMP_CPUS);
            log_line(&alloc::format!(
                "[HV] MP Services: {}/{} CPUs enabled -> allocating {} per-CPU SVM pages",
                counts.enabled,
                counts.total,
                enabled * PAGES_PER_CPU
            ));
            (enabled, counts.total.max(enabled))
        }
        Err(_) => {
            let n = (logical_cpus as usize).clamp(1, MAX_SMP_CPUS);
            (n, n)
        }
    };

    // Pre-allocate 4 KiB-aligned backing pages before ExitBootServices using
    // RESERVED_MEMORY_TYPE so real guest OSes never reclaim HV RAM (HV-01).
    const HV_STACK_PAGES: usize = 16; // 64 KiB dedicated hypervisor host stack
    // Dedicated host GDT/TSS64/IDT (`HostDescriptorTables` = 8 KiB) + 4 KiB IST1 stack
    // + 2x 4 KiB dedicated shadow LAPIC pages (HV-01, NEW-08)
    // + 6x 4 KiB dedicated host CR3 page tables (HV-01)
    // + AMD-Vi full 2 MiB Device Table (512 pages = 65,536 DeviceIDs) +
    //   private CmdBuf + EvtLog + Completion Flag pages per IOMMU unit (HV-05 / NEW-15).
    const HOST_CR3_PAGES: usize = 6;
    const IOMMU_BUF_PAGES: usize = iommu::IOMMU_BACKING_PAGES;
    let host_tables_pages =
        core::mem::size_of::<HostDescriptorTables>().div_ceil(PAGE_SIZE as usize);
    let host_env_total_pages = host_tables_pages + 1;
    let svm_pages_total = smp_cpus * PAGES_PER_CPU;
    let (
        Ok(per_cpu_ptr),
        Ok(iopm_ptr),
        Ok(msrpm_ptr),
        Ok(npt_ptr),
        Ok(hv_stack_ptr),
        Ok(host_env_ptr),
        Ok(lapic_ptr),
        Ok(host_cr3_ptr),
        Ok(iommu_buf_ptr),
    ) = (
        uefi::boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::RESERVED,
            svm_pages_total,
        ),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, 3),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, 2),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, NPT_POOL_PAGES),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, HV_STACK_PAGES),
        uefi::boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::RESERVED,
            host_env_total_pages,
        ),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, 2),
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, HOST_CR3_PAGES),
        uefi::boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::RESERVED,
            IOMMU_BUF_PAGES,
        ),
    )
    else {
        log_err("[HV] failed to allocate SVM/NPT/IOPM/MSRPM/stack/GDT-IDT/CR3/IOMMU backing pages");
        return Status::OUT_OF_RESOURCES;
    };

    // Capture our own UEFI image base/size so HV code/statics are protected in NPT (HV-01/HV-02).
    let (hv_image_base_pa, hv_image_bytes) =
        uefi::boot::open_protocol_exclusive::<LoadedImage>(uefi::boot::image_handle())
            .map(|img| {
                let (ptr, size) = img.info();
                (ptr as u64, size.next_multiple_of(PAGE_SIZE))
            })
            .unwrap_or((0, 0));

    // SAFETY: each pointer owns its freshly allocated contiguous 4 KiB pages.
    unsafe {
        core::ptr::write_bytes(
            per_cpu_ptr.as_ptr(),
            0,
            svm_pages_total * (PAGE_SIZE as usize),
        );
        core::ptr::write_bytes(iopm_ptr.as_ptr(), 0, 3 * PAGE_SIZE as usize);
        core::ptr::write_bytes(msrpm_ptr.as_ptr(), 0, 2 * PAGE_SIZE as usize);
        core::ptr::write_bytes(npt_ptr.as_ptr(), 0, NPT_POOL_PAGES * PAGE_SIZE as usize);
        core::ptr::write_bytes(
            host_env_ptr.as_ptr(),
            0,
            host_env_total_pages * PAGE_SIZE as usize,
        );
        core::ptr::write_bytes(lapic_ptr.as_ptr(), 0, 2 * PAGE_SIZE as usize);
        core::ptr::write_bytes(
            host_cr3_ptr.as_ptr(),
            0,
            HOST_CR3_PAGES * PAGE_SIZE as usize,
        );
        core::ptr::write_bytes(
            iommu_buf_ptr.as_ptr(),
            0,
            IOMMU_BUF_PAGES * PAGE_SIZE as usize,
        );
    }

    let mut per_cpu = [PerCpuPages::default(); MAX_SMP_CPUS];
    if svm::partition_per_cpu_pages(per_cpu_ptr.as_ptr() as u64, smp_cpus, &mut per_cpu).is_none() {
        log_err("[HV] failed to partition per-CPU SVM pages");
        return Status::OUT_OF_RESOURCES;
    }
    let bsp = per_cpu[0];

    // Stage 4 SMP AP bring-up: enable AMD-V SVM (`EFER.SVME` + dedicated
    // `MSR_VM_HSAVE_PA`) on every Application Processor via UEFI MP Services.
    let aps_enabled = bring_up_ap_svm(&per_cpu[..smp_cpus]);
    if smp_cpus > 1 {
        let msg = alloc::format!(
            "[HV] SMP AP bring-up: {aps_enabled}/{} APs enabled AMD-V SVM (total {}/{} CPUs ready)",
            smp_cpus - 1,
            aps_enabled + 1,
            smp_cpus
        );
        log_line(&msg);
        let _ = writeln!(
            boot_log,
            "smp_aps_svm_enabled={aps_enabled}/{}",
            smp_cpus - 1
        );
    }

    let pages = BackingPages {
        rsdp_pa,
        gop_fb,
        hsave_pa: bsp.hsave_pa,
        host_vmcb_pa: bsp.host_vmcb_pa,
        vmcb1_pa: bsp.vmcb1_pa,
        vmcb2_pa: bsp.vmcb2_pa,
        per_cpu_base_pa: per_cpu_ptr.as_ptr() as u64,
        per_cpu_bytes: (svm_pages_total as u64) * PAGE_SIZE,
        iopm_pa: iopm_ptr.as_ptr() as u64,
        msrpm_pa: msrpm_ptr.as_ptr() as u64,
        npt_pool_pa: npt_ptr.as_ptr() as u64,
        hv_stack_top_pa: hv_stack_ptr.as_ptr() as u64 + (HV_STACK_PAGES as u64 * PAGE_SIZE),
        hv_stack_base_pa: hv_stack_ptr.as_ptr() as u64,
        hv_stack_bytes: (HV_STACK_PAGES as u64) * PAGE_SIZE,
        host_tables_pa: host_env_ptr.as_ptr() as u64,
        host_tables_bytes: (host_env_total_pages as u64) * PAGE_SIZE,
        ist1_stack_top_pa: host_env_ptr.as_ptr() as u64 + (host_env_total_pages as u64) * PAGE_SIZE,
        hv_image_base_pa,
        hv_image_bytes,
        shadow_lapic1_pa: lapic_ptr.as_ptr() as u64,
        shadow_lapic2_pa: lapic_ptr.as_ptr() as u64 + PAGE_SIZE,
        host_cr3_pa: host_cr3_ptr.as_ptr() as u64,
        iommu_buf_pa: iommu_buf_ptr.as_ptr() as u64,
        smp_cpus,
        smp_aps_ready: aps_enabled,
        watchdog_timeout_ms: u64::from(esp_cfg.watchdog_timeout_secs.unwrap_or(15).clamp(5, 60))
            * 1000,
        slot_devices: esp_cfg.slot_devices,
        devices_invalid: esp_cfg.devices_invalid,
        linux_kernel,
        linux_initrd,
    };

    let _ = writeln!(
        boot_log,
        "linux_kernel={} linux_initrd={} smp_cpus={}",
        linux_kernel.is_some(),
        linux_initrd.is_some(),
        smp_cpus
    );
    if esp_logging_enabled {
        write_esp_boot_log(boot_log.as_bytes());
    }

    // Optional real-OS Blue-Pill chainload mode (enabled via `\EFI\BARESWAP\config.json`
    // `"chainload_under_hv": true` + `"efi_path"`): hooks `ExitBootServices` and
    // transitions the unmodified UEFI OS loader into AMD-V Slot 1 on the fly.
    if esp_cfg.chainload_under_hv
        && let Some(target_efi) = esp_cfg.fallback_efi_path()
    {
        // HV-04: refuse real-OS Blue-Pill mode on multi-CPU systems (checking
        // `counts.total`, not only `enabled`, because an OS can wake disabled APs).
        if smp_total_cpus > 1 {
            log_err(
                "[HV] BLOCKED (HV-04): chainload_under_hv requires 1 CPU until AP guest transition is implemented",
            );
            let _ = writeln!(boot_log, "bluepill_blocked=smp_total_cpus_{smp_total_cpus}");
            if esp_logging_enabled {
                write_esp_boot_log(boot_log.as_bytes());
            }
            return Status::UNSUPPORTED;
        }
        // HV-01: without the image range the OS would not see the resident HV as
        // reserved memory and would overwrite it.
        if pages.hv_image_bytes == 0 {
            log_err("[HV] BLOCKED (HV-01): HV image range unknown; refusing chainload_under_hv");
            return Status::UNSUPPORTED;
        }
        // HV-09 & NEW-13: configure REAL-OS MSRPM before Blue-Pill handoff (intercepts
        // SVM/EFER/SYSCFG/TOP_MEM/TSC-write while passing through architectural Windows/Linux MSRs).
        // SAFETY: `msrpm_pa` owns 2 contiguous 4 KiB pages; `iopm_pa` owns 3 pages.
        if unsafe { svm::enable_svm(bsp.hsave_pa) }.is_ok() {
            let iopm = unsafe { &mut *(pages.iopm_pa as *mut Iopm) };
            iopm.zero();
            let msrpm = unsafe { &mut *(pages.msrpm_pa as *mut Msrpm) };
            msrpm.allow_real_os_msrs();

            if install_exit_boot_services_hook(&pages) {
                log_line(&alloc::format!(
                    "[HV] ExitBootServices Blue-Pill hook armed -> chainloading {target_efi}"
                ));
                let _ = writeln!(boot_log, "bluepill_chainload={target_efi}");
                if esp_logging_enabled {
                    write_esp_boot_log(boot_log.as_bytes());
                }
                let ok = chainload_fallback_os(Some(target_efi), &mut boot_log).is_some();
                // BOOT-01: always restore BootServices.ExitBootServices before returning!
                uninstall_exit_boot_services_hook();
                return if ok {
                    Status::SUCCESS
                } else {
                    Status::LOAD_ERROR
                };
            }
        }
        return Status::LOAD_ERROR;
    }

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

/// Lay out one slot's private 4 GiB guest page tables, code page, scratch
/// page, and 4 KiB [`SharedPage`] mailbox.
///
/// Patches any `mov eax, 0x2400` (`B8 00 24 00 00`) sleep immediate to match
/// the platform's discovered `s3_slp_typ`.
///
/// Returns `(guest_cr3, guest_rip, guest_rsp, scratch_pa, shared_pa)`.
///
/// # Safety
/// Caller guarantees `[slot_base, slot_base + 0xA000)` is valid, owned RAM.
unsafe fn setup_slot_memory(
    slot_base: u64,
    code: &[u8],
    s3_slp_typ: u8,
) -> (u64, u64, u64, u64, u64) {
    let pt_ptr = slot_base as *mut [PageTable; 6];
    // SAFETY: slot_base is 4 KiB-aligned and exclusively owned by this slot.
    let pt_tables = unsafe { &mut *pt_ptr };
    let guest_cr3 = build_guest_identity_pt_4gib(pt_tables, slot_base);

    let code_pa = slot_base + 0x6000;
    let scratch_pa = slot_base + 0x7000;
    let shared_pa = slot_base + 0x8000;
    let stack_top_pa = slot_base + 0xA000;
    let sleep_val = pm1_cnt::encode_sleep(s3_slp_typ).to_le_bytes();

    // SAFETY: code, scratch, and shared pages lie inside the slot's 64 MiB extent.
    unsafe {
        let code_slice = core::slice::from_raw_parts_mut(code_pa as *mut u8, PAGE_SIZE as usize);
        code_slice.fill(0);
        code_slice[..code.len()].copy_from_slice(code);
        // Patch `mov eax, 0x2400` sleep encodings if firmware uses a different S3 SLP_TYP.
        for i in 0..code.len().saturating_sub(4) {
            if code_slice[i..i + 5] == [0xB8, 0x00, 0x24, 0x00, 0x00] {
                code_slice[i + 1] = sleep_val[0];
                code_slice[i + 2] = sleep_val[1];
            }
        }
        core::ptr::write_bytes(scratch_pa as *mut u8, 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(shared_pa as *mut u8, 0, PAGE_SIZE as usize);
        let shared = &mut *(shared_pa as *mut SharedPage);
        shared.header = SharedHeader::new();
        shared.request = HvRequest::new();
        shared.response = HvResponse::new();
    }

    (guest_cr3, code_pa, stack_top_pa, scratch_pa, shared_pa)
}

/// Read current monotonic ms from the hardware ACPI PM Timer if available.
fn sample_clock(
    pm_tmr_port: Option<u16>,
    clock: &mut Option<PmTimerClock>,
    fallback_ms: u64,
) -> u64 {
    if let (Some(port), Some(clk)) = (pm_tmr_port, clock.as_mut()) {
        // SAFETY: port came from validated FADT `PM_TMR_BLK`.
        let raw = unsafe { acpi::read_pm_timer(port) };
        clk.advance(raw)
    } else {
        fallback_ms
    }
}

/// Post-`ExitBootServices` entry (zero heap allocations, COM1 logging only).
fn stage2_main(uart: &mut bareswap_hv::com::Uart, mmap: &MemoryMapOwned, pages: &BackingPages) {
    let _ = writeln!(uart, "[HV] post-ExitBootServices active on COM1");
    draw_status_bar(pages.gop_fb, 0x003B_82F6, 1); // Blue: post-ExitBootServices

    // HV-01: build and load dedicated RESERVED host CR3 (1 GiB 0..512 GiB or 2 MiB 0..4 GiB),
    // then switch onto dedicated RESERVED host GDT/TSS64/IDT with IST1 + non-resetting
    // watchdog vector `WATCHDOG_IRQ_VECTOR` (HV-11).
    // SAFETY: `host_cr3_pa` and `host_tables_pa` own pinned RESERVED memory; ring 0, IF=0.
    let active_host_cr3 = unsafe {
        let cr3_pa = if svm::cpu_supports_1gib_pages() {
            let pml4 = &mut *(pages.host_cr3_pa as *mut PageTable);
            let pdpt = &mut *((pages.host_cr3_pa + PAGE_SIZE) as *mut PageTable);
            let cr3 = build_host_identity_cr3_1gib(
                pml4,
                pdpt,
                pages.host_cr3_pa,
                pages.host_cr3_pa + PAGE_SIZE,
            );
            // HV-01: map high Resizable BAR GOP framebuffer (>512 GiB) if present.
            if let Some(fb) = pages.gop_fb {
                let high_pdpt_pa = pages.host_cr3_pa + 2 * PAGE_SIZE;
                let high_pdpt = &mut *(high_pdpt_pa as *mut PageTable);
                map_host_cr3_high_1gib(pml4, high_pdpt, high_pdpt_pa, fb.base);
            }
            cr3
        } else {
            let tables = &mut *(pages.host_cr3_pa as *mut [PageTable; 6]);
            build_host_identity_cr3_2mib(tables, pages.host_cr3_pa)
        };
        host_env::load_host_cr3(cr3_pa);
        let host_tables = &mut *(pages.host_tables_pa as *mut HostDescriptorTables);
        host_tables.init(pages.ist1_stack_top_pa, host_env::host_default_isr_addr());
        // NEW-14 / HV-11: vector 2 (NMI) on IST1 consumes periodic LAPIC NMI watchdog ticks.
        host_tables.set_idt_gate(2, host_env::host_watchdog_isr_addr(), 1, false);
        host_tables.set_idt_gate(
            host_env::WATCHDOG_IRQ_VECTOR,
            host_env::host_watchdog_isr_addr(),
            0,
            false,
        );
        host_tables.load();
        cr3_pa
    };
    let _ = writeln!(
        uart,
        "[HV] host CR3=0x{active_host_cr3:x} + GDT/TSS64/IDT loaded (base=0x{:x}, ist1=0x{:x}, img=0x{:x}+{}KiB)",
        pages.host_tables_pa,
        pages.ist1_stack_top_pa,
        pages.hv_image_base_pa,
        pages.hv_image_bytes / 1024
    );

    // 0) Real ACPI table discovery (RSDP -> XSDT/RSDT -> FADT/DSDT/MCFG).
    // SAFETY: called post-ExitBootServices with identity-mapped ACPI tables.
    let acpi_plat = unsafe { discover_acpi(uart, pages.rsdp_pa) };

    let mut pm_clock = acpi_plat.pm_tmr_port.map(|port| {
        // SAFETY: `port` came from validated FADT `PM_TMR_BLK`.
        let initial = unsafe { acpi::read_pm_timer(port) };
        PmTimerClock::new(initial, acpi_plat.pm_tmr_32bit)
    });

    // 1) Convert & normalize EFI memory map.
    let mut raw = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; MAX_NORMALIZED_REGIONS];
    let mut raw_count = 0usize;
    // HV-02: every firmware-described memory range (all types except MMIO),
    // used as the LINUX-mode #NPF allow-list.
    let mut memory_like = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; MAX_NORMALIZED_REGIONS];
    let mut memory_like_count = 0usize;
    let mut memory_like_truncated = false;
    for desc in mmap.entries() {
        if !bareswap_hv::e820::is_efi_mmio_type(desc.ty.0) {
            if memory_like_count < memory_like.len() {
                memory_like[memory_like_count] = Region {
                    start: desc.phys_start,
                    end: desc
                        .phys_start
                        .saturating_add(desc.page_count.saturating_mul(PAGE_SIZE)),
                    kind: RegionType::from_efi(desc.ty.0),
                };
                memory_like_count += 1;
            } else {
                memory_like_truncated = true;
            }
        }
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

    // 2) Filter usable RAM below 4 GiB so the 4 GiB guest identity page tables
    //    and 32-bit Linux boot_params pointers work on bare-metal systems with
    //    >= 16 GiB RAM.
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    let mut usable_low4g = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; MAX_NORMALIZED_REGIONS];
    let mut low4g_count = 0usize;
    for r in &usable[..usable_count] {
        if r.start < FOUR_GIB {
            let end = r.end.min(FOUR_GIB);
            if end > r.start {
                usable_low4g[low4g_count] = Region {
                    start: r.start,
                    end,
                    kind: r.kind,
                };
                low4g_count += 1;
            }
        }
    }
    let low4g_bytes: u64 = usable_low4g[..low4g_count].iter().map(Region::size).sum();

    if let Some(kern) = pages.linux_kernel {
        if memory_like_truncated {
            // HV-02: an incomplete allow-list could expose unlisted memory.
            let _ = writeln!(
                uart,
                "[HV] ERROR (HV-02): memory map too large for NPF allow-list"
            );
            return;
        }
        run_two_linux_demo(
            uart,
            &acpi_plat,
            &usable_low4g[..low4g_count],
            low4g_bytes,
            &memory_like[..memory_like_count],
            pages,
            kern,
        );
        return;
    }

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
    let Ok(slots) = allocate_slots(&usable_low4g[..low4g_count], &quotas) else {
        let _ = writeln!(uart, "[HV] ERROR: slot allocation failed");
        draw_status_bar(pages.gop_fb, 0x00EF_4444, 2); // Red: slot alloc error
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
    if slot1.base + slot1.size > (4u64 * 1024 * 1024 * 1024)
        || slot2.base + slot2.size > (4u64 * 1024 * 1024 * 1024)
    {
        let _ = writeln!(uart, "[HV] ERROR: slot exceeds 4 GiB guest identity PT");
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

    // 4) Configure shared IOPM (PM1a + optional PM1b_CNT_BLK, HV-19) and MSRPM.
    // SAFETY: `iopm_pa` owns 3 contiguous zeroed 4 KiB pages.
    let iopm = unsafe { &mut *(pages.iopm_pa as *mut Iopm) };
    iopm.zero();
    iopm.set_port(acpi_plat.pm1a_cnt_port);
    iopm.set_port(acpi_plat.pm1a_cnt_port.saturating_add(1));
    if let Some(pm1b) = acpi_plat.pm1b_cnt_port {
        iopm.set_port(pm1b);
        iopm.set_port(pm1b.saturating_add(1));
    }

    // SAFETY: `msrpm_pa` owns 2 contiguous zeroed 4 KiB pages (HV-09 default-deny).
    let msrpm = unsafe { &mut *(pages.msrpm_pa as *mut Msrpm) };
    msrpm.allow_safe_guest_msrs();

    // 5) Enable SVM and set up private guest memory + VMCBs.
    // SAFETY: `hsave_pa` is a dedicated zeroed 4 KiB page; ring 0, IF=0.
    if let Err(err) = unsafe { svm::enable_svm(pages.hsave_pa) } {
        let _ = writeln!(uart, "[HV] ERROR: enable_svm failed: {err:?}");
        draw_status_bar(pages.gop_fb, 0x00EF_4444, 4); // Red: enable_svm error
        return;
    }
    // HV-13: enable CR4.OSXSAVE on host so XSAVE64/XRSTOR64 isolates full AVX/AVX-512 state.
    let osxsave_ok = unsafe { svm::enable_host_osxsave() };
    let _ = writeln!(
        uart,
        "[HV] SVM enabled (HSAVE=0x{:x}, osxsave={osxsave_ok})",
        pages.hsave_pa
    );
    draw_status_bar(pages.gop_fb, 0x00EA_B308, 4); // Yellow: SVM enabled, starting VMRUN

    // SAFETY: both slot extents are owned 64 MiB RAM regions.
    let (cr3_1, rip_1, rsp_1, scratch_1, shared_1_pa) =
        unsafe { setup_slot_memory(slot1_base, &SLOT1_MAILBOX_CODE, acpi_plat.s3_slp_typ) };
    let (cr3_2, rip_2, rsp_2, _scratch_2, shared_2_pa) =
        unsafe { setup_slot_memory(slot2_base, &SLOT2_MAILBOX_CODE, acpi_plat.s3_slp_typ) };

    // SAFETY: `shared_1_pa` and `shared_2_pa` own distinct 4 KiB-aligned SharedPages.
    let shared1 = unsafe { &mut *(shared_1_pa as *mut SharedPage) };
    let shared2 = unsafe { &mut *(shared_2_pa as *mut SharedPage) };

    // Configure PCIe ECAM GPU filter for Slot 2 (HV-07 & NEW-09: honor ESP config.json
    // gpu_pcie consistently across both the filter table and the DEMO test address).
    let ecam_base = acpi_plat.mcfg.map_or(0xE000_0000, |m| m.base_address);
    let mut slot2_pcie_filter = PcieFilter::new();
    if pages.devices_invalid {
        let _ = writeln!(
            uart,
            "[HV] ERROR (NEW-09): invalid gpu_pcie/nvme_pcie in config.json"
        );
        return;
    }
    let (denied2, denied2_n) = pages.denied_devices(2);
    let mut hidden_bdf = Bdf::new(1, 0, 0).unwrap();
    for (i, &(bus, dev)) in denied2[..denied2_n].iter().enumerate() {
        if !slot2_pcie_filter.hide_all_functions(bus, dev) {
            let _ = writeln!(uart, "[HV] ERROR (HV-07): device filter full");
            return;
        }
        if i == 0
            && let Some(b) = Bdf::new(bus, dev, 0)
        {
            hidden_bdf = b;
        }
    }
    let hidden_gpu_pa = ecam_base + hidden_bdf.ecam_offset(0);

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
    vmcb1.enable_msrpm(pages.msrpm_pa);
    vmcb1.enable_preemptive_intr_intercept();

    svm::init_long_mode_vmcb(vmcb2, &host, rip_2, rsp_2);
    vmcb2.set_guest_asid(2);
    vmcb2.set_cr3(cr3_2);
    vmcb2.enable_npt(npt2.phys);
    vmcb2.enable_iopm(pages.iopm_pa);
    vmcb2.enable_msrpm(pages.msrpm_pa);
    vmcb2.enable_preemptive_intr_intercept();

    // HV-04 & HV-11: track multi-core SMP coordinator + LAPIC preemptive tick count.
    let mut smp = SmpCoordinator::new(pages.smp_cpus);
    let _ = smp.mark_svm_enabled(0);
    for ap in 1..=pages.smp_aps_ready.min(pages.smp_cpus.saturating_sub(1)) {
        let _ = smp.mark_svm_enabled(ap);
    }
    let _ = smp.start_bsp(1, rip_1);
    let apic_tick = svm::compute_apic_timer_initial_count(100_000_000, 16, 50).unwrap_or(0);
    let _ = writeln!(
        uart,
        "[HV] SMP coordinator: cpus={} all_svm={} apic_wd_ticks={apic_tick}",
        smp.cpu_count(),
        smp.all_cpus_svm_enabled()
    );

    // Seed each guest VMCB's extended state (FS/GS/TR/LDTR/SYSCALL MSRs) and
    // per-slot extended CPU state (XSAVE/FXSAVE + XCR0 + DR0..DR3, HV-13).
    let mut ext1 = ExtendedCpuState::zeroed();
    let mut ext2 = ExtendedCpuState::zeroed();
    // SAFETY: ring 0, SVM enabled, valid VMCBs, SSE/OSFXSR active in UEFI long mode.
    unsafe {
        svm::vmsave(pages.vmcb1_pa);
        svm::vmsave(pages.vmcb2_pa);
        svm::save_extended_state(&mut ext1);
        svm::save_extended_state(&mut ext2);
    }

    let mut regs1 = GuestRegs {
        rdx: u64::from(acpi_plat.pm1a_cnt_port),
        r8: scratch_1,
        r10: shared_1_pa,
        ..GuestRegs::default()
    };
    let mut regs2 = GuestRegs {
        rdx: u64::from(acpi_plat.pm1a_cnt_port),
        r9: slot1_base, // forbidden foreign-slot address for NPT isolation proof
        r10: shared_2_pa,
        r11: hidden_gpu_pa, // hidden PCIe GPU 01:00.0 ECAM vendor/device register
        ..GuestRegs::default()
    };

    // 6) Run the two-slot scheduler loop with real hardware PM Timer watchdog
    //    and hypervisor-private authoritative mailbox state (HV-17).
    let mut active_slot = 1u32;
    let mut pending_swap_target: Option<u32> = None;
    let mut hv_mb1 = HvMailboxState::default();
    let mut hv_mb2 = HvMailboxState::default();
    let mut watchdog = Watchdog::new(DEMO_WATCHDOG_TIMEOUT_MS);
    let mut fallback_ms = 0u64;

    let mut cpuid_hv_leaf_ok = false;
    let mut msr_efer_hidden_ok = false;
    let mut npt_isolation_ok = false;
    let mut pcie_gpu_hidden_ok = false;
    let mut swap_1_to_2_ok = false;
    let mut swap_2_to_1_ok = false;
    let mut slot1_ram_preserved_ok = false;
    let mut watchdog_rollback_ok = false;

    for step in 0..32u32 {
        let (vmcb, vmcb_pa, regs, shared_page, shared_pa) = if active_slot == 1 {
            (
                &mut *vmcb1,
                pages.vmcb1_pa,
                &mut regs1,
                &mut *shared1,
                shared_1_pa,
            )
        } else {
            (
                &mut *vmcb2,
                pages.vmcb2_pa,
                &mut regs2,
                &mut *shared2,
                shared_2_pa,
            )
        };

        // SAFETY: ring 0, IF=0, SVM enabled, distinct valid guest/host VMCBs.
        unsafe { svm::vmrun_full(vmcb_pa, pages.host_vmcb_pa, regs) };

        let code = vmcb.exitcode();
        let rip = vmcb.rip();
        let nrip = vmcb.nrip();
        let rax = vmcb.rax();

        match code {
            exit_codes::INTR | exit_codes::NMI => {
                // NEW-14 / HV-11: preemptive LAPIC NMI watchdog exit (NMI is consumed
                // cleanly on host IDT vector 2 / IST1 via `iretq`; watchdog already ticked).
            }
            exit_codes::CPUID => {
                let leaf = rax as u32;
                let subleaf = regs.rcx as u32;
                let host_cpuid = svm::cpuid_count(leaf, subleaf);
                // HV-21: the SharedPage address is only disclosed to the guest kernel.
                let visible_shared = if vmcb.cpl() == 0 { shared_pa } else { 0 };
                let filtered =
                    svm::filter_cpuid(leaf, subleaf, host_cpuid, active_slot, visible_shared);
                vmcb.set_rax(u64::from(filtered.eax));
                regs.rbx = u64::from(filtered.ebx);
                regs.rcx = u64::from(filtered.ecx);
                regs.rdx = u64::from(filtered.edx);
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
                let _ = writeln!(
                    uart,
                    "[HV] step={step} slot {active_slot} CPUID leaf=0x{leaf:x} -> eax=0x{:x} ebx=0x{:x} ecx=0x{:x} edx=0x{:x}",
                    filtered.eax, filtered.ebx, filtered.ecx, filtered.edx
                );
            }
            exit_codes::MSR => {
                let is_write = vmcb.exitinfo1() != 0;
                let msr_id = regs.rcx as u32;
                let write_val = (regs.rdx << 32) | (rax & 0xFFFF_FFFF);
                let action = svm::emulate_msr(msr_id, is_write, write_val, vmcb.efer());
                match action {
                    MsrAction::ReturnValue(val) => {
                        vmcb.set_rax(val & 0xFFFF_FFFF);
                        regs.rdx = val >> 32;
                        let _ = writeln!(
                            uart,
                            "[HV] step={step} slot {active_slot} RDMSR 0x{msr_id:x} -> 0x{val:x} (SVME hidden)"
                        );
                    }
                    MsrAction::UpdateEfer(new_efer) => {
                        vmcb.set_efer(new_efer);
                    }
                    MsrAction::IgnoreWrite => {}
                    MsrAction::InjectGp => {
                        vmcb.inject_exception(13, Some(0));
                        continue;
                    }
                    MsrAction::Passthrough => {
                        let _ = writeln!(
                            uart,
                            "[HV] ERROR: unexpected MSR exit slot={active_slot} msr=0x{msr_id:x} write={is_write}"
                        );
                        return;
                    }
                }
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            exit_codes::VMMCALL => {
                // HV-16: reject unprivileged ring-3 VMMCALL in DEMO mode.
                if vmcb.cpl() != 0 {
                    vmcb.inject_exception(6, None);
                    continue;
                }
                let next_rip = if nrip != 0 { nrip } else { rip + 3 };
                vmcb.set_rip(next_rip);
                fallback_ms += 100;
                let now_ms = sample_clock(acpi_plat.pm_tmr_port, &mut pm_clock, fallback_ms);
                let req_hc = shared_page.request.hypercall;
                let req_seq = shared_page.request.seq;
                let hv_mb = if active_slot == 1 {
                    &mut hv_mb1
                } else {
                    &mut hv_mb2
                };
                let action = mailbox::dispatch_hypercall_isolated(
                    shared_page,
                    hv_mb,
                    active_slot,
                    now_ms,
                    &mut watchdog,
                );
                let resp = shared_page.response;
                if !resp.is_valid() || resp.seq != req_seq || resp.status != HvStatus::Ok as u32 {
                    // HV-20: log error response and continue instead of halting the hypervisor.
                    let _ = writeln!(
                        uart,
                        "[HV] WARN: mailbox dispatch returned status={} slot={active_slot} hc={req_hc} seq={req_seq}",
                        resp.status
                    );
                    continue;
                }
                match action {
                    MailboxAction::SwapArmed { target_slot } => {
                        pending_swap_target = Some(target_slot);
                        if active_slot == 1 && regs.r12 == u64::from(HV_VENDOR_EBX) {
                            cpuid_hv_leaf_ok = true;
                        }
                        if active_slot == 1
                            && (regs.r13 & msr::EFER_SVME) == 0
                            && (regs.r13 & 0x500) == 0x500
                        {
                            msr_efer_hidden_ok = true;
                        }
                        if active_slot == 2 && regs.rdi == 0xFFFF_FFFF {
                            pcie_gpu_hidden_ok = true;
                        }
                        let _ = writeln!(
                            uart,
                            "[HV] step={step} slot {active_slot} MAILBOX REQUEST_SWAP seq={req_seq} -> slot {target_slot} (rdi=0x{:x} r12=0x{:x} r13=0x{:x})",
                            regs.rdi, regs.r12, regs.r13
                        );
                    }
                    MailboxAction::None if req_hc == HYPERCALL_HEARTBEAT => {
                        if active_slot == 1 && regs.rcx as u32 == SLOT1_SENTINEL {
                            slot1_ram_preserved_ok = true;
                            let _ = writeln!(
                                uart,
                                "[HV] step={step} slot 1 MAILBOX HEARTBEAT seq={req_seq} t={now_ms}ms sentinel=0x{:x} (RAM preserved!)",
                                regs.rcx as u32
                            );
                        } else {
                            let _ = writeln!(
                                uart,
                                "[HV] step={step} slot {active_slot} MAILBOX HEARTBEAT seq={req_seq} t={now_ms}ms"
                            );
                        }
                    }
                    MailboxAction::None
                    | MailboxAction::RollbackRequested
                    | MailboxAction::LogSubmitted
                    | MailboxAction::ReadLogRequested => {
                        // HV-20: non-swap valid hypercalls never halt the hypervisor.
                        let _ = writeln!(
                            uart,
                            "[HV] step={step} slot {active_slot} MAILBOX hc={req_hc} seq={req_seq} -> {action:?}"
                        );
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
                    vmcb.set_rip(if nrip != 0 { nrip } else { rip + 3 });
                } else if active_slot == 2
                    && let EcamAction::SpoofRead(val) =
                        slot2_pcie_filter.decide_ecam_access(ecam_base, fault_pa, false)
                {
                    regs.rdi = u64::from(val);
                    let _ = writeln!(
                        uart,
                        "[HV] step={step} PCIe ECAM filter OK: hid GPU 01:00.0 at PA 0x{fault_pa:x} -> spoofed 0x{val:08x}"
                    );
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
                let action = if !io.is_read && io.port == acpi_plat.pm1a_cnt_port {
                    decide_pm_action(
                        rax as u16,
                        acpi_plat.s3_slp_typ,
                        pending_swap_target.is_some(),
                    )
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
                    // Clear outgoing slot's swap-requested latch in HV-private state (HV-17).
                    if active_slot == 1 {
                        hv_mb1.swap_requested = false;
                        hv_mb1.target_slot = SLOT_NONE;
                    } else {
                        hv_mb2.swap_requested = false;
                        hv_mb2.target_slot = SLOT_NONE;
                    }
                    shared_page.header.flags &= !shared_flags::SWAP_REQUESTED;
                    shared_page.header.target_slot = SLOT_NONE;

                    let prev = active_slot;
                    let now_ms = sample_clock(acpi_plat.pm_tmr_port, &mut pm_clock, fallback_ms);
                    watchdog.disarm();
                    if let Err(err) = watchdog.arm(target, prev, now_ms) {
                        let _ = writeln!(uart, "[HV] ERROR: watchdog.arm failed: {err:?}");
                        return;
                    }
                    if prev == 1 && target == 2 {
                        swap_1_to_2_ok = true;
                    } else if prev == 2 && target == 1 {
                        swap_2_to_1_ok = true;
                    }
                    // Swap per-slot extended CPU state (XSAVE/XCR0/DR0-3) + IBPB barrier (HV-13).
                    // SAFETY: ring 0, OSFXSR enabled, both states seeded via `save_extended_state`.
                    unsafe {
                        if prev == 1 && target == 2 {
                            svm::save_extended_state(&mut ext1);
                            svm::restore_extended_state(&ext2);
                        } else if prev == 2 && target == 1 {
                            svm::save_extended_state(&mut ext2);
                            svm::restore_extended_state(&ext1);
                        }
                        svm::issue_ibpb();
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
                        "[HV] step={step} fake S3 swap (PM1a 0x{:x}=0x{:x}): slot {prev} -> slot {target} at t={now_ms}ms",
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
                    // Wait on the real ACPI PM Timer (or bounded fallback ticks).
                    let mut polls = 0u64;
                    let expired = loop {
                        if acpi_plat.pm_tmr_port.is_none() {
                            fallback_ms += 500;
                        }
                        let now_ms =
                            sample_clock(acpi_plat.pm_tmr_port, &mut pm_clock, fallback_ms);
                        if let WatchdogEvent::Expired {
                            failed_slot,
                            rollback_to,
                        } = watchdog.tick(now_ms)
                        {
                            break Some((failed_slot, rollback_to, now_ms));
                        }
                        polls += 1;
                        if polls > (PM_TIMER_FREQ_HZ * 5) {
                            break None;
                        }
                        core::hint::spin_loop();
                    };
                    if let Some((failed_slot, rollback_to, now_ms)) = expired {
                        watchdog_rollback_ok = failed_slot == 2 && rollback_to == 1;
                        let _ = writeln!(
                            uart,
                            "[HV] step={step} WATCHDOG EXPIRED at real t={now_ms}ms (slot {failed_slot} hung) -> rolling back to slot {rollback_to}!"
                        );
                        // SAFETY: ring 0, OSFXSR enabled, both states seeded via `save_extended_state`.
                        unsafe {
                            svm::save_extended_state(&mut ext2);
                            svm::restore_extended_state(&ext1);
                            svm::issue_ibpb();
                        }
                        active_slot = rollback_to;
                        vmcb1.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                    } else {
                        let _ = writeln!(uart, "[HV] ERROR: PM Timer watchdog poll timed out");
                        return;
                    }
                } else if cpuid_hv_leaf_ok
                    && msr_efer_hidden_ok
                    && npt_isolation_ok
                    && pcie_gpu_hidden_ok
                    && swap_1_to_2_ok
                    && swap_2_to_1_ok
                    && slot1_ram_preserved_ok
                    && watchdog_rollback_ok
                {
                    let _ = writeln!(
                        uart,
                        "[HV] FULL DEMO OK (ACPI + CPUID + MSRPM/EFER + FPU + Mailbox + NPT + PCIe GPU Hide + Fake-S3 + PM Timer Rollback)!"
                    );
                    draw_status_bar(pages.gop_fb, 0x0022_C55E, 6); // Green: FULL DEMO OK!
                    run_bluepill_self_test(uart, pages);
                    return;
                } else {
                    let _ = writeln!(
                        uart,
                        "[HV] ERROR: incomplete milestones cpuid={cpuid_hv_leaf_ok} msr={msr_efer_hidden_ok} npt={npt_isolation_ok} gpu={pcie_gpu_hidden_ok} s12={swap_1_to_2_ok} s21={swap_2_to_1_ok} ram={slot1_ram_preserved_ok} wd={watchdog_rollback_ok}"
                    );
                    draw_status_bar(pages.gop_fb, 0x00EF_4444, 5); // Red: incomplete milestones
                    return;
                }
            }
            _ => {
                let _ = writeln!(
                    uart,
                    "[HV] ERROR: unexpected vmexit code=0x{code:x} slot={active_slot} rip=0x{rip:x} info1=0x{:x} info2=0x{:x} -> platform reset",
                    vmcb.exitinfo1(),
                    vmcb.exitinfo2()
                );
                // HV-12: controlled reset instead of an endless HLT.
                // SAFETY: ring 0, unrecoverable exit.
                unsafe { svm::platform_reset_cf9() };
            }
        }
    }

    let _ = writeln!(uart, "[HV] ERROR: exceeded scheduler loop budget");
}

/// `true` when the firmware reports `SecureBoot = 1` (BOOT-08). An unreadable
/// variable means the platform has no Secure Boot support.
fn secure_boot_enabled() -> bool {
    let mut buf = [0u8; 8];
    let mut name_buf = [0u16; 16];
    let Ok(name) = CStr16::from_str_with_buf("SecureBoot", &mut name_buf) else {
        return true; // fail closed
    };
    match uefi::runtime::get_variable(name, &EFI_GLOBAL, &mut buf) {
        Ok((data, _)) => data.first().copied() == Some(1),
        Err(_) => false,
    }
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

/// Recursively scan an ESP directory up to `remaining_depth` levels (read-only).
///
/// Depth 4 catches 3-level paths like `EFI\Microsoft\Boot\bootmgfw.efi` as
/// well as 2-level paths like `EFI\BOOT\BOOTX64.EFI` and `EFI\ubuntu\grubx64.efi`.
fn scan_esp_dir(dir: &mut Directory, prefix: &str, remaining_depth: u8) {
    if remaining_depth == 0 {
        return;
    }
    let mut entry_buf = [0u8; 512];
    while let Ok(Some(entry)) = dir.read_entry(&mut entry_buf) {
        let name = entry.file_name();
        let name_str = alloc::format!("{name}");
        if name_str == "." || name_str == ".." {
            continue;
        }
        let rel_path = alloc::format!("{prefix}\\{name_str}");
        if entry.is_directory() {
            if let Ok(handle) = dir.open(name, FileMode::Read, FileAttribute::empty())
                && let Some(mut sub_dir) = handle.into_directory()
            {
                scan_esp_dir(&mut sub_dir, &rel_path, remaining_depth - 1);
            }
        } else {
            let mut lower = name_str;
            lower.make_ascii_lowercase();
            if lower.ends_with(".efi") {
                let kind = bootvars::classify_efi_path(&rel_path);
                log_line(&alloc::format!("[ESP] found {rel_path} ({kind:?})"));
            }
        }
    }
}

/// Read-only scan of `\EFI` (up to 4 levels deep) on the boot filesystem.
fn scan_esp() {
    let Ok(mut fs) = uefi::boot::get_image_file_system(uefi::boot::image_handle()) else {
        log_err("[ESP] image filesystem unavailable");
        return;
    };
    let Ok(mut root) = fs.open_volume() else {
        log_err("[ESP] failed to open volume root");
        return;
    };
    let mut efi_name_buf = [0u16; 16];
    let Ok(efi_name) = CStr16::from_str_with_buf("EFI", &mut efi_name_buf) else {
        return;
    };
    let Ok(efi_handle) = root.open(efi_name, FileMode::Read, FileAttribute::empty()) else {
        log_line("[ESP] no \\EFI directory found");
        return;
    };
    let Some(mut efi_dir) = efi_handle.into_directory() else {
        return;
    };

    scan_esp_dir(&mut efi_dir, "EFI", 4);
}

/// Prepare one Linux 64-bit guest slot (4 GiB identity PT, `BootParams`,
/// cmdline, and relocated `bzImage` payload) inside `[slot_base, slot_base + slot_size)`.
///
/// # Safety
/// Caller guarantees `[slot_base, slot_base + slot_size)` is owned RAM and
/// `bzimage` is a validated 64-bit Linux `bzImage`.
unsafe fn setup_linux_slot(
    slot_ext: bareswap_hv::slot::SlotExtent,
    bzimage: &[u8],
    initrd: Option<&[u8]>,
    cmdline: &[u8],
) -> Option<(u64, u64, u64, u64)> {
    let info = parse_bzimage(bzimage).ok()?;
    let slot_base = slot_ext.base;
    let align = info.kernel_alignment.max(0x20_0000);
    let kernel_load_pa = (slot_base + 0x20_0000 + align - 1) & !(align - 1);
    let after_kernel = kernel_load_pa.checked_add(info.init_size)?;
    let initrd_info = if let Some(rd) = initrd {
        let rd_pa = (after_kernel + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let rd_end = rd_pa.checked_add(rd.len() as u64)?;
        if rd_end > slot_base.checked_add(slot_ext.size)? {
            return None;
        }
        Some((rd_pa, rd.len() as u32))
    } else {
        if after_kernel > slot_base.checked_add(slot_ext.size)? {
            return None;
        }
        None
    };

    // SAFETY: slot_base is 4 KiB-aligned owned RAM.
    let pt_tables = unsafe { &mut *(slot_base as *mut [PageTable; 6]) };
    let guest_cr3 = bareswap_hv::npt::build_guest_identity_pt_4gib(pt_tables, slot_base);

    let boot_params_pa = slot_base + 0x8000;
    let cmdline_pa = slot_base + 0x9000;
    let stack_top_pa = slot_base + 0xA000;

    // NEW-01: exclude `[slot.base + 0x10_0000 .. +0x20_0000)` from E820 RAM
    // because those 1 MiB back the slot's private low-1 MiB shadow at GPA 0..1 MiB.
    let mut e820_extents = [SlotExtent {
        id: slot_ext.id,
        base: slot_ext.base,
        size: 0x10_0000.min(slot_ext.size),
    }; 2];
    let e820_count = if slot_ext.size > 0x20_0000 {
        e820_extents[1] = SlotExtent {
            id: slot_ext.id,
            base: slot_ext.base + 0x20_0000,
            size: slot_ext.size - 0x20_0000,
        };
        2
    } else {
        1
    };

    // SAFETY: all destination addresses lie within the slot's owned RAM.
    unsafe {
        let bp = &mut *(boot_params_pa as *mut BootParams);
        bp.build(
            bzimage,
            kernel_load_pa,
            cmdline_pa,
            initrd_info,
            &e820_extents[..e820_count],
        )
        .ok()?;

        let cmd_dst = core::slice::from_raw_parts_mut(cmdline_pa as *mut u8, PAGE_SIZE as usize);
        cmd_dst.fill(0);
        let n = cmdline.len().min(PAGE_SIZE as usize - 1);
        cmd_dst[..n].copy_from_slice(&cmdline[..n]);

        let payload = &bzimage[info.payload_offset..];
        let kern_dst = core::slice::from_raw_parts_mut(kernel_load_pa as *mut u8, payload.len());
        kern_dst.copy_from_slice(payload);

        if let (Some(rd), Some((rd_pa, _))) = (initrd, initrd_info) {
            let rd_dst = core::slice::from_raw_parts_mut(rd_pa as *mut u8, rd.len());
            rd_dst.copy_from_slice(rd);
        }
    }

    Some((guest_cr3, kernel_load_pa, boot_params_pa, stack_top_pa))
}

/// One sized BAR of the hidden GPU (HV-06).
#[derive(Clone, Copy, Default)]
struct HiddenBar {
    /// Physical address of the BAR register in ECAM.
    reg_pa: u64,
    /// 64-bit memory BAR (upper half at `reg_pa + 4`).
    is_64: bool,
    /// Expansion ROM BAR.
    rom: bool,
    size: u64,
    base: u64,
}

/// All sized BARs of the hidden GPU's functions (HV-06).
struct HiddenBarSet {
    bars: [HiddenBar; bareswap_hv::pcie::BAR_TRAP_CAPACITY],
    count: usize,
}

impl HiddenBarSet {
    const fn new() -> Self {
        Self {
            bars: [HiddenBar {
                reg_pa: 0,
                is_64: false,
                rom: false,
                size: 0,
                base: 0,
            }; bareswap_hv::pcie::BAR_TRAP_CAPACITY],
            count: 0,
        }
    }

    const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn push(&mut self, bar: HiddenBar) -> bool {
        if self.count >= self.bars.len() {
            return false;
        }
        self.bars[self.count] = bar;
        self.count += 1;
        true
    }

    /// Size every memory BAR and ROM BAR of functions 0..8 of `bus:dev`
    /// (writes all-ones with memory/I/O decode disabled, then restores).
    ///
    /// # Safety
    /// Ring 0, ECAM at `ecam_base` identity-mapped, no driver using the device.
    unsafe fn probe(&mut self, ecam_base: u64, bus: u8, dev: u8) -> bool {
        let rd = |pa: u64| unsafe { core::ptr::read_volatile(pa as *const u32) };
        let wr = |pa: u64, v: u32| unsafe { core::ptr::write_volatile(pa as *mut u32, v) };
        for func in 0..8u8 {
            let Some(bdf) = Bdf::new(bus, dev, func) else {
                return false;
            };
            let cfg = ecam_base + bdf.ecam_offset(0);
            if rd(cfg) & 0xFFFF == 0xFFFF {
                continue; // function absent
            }
            let header_type = (rd(cfg + 0x0C) >> 16) & 0x7F;
            let (bar_count, rom_off) = match header_type {
                0 => (6u64, 0x30u64),
                1 => (2u64, 0x38u64),
                _ => continue,
            };
            let cmd = rd(cfg + 0x04);
            wr(cfg + 0x04, cmd & !0x3); // disable I/O + memory decode while sizing
            let mut ok = true;
            let mut idx = 0u64;
            while idx < bar_count {
                let reg = cfg + 0x10 + idx * 4;
                let lo = rd(reg);
                let is_64 = (lo & 1) == 0 && ((lo >> 1) & 0x3) == 0b10 && idx + 1 < bar_count;
                let hi = if is_64 { rd(reg + 4) } else { 0 };
                wr(reg, 0xFFFF_FFFF);
                if is_64 {
                    wr(reg + 4, 0xFFFF_FFFF);
                }
                let probe_lo = rd(reg);
                let probe_hi = if is_64 { Some(rd(reg + 4)) } else { None };
                wr(reg, lo);
                if is_64 {
                    wr(reg + 4, hi);
                }
                if let Some(size) = bareswap_hv::pcie::pci_bar_size(probe_lo, probe_hi) {
                    let base = bareswap_hv::pcie::decode_pci_mem_bar_base(
                        lo,
                        if is_64 { Some(hi) } else { None },
                    )
                    .unwrap_or(0);
                    ok &= self.push(HiddenBar {
                        reg_pa: reg,
                        is_64,
                        rom: false,
                        size,
                        base,
                    });
                }
                idx += if is_64 { 2 } else { 1 };
            }
            let rom_reg = cfg + rom_off;
            let rom_raw = rd(rom_reg);
            wr(rom_reg, 0xFFFF_F800);
            let rom_probe = rd(rom_reg);
            wr(rom_reg, rom_raw);
            let rom_mask = rom_probe & 0xFFFF_F800;
            if rom_mask != 0 {
                let size = u64::from((!rom_mask).wrapping_add(1));
                let base = u64::from(rom_raw & 0xFFFF_F800);
                ok &= self.push(HiddenBar {
                    reg_pa: rom_reg,
                    is_64: false,
                    rom: true,
                    size,
                    base,
                });
            }
            wr(cfg + 0x04, cmd);
            if !ok {
                return false;
            }
        }
        true
    }

    /// Re-read every BAR base; returns `true` if any of them changed.
    ///
    /// # Safety
    /// Ring 0, ECAM identity-mapped.
    unsafe fn refresh_bases(&mut self) -> bool {
        let mut moved = false;
        for bar in &mut self.bars[..self.count] {
            // SAFETY: `reg_pa` lies in identity-mapped ECAM (caller).
            let lo = unsafe { core::ptr::read_volatile(bar.reg_pa as *const u32) };
            let base = if bar.rom {
                u64::from(lo & 0xFFFF_F800)
            } else {
                let hi = if bar.is_64 {
                    // SAFETY: as above.
                    Some(unsafe { core::ptr::read_volatile((bar.reg_pa + 4) as *const u32) })
                } else {
                    None
                };
                bareswap_hv::pcie::decode_pci_mem_bar_base(lo, hi).unwrap_or(0)
            };
            if base != bar.base {
                bar.base = base;
                moved = true;
            }
        }
        moved
    }

    /// Rebuild the Slot 2 trap table from the current bases.
    fn rebuild_traps(&self, table: &mut BarTrapTable) -> bool {
        table.clear();
        self.bars[..self.count]
            .iter()
            .filter(|b| b.base != 0)
            .all(|b| table.add(b.base, b.size))
    }
}

/// AMD-Vi runtime state for the LINUX two-slot mode (HV-05 / NEW-15).
struct IommuRuntime {
    ivrs: IvrsInfo,
    d1: Dte,
    d2: Dte,
    /// Private command-ring tail index per unit.
    tails: [u32; iommu::MAX_IOMMU_UNITS],
    /// Last `COMPLETION_WAIT` sequence number.
    seq: u64,
}

/// Flush every IOMMU unit's DTE/IOTLB caches and require a hardware
/// `COMPLETION_WAIT` confirmation from each (HV-05).
fn iommu_flush_all_units(rt: &mut IommuRuntime, backing_pa: u64) -> bool {
    let mut ok = true;
    for (idx, unit) in rt.ivrs.units().iter().enumerate() {
        let Some((cmd_buf_pa, _, flag_pa)) = iommu::unit_ring_addrs(backing_pa, idx) else {
            return false;
        };
        // SAFETY: unit activated with these private RESERVED rings.
        ok &= unsafe {
            iommu::flush_unit_and_wait(
                unit.mmio_base,
                cmd_buf_pa,
                flag_pa,
                &mut rt.tails[idx],
                &mut rt.seq,
            )
        };
    }
    ok
}

/// Boot two real 64-bit Linux kernels in isolated NPT slots under BareSwap
/// AMD-V and switch between them on `HLT` yield.
fn run_two_linux_demo(
    uart: &mut bareswap_hv::com::Uart,
    acpi_plat: &AcpiPlatform,
    usable: &[Region],
    total_usable_bytes: u64,
    memory_like: &[Region],
    pages: &BackingPages,
    kern: LoadedKernel,
) {
    let mut fb_con = FbConsole::new(pages.gop_fb, 32);
    fb_con.clear();
    fb_con.set_fg(0x0038_BDF8); // Cyan for HV banner

    let slot_quota = if total_usable_bytes >= 320 * 1024 * 1024 {
        128 * 1024 * 1024
    } else {
        STAGE2_SLOT_QUOTA
    };
    let quotas = [
        QuotaRequest {
            id: 1,
            size: slot_quota,
        },
        QuotaRequest {
            id: 2,
            size: slot_quota,
        },
    ];
    let Ok(slots) = allocate_slots(usable, &quotas) else {
        let _ = writeln!(uart, "[HV] ERROR: Linux slot allocation failed");
        fb_con.set_fg(0x00F8_7171);
        let _ = writeln!(fb_con, "[HV] ERROR: Linux slot allocation failed");
        draw_status_bar(pages.gop_fb, 0x00EF_4444, 1);
        return;
    };
    let (Some(&slot1), Some(&slot2)) = (slots.extents.get(0), slots.extents.get(1)) else {
        let _ = writeln!(uart, "[HV] ERROR: expected two contiguous Linux slots");
        fb_con.set_fg(0x00F8_7171);
        let _ = writeln!(fb_con, "[HV] ERROR: expected two contiguous Linux slots");
        draw_status_bar(pages.gop_fb, 0x00EF_4444, 1);
        return;
    };
    let _ = writeln!(
        uart,
        "[HV] TWO-LINUX MODE: slot1=0x{:x} ({} MiB) slot2=0x{:x} ({} MiB)",
        slot1.base,
        slot1.size / (1024 * 1024),
        slot2.base,
        slot2.size / (1024 * 1024)
    );
    let _ = writeln!(
        fb_con,
        "[HV] TWO-LINUX MODE: slot1=0x{:x} ({} MiB) slot2=0x{:x} ({} MiB)",
        slot1.base,
        slot1.size / (1024 * 1024),
        slot2.base,
        slot2.size / (1024 * 1024)
    );

    // Build isolated NPTs with separate per-slot NPT pools (NEW-11: Slot 1 cannot
    // exhaust Slot 2's NPT frames) + private low-1 MiB copy per slot (HV-08) +
    // each slot's own RAM (foreign slot and all HV backing pages unmapped; HV-02).
    // SAFETY: `npt_pool_pa` owns `NPT_POOL_PAGES` contiguous 4 KiB tables.
    let npt_frames = unsafe {
        core::slice::from_raw_parts_mut(pages.npt_pool_pa as *mut PageTable, NPT_POOL_PAGES)
    };
    let half_pool = NPT_POOL_PAGES / 2;
    let (npt_frames1, npt_frames2) = npt_frames.split_at_mut(half_pool);
    let mut pool1 = NptPool::new(npt_frames1, pages.npt_pool_pa);
    let mut pool2 = NptPool::new(
        npt_frames2,
        pages.npt_pool_pa + (half_pool as u64) * PAGE_SIZE,
    );
    let (Ok(npt1), Ok(npt2)) = (create_root(&mut pool1), create_root(&mut pool2)) else {
        let _ = writeln!(uart, "[HV] ERROR: failed to create Linux NPT roots");
        return;
    };
    // Carve private 1 MiB low-memory shadow at `[slot.base + 0x10_0000 .. + 0x20_0000)`
    // (between boot_params/stack at +0xA000 and 2 MiB-aligned kernel at +0x20_0000).
    let low1_hpa = slot1.base + 0x10_0000;
    let low2_hpa = slot2.base + 0x10_0000;
    // SAFETY: both 1 MiB shadow regions lie inside each slot's owned RAM.
    unsafe {
        core::ptr::write_bytes(low1_hpa as *mut u8, 0, 0x10_0000);
        core::ptr::write_bytes(low2_hpa as *mut u8, 0, 0x10_0000);
    }
    for pg in 0..256u64 {
        let gpa = pg * PAGE_SIZE;
        if map_page_4k(&mut pool1, npt1, gpa, low1_hpa + gpa, GUEST_RAM_FLAGS).is_err()
            || map_page_4k(&mut pool2, npt2, gpa, low2_hpa + gpa, GUEST_RAM_FLAGS).is_err()
        {
            let _ = writeln!(uart, "[HV] ERROR: failed to map private low 1 MiB NPT");
            return;
        }
    }
    // NEW-01: map `[slot.base, +1 MiB)` and `[slot.base + 2 MiB, +slot.size)`,
    // leaving `[slot.base + 1 MiB, +2 MiB)` unmapped at its identity GPA so
    // no physical page is aliased between GPA `0..1 MiB` and `slot.base + 1 MiB`.
    let map_slot_no_alias =
        |pool: &mut NptPool, root, slot: SlotExtent| -> Result<(), bareswap_hv::npt::MapError> {
            map_identity_range(
                pool,
                root,
                slot.base,
                0x10_0000.min(slot.size),
                GUEST_RAM_FLAGS,
            )?;
            if slot.size > 0x20_0000 {
                map_identity_range(
                    pool,
                    root,
                    slot.base + 0x20_0000,
                    slot.size - 0x20_0000,
                    GUEST_RAM_FLAGS,
                )?;
            }
            Ok(())
        };
    if map_slot_no_alias(&mut pool1, npt1, slot1).is_err()
        || map_slot_no_alias(&mut pool2, npt2, slot2).is_err()
    {
        let _ = writeln!(uart, "[HV] ERROR: failed to map Linux slot NPTs");
        return;
    }

    // NEW-08: initialize dedicated RESERVED shadow LAPIC pages once per slot
    // (never inside Linux's E820 RAM -> zero Stale IRR / zero kernel memory corruption).
    // SAFETY: `shadow_lapic1_pa` and `shadow_lapic2_pa` are dedicated RESERVED 4 KiB pages.
    unsafe {
        core::ptr::write_bytes(pages.shadow_lapic1_pa as *mut u8, 0, PAGE_SIZE as usize);
        core::ptr::write_volatile((pages.shadow_lapic1_pa + 0x30) as *mut u32, 0x0005_0014);
        core::ptr::write_bytes(pages.shadow_lapic2_pa as *mut u8, 0, PAGE_SIZE as usize);
        core::ptr::write_volatile((pages.shadow_lapic2_pa + 0x30) as *mut u32, 0x0005_0014);
    }

    // Build HV-02 protected range list (never mapped into guest NPT on #NPF).
    // Fail closed if the fixed-capacity list overflows.
    let mut hv_protected = ProtectedRanges::new();
    let mut prot_ok = true;
    prot_ok &= hv_protected.add(pages.per_cpu_base_pa, pages.per_cpu_bytes);
    prot_ok &= hv_protected.add(pages.iopm_pa, 3 * PAGE_SIZE);
    prot_ok &= hv_protected.add(pages.msrpm_pa, 2 * PAGE_SIZE);
    prot_ok &= hv_protected.add(pages.npt_pool_pa, (NPT_POOL_PAGES as u64) * PAGE_SIZE);
    prot_ok &= hv_protected.add(pages.hv_stack_base_pa, pages.hv_stack_bytes);
    prot_ok &= hv_protected.add(pages.host_tables_pa, pages.host_tables_bytes);
    prot_ok &= hv_protected.add(pages.shadow_lapic1_pa, PAGE_SIZE);
    prot_ok &= hv_protected.add(pages.shadow_lapic2_pa, PAGE_SIZE);
    prot_ok &= hv_protected.add(pages.host_cr3_pa, 6 * PAGE_SIZE);
    prot_ok &= hv_protected.add(
        pages.iommu_buf_pa,
        (iommu::IOMMU_BACKING_PAGES as u64) * PAGE_SIZE,
    );
    if pages.hv_image_base_pa != 0 && pages.hv_image_bytes != 0 {
        prot_ok &= hv_protected.add(pages.hv_image_base_pa, pages.hv_image_bytes);
    }
    prot_ok &= hv_protected.add(low1_hpa, 0x10_0000); // NEW-01: private low-1 MiB shadow backing
    prot_ok &= hv_protected.add(low2_hpa, 0x10_0000); // NEW-01: private low-1 MiB shadow backing
    prot_ok &= hv_protected.add(kern.pa, (kern.len as u64).next_multiple_of(PAGE_SIZE));
    if let Some(rd) = pages.linux_initrd {
        prot_ok &= hv_protected.add(rd.pa, (rd.len as u64).next_multiple_of(PAGE_SIZE));
    }
    prot_ok &= hv_protected.add(0xFED8_0000, 0x2000); // AMD FCH reset/PM MMIO
    // HV-05: protect every discovered AMD-Vi IOMMU MMIO aperture from guest tampering.
    if let Some(ivrs) = acpi_plat.ivrs {
        for unit in ivrs.units() {
            prot_ok &= hv_protected.add(unit.mmio_base, IOMMU_MMIO_WINDOW_BYTES);
        }
    }
    if !prot_ok {
        let _ = writeln!(uart, "[HV] ERROR (HV-02): ProtectedRanges overflow");
        return;
    }

    // Configure IOPM: PM1a + all x86 reset ports (0xCF9, 0x64, 0x92) +
    // COM1 0x3F8..0x3FF (virtualized so bare-metal AM5 boards without a
    // physical UART never hang waiting for LSR.THRE while QEMU still gets
    // full serial output).
    // SAFETY: `iopm_pa` and `msrpm_pa` own valid zeroed backing pages.
    let iopm = unsafe { &mut *(pages.iopm_pa as *mut Iopm) };
    iopm.zero();
    iopm.set_port(acpi_plat.pm1a_cnt_port);
    iopm.set_port(acpi_plat.pm1a_cnt_port.saturating_add(1));
    iopm.set_port(0x0CF9);
    iopm.set_port(0x0064);
    iopm.set_port(0x0092);
    // HV-19: PM1b SLP_EN and the ACPI RESET_REG are intercepted (writes dropped)
    // so a slot can neither sleep nor reset the platform behind the hypervisor.
    if let Some(pm1b) = acpi_plat.pm1b_cnt_port {
        iopm.set_port(pm1b);
        iopm.set_port(pm1b.saturating_add(1));
    }
    if let Some(reset_port) = acpi_plat.reset_reg_port {
        iopm.set_port(reset_port);
    }
    // HV-19: emulate legacy PCI config mechanism #1 with the slot's device filter.
    for port in 0x0CF8u16..=0x0CFFu16 {
        iopm.set_port(port);
    }
    for port in 0x03F8u16..=0x03FFu16 {
        iopm.set_port(port);
    }

    // HV-05 / NEW-07 / NEW-15: if ACPI IVRS reports AMD-Vi IOMMU hardware, build
    // dedicated 4-level AMD-Vi I/O Page Tables for Slot 1 & Slot 2, populate the
    // full 2 MiB (65,536 DeviceID) RESERVED Device Table, and switch DTEs +
    // INVALIDATE_IOMMU_ALL + COMPLETION_WAIT on every slot swap.
    if pages.devices_invalid {
        let _ = writeln!(
            uart,
            "[HV] ERROR (NEW-09): invalid or shared gpu_pcie/nvme_pcie; refusing to launch"
        );
        return;
    }
    // Devices denied to Slot 1 (index 0) and Slot 2 (index 1) (HV-07).
    let denied = [pages.denied_devices(1), pages.denied_devices(2)];
    let mut iommu_ctx: Option<IommuRuntime> = None;
    if let Some(ivrs) = acpi_plat.ivrs
        && ivrs.count > 0
    {
        let (Ok(io_pt1), Ok(io_pt2)) = (
            iommu::build_iommu_io_pt(&mut pool1, slot1.base, slot1.size),
            iommu::build_iommu_io_pt(&mut pool2, slot2.base, slot2.size),
        ) else {
            let _ = writeln!(
                uart,
                "[HV] ERROR (HV-05): cannot build AMD-Vi I/O page tables; refusing to launch"
            );
            return;
        };
        let (Some(d1), Some(d2)) = (
            Dte::for_slot_npt(io_pt1.phys, 1),
            Dte::for_slot_npt(io_pt2.phys, 2),
        ) else {
            let _ = writeln!(
                uart,
                "[HV] ERROR (HV-05): invalid AMD-Vi DTE; refusing to launch"
            );
            return;
        };
        let mut rt = IommuRuntime {
            ivrs,
            d1,
            d2,
            tails: [0; iommu::MAX_IOMMU_UNITS],
            seq: 0,
        };
        let devtab_pa = pages.iommu_buf_pa;
        // SAFETY: `devtab_pa` owns 512 contiguous RESERVED pages (65,536 DTEs).
        unsafe {
            let dtes =
                core::slice::from_raw_parts_mut(devtab_pa as *mut Dte, iommu::FULL_DEVTAB_ENTRIES);
            iommu::switch_devtab_to_slot(dtes, d1, &denied[0].0[..denied[0].1], Dte::blocked(3));
        }
        let mut activated = 0usize;
        for (idx, unit) in ivrs.units().iter().enumerate() {
            let Some((cmd_buf_pa, evt_log_pa, _)) = iommu::unit_ring_addrs(devtab_pa, idx) else {
                break;
            };
            // SAFETY: `unit.mmio_base` came from validated ACPI IVRS; rings are private RESERVED pages.
            if unsafe {
                iommu::activate_iommu_unit(
                    unit.mmio_base,
                    devtab_pa,
                    iommu::FULL_DEVTAB_PAGES as u16,
                    cmd_buf_pa,
                    evt_log_pa,
                )
            } {
                activated += 1;
            }
        }
        // HV-05: every unit must be active and confirm its flush, otherwise devices
        // behind a unit we do not control could DMA anywhere. Refuse to launch.
        if activated != ivrs.count || !iommu_flush_all_units(&mut rt, devtab_pa) {
            let _ = writeln!(
                uart,
                "[HV] ERROR (HV-05): AMD-Vi activation/flush not confirmed (units {activated}/{}); refusing to launch",
                ivrs.count
            );
            return;
        }
        let _ = writeln!(
            uart,
            "[HV] AMD-Vi I/O PT active: units={activated}/{} full_devtab=65536 slot1=0x{:x} slot2=0x{:x}",
            ivrs.count, io_pt1.phys, io_pt2.phys
        );
        iommu_ctx = Some(rt);
    } else {
        let _ = writeln!(
            uart,
            "[HV] WARNING (HV-05): no ACPI IVRS -> no DMA isolation between slots (demo only)"
        );
    }
    let msrpm = unsafe { &mut *(pages.msrpm_pa as *mut Msrpm) };
    msrpm.allow_safe_guest_msrs();

    // SAFETY: ring 0, IF=0, valid dedicated HSAVE page.
    if let Err(err) = unsafe { svm::enable_svm(pages.hsave_pa) } {
        let _ = writeln!(uart, "[HV] ERROR: enable_svm failed: {err:?}");
        return;
    }
    // HV-13: enable CR4.OSXSAVE on host before capturing ExtendedCpuState.
    let _ = unsafe { svm::enable_host_osxsave() };

    // SAFETY: `kern.pa` holds `kern.len` bytes of validated bzImage in LOADER_DATA.
    let bzimage = unsafe { core::slice::from_raw_parts(kern.pa as *const u8, kern.len) };
    let initrd_slice = pages.linux_initrd.map(|rd| {
        // SAFETY: `rd.pa` holds `rd.len` bytes of initrd in LOADER_DATA.
        unsafe { core::slice::from_raw_parts(rd.pa as *const u8, rd.len) }
    });
    // The demo assigns no devices, so both slots would share the platform's SATA
    // controller (in QEMU: the ESP boot disk). PCI enumeration through CF8/CFC
    // stays on (HV-19); only the AHCI driver is kept away from the shared disk.
    let cmd1 = b"earlycon=uart8250,io,0x3f8,115200n8 console=ttyS0,115200n8 nokaslr acpi=off noapic lpj=1000000 panic=1 reboot=triple initcall_blacklist=ahci_pci_driver_init bareswap_slot=1";
    let cmd2 = b"earlycon=uart8250,io,0x3f8,115200n8 console=ttyS0,115200n8 nokaslr acpi=off noapic lpj=1000000 panic=1 reboot=triple initcall_blacklist=ahci_pci_driver_init bareswap_slot=2";

    // SAFETY: both slots are owned RAM regions.
    let Some((cr3_1, kload_1, bp_1, rsp_1)) =
        (unsafe { setup_linux_slot(slot1, bzimage, initrd_slice, cmd1) })
    else {
        let _ = writeln!(uart, "[HV] ERROR: failed to set up Linux Slot 1");
        return;
    };
    let Some((cr3_2, kload_2, bp_2, rsp_2)) =
        (unsafe { setup_linux_slot(slot2, bzimage, initrd_slice, cmd2) })
    else {
        let _ = writeln!(uart, "[HV] ERROR: failed to set up Linux Slot 2");
        return;
    };

    // SAFETY: ring 0 in 64-bit long mode.
    let host = unsafe { svm::capture_host_state() };
    let vmcb1 = unsafe { &mut *(pages.vmcb1_pa as *mut Vmcb) };
    let vmcb2 = unsafe { &mut *(pages.vmcb2_pa as *mut Vmcb) };

    let mut regs1 = init_linux_guest_vmcb(
        vmcb1,
        &host,
        kload_1,
        bp_1,
        cr3_1,
        rsp_1,
        npt1.phys,
        1,
        pages.iopm_pa,
        pages.msrpm_pa,
    );
    let mut regs2 = init_linux_guest_vmcb(
        vmcb2,
        &host,
        kload_2,
        bp_2,
        cr3_2,
        rsp_2,
        npt2.phys,
        2,
        pages.iopm_pa,
        pages.msrpm_pa,
    );
    // NEW-14 / HV-11: intercept physical NMI on both Linux VMCBs so our periodic
    // LAPIC NMI watchdog timer preempts even a `CLI`-hung guest via VMEXIT_NMI
    // without touching guest PIC/APIC IRQs or leaking spurious vectors!
    vmcb1.enable_nmi_intercept();
    vmcb2.enable_nmi_intercept();
    // With an initrd, a slot yields only through its PID 1 `VMMCALL`. Kernel idle
    // `HLT` (e.g. while PCI drivers probe now that CF8/CFC works, HV-19) is a
    // plain wait for the next interrupt, not "booted & yielded". Physical
    // interrupts are not intercepted in LINUX, so the halted guest wakes normally.
    if pages.linux_initrd.is_some() {
        vmcb1.disable_hlt_intercept();
        vmcb2.disable_hlt_intercept();
    }

    let mut ext1 = ExtendedCpuState::zeroed();
    let mut ext2 = ExtendedCpuState::zeroed();
    // SAFETY: ring 0, SVM enabled, OSFXSR active.
    unsafe {
        svm::vmsave(pages.vmcb1_pa);
        svm::vmsave(pages.vmcb2_pa);
        svm::save_extended_state(&mut ext1);
        svm::save_extended_state(&mut ext2);
    }

    let (ecam_base, mcfg_start_bus, mcfg_end_bus) =
        acpi_plat.mcfg.map_or((0xE000_0000, 0u8, 0xFFu8), |m| {
            (m.base_address, m.start_bus, m.end_bus)
        });
    // HV-07: each slot is denied the other slot's GPU and NVMe controller
    // (all 8 functions), through ECAM, CF8/CFC, IOMMU and BAR traps alike.
    let mut slot1_pcie = PcieFilter::new();
    let mut slot2_pcie = PcieFilter::new();
    for (slot, filter) in [(1u32, &mut slot1_pcie), (2u32, &mut slot2_pcie)] {
        let (denied, n) = pages.denied_devices(slot);
        for &(bus, dev) in &denied[..n] {
            if !filter.hide_all_functions(bus, dev) {
                let _ = writeln!(
                    uart,
                    "[HV] ERROR (HV-07): device filter full; refusing to launch"
                );
                return;
            }
            let _ = writeln!(uart, "[HV] Slot {slot} denied device {bus:02x}:{dev:02x}.*");
        }
    }

    let _ = writeln!(
        uart,
        "[HV] launching Linux Slot 1 at RIP=0x{:x} (boot_params=0x{:x})",
        vmcb1.rip(),
        bp_1
    );
    let _ = writeln!(
        fb_con,
        "[HV] launching Linux Slot 1 at RIP=0x{:x} (boot_params=0x{:x})",
        vmcb1.rip(),
        bp_1
    );
    fb_con.set_fg(0x00E2_E8F0); // Light gray for guest Linux serial output
    draw_status_bar(pages.gop_fb, 0x003B_82F6, 2); // Blue (2): Linux Slot 1 booting

    let mut active_slot = 1u32;
    let mut slot1_booted = false;
    let mut slot2_booted = false;
    let mut linux_watchdog = Watchdog::new(pages.watchdog_timeout_ms);
    let mut pm_clock = acpi_plat.pm_tmr_port.map(|port| {
        // SAFETY: `port` came from validated FADT `PM_TMR_BLK`.
        let initial = unsafe { acpi::read_pm_timer(port) };
        PmTimerClock::new(initial, acpi_plat.pm_tmr_32bit)
    });
    // HV-06: size every memory BAR and the ROM BAR of all 8 functions of the
    // hidden GPU and trap the full apertures for Slot 2 (re-read before each
    // switch to Slot 2 in case Slot 1 reassigned them).
    // Index 0: apertures denied to Slot 1; index 1: denied to Slot 2.
    let mut slot_bars = [BarTrapTable::new(), BarTrapTable::new()];
    let mut hidden_bars = [HiddenBarSet::new(), HiddenBarSet::new()];
    if let Some(mcfg) = acpi_plat.mcfg {
        for idx in 0..2 {
            let (list, n) = denied[idx];
            for &(bus, dev) in &list[..n] {
                // SAFETY: ECAM is identity-mapped and no guest runs yet, so BAR sizing
                // with memory decode disabled cannot race with a driver.
                if !unsafe { hidden_bars[idx].probe(mcfg.base_address, bus, dev) } {
                    let _ = writeln!(
                        uart,
                        "[HV] ERROR (HV-06): cannot size BARs of {bus:02x}:{dev:02x}; refusing to launch"
                    );
                    return;
                }
            }
            if !hidden_bars[idx].rebuild_traps(&mut slot_bars[idx]) {
                let _ = writeln!(
                    uart,
                    "[HV] ERROR (HV-06): BAR trap table full; refusing to launch"
                );
                return;
            }
            for &(base, size) in slot_bars[idx].entries() {
                let _ = writeln!(
                    uart,
                    "[HV] Slot {} BAR trap: 0x{base:x} + 0x{size:x}",
                    idx + 1
                );
            }
        }
    }
    // HV-11: periodic watchdog NMI that preempts even a `CLI; jmp $` guest.
    // Bare metal: core performance counter 0 (guest-only cycles) -> LVTPC NMI.
    // Nested (QEMU/KVM): LVT Timer in NMI mode, which only emulators honour.
    let host_lapic_base = {
        // SAFETY: ring 0, IA32_APIC_BASE is architectural on x86_64.
        let apic_msr = unsafe { svm::rdmsr(msr::IA32_APIC_BASE) };
        svm::decode_apic_base_xapic_mmio(apic_msr)
    };
    let nmi_source =
        svm::select_watchdog_nmi_source(svm::running_under_hypervisor(), host_lapic_base.is_some());
    // ~50 ms of guest execution at 2-5 GHz.
    const WATCHDOG_PERF_PERIOD_CYCLES: u64 = 150_000_000;
    match (nmi_source, host_lapic_base) {
        (svm::WatchdogNmiSource::PerfCounter, Some(lapic_base)) => {
            // SAFETY: bare metal (no hypervisor bit), validated xAPIC base, NMI gate on
            // IST1 installed; LINUX guests use a default-deny MSRPM so they cannot
            // reach PERF_CTL0/PERF_CTR0.
            unsafe { svm::arm_perf_counter_nmi_watchdog(lapic_base, WATCHDOG_PERF_PERIOD_CYCLES) };
        }
        (svm::WatchdogNmiSource::LapicTimerNested, Some(lapic_base)) => {
            if let (Some(div_cfg), Some(init_cnt)) = (
                svm::lapic_divide_config(16),
                svm::compute_apic_timer_initial_count(100_000_000, 16, 50),
            ) {
                // SAFETY: validated xAPIC base; guests see a shadow LAPIC page, so the
                // physical LVT Timer belongs to the hypervisor.
                unsafe { svm::arm_lapic_periodic_nmi_timer(lapic_base, div_cfg, init_cnt) };
            }
        }
        _ => {}
    }
    let _ = writeln!(uart, "[HV] watchdog NMI source: {nmi_source:?}");
    let mut watchdog_nmi_ticks = 0u64;
    let mut denied_npf = 0u64;
    let mut guest_line_start = true;
    let mut serial_last_hv_writes = bareswap_hv::com::hv_log_writes();
    let mut serial_last_slot = 1u32;
    // HV-19: per-slot latched CONFIG_ADDRESS (port 0xCF8).
    let mut conf1_latch = [0u32; 2];
    let mut foreign_nmis = 0u64;

    let mut iommu_current_slot = 1u32;
    let mut slot_ran = [false; 2];
    for _exit_num in 0..500_000u32 {
        // NEW-15: whenever `active_slot` changes (swap or rollback), switch all 65,536
        // AMD-Vi DTEs to the active slot (blocking hidden GPU on Slot 2) and wait for
        // INVALIDATE_IOMMU_ALL + COMPLETION_WAIT before resuming the guest.
        let slot_idx = (active_slot as usize).saturating_sub(1).min(1);
        if active_slot != iommu_current_slot && !hidden_bars[slot_idx].is_empty() {
            // HV-06: the other slot may have reassigned its devices' BARs.
            // SAFETY: ECAM identity-mapped; read-only BAR base access.
            let moved = unsafe { hidden_bars[slot_idx].refresh_bases() };
            if moved {
                if slot_ran[slot_idx] {
                    // This slot may already hold NPT mappings at the new location.
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] FATAL (HV-06): denied BARs moved after slot {active_slot} ran -> platform reset"
                    );
                    // SAFETY: ring 0, isolation invariant broken.
                    unsafe { svm::platform_reset_cf9() };
                }
                if !hidden_bars[slot_idx].rebuild_traps(&mut slot_bars[slot_idx]) {
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] FATAL (HV-06): BAR trap table full -> platform reset"
                    );
                    // SAFETY: as above.
                    unsafe { svm::platform_reset_cf9() };
                }
            }
        }
        if active_slot != iommu_current_slot
            && let Some(ref mut rt) = iommu_ctx
        {
            let devtab_pa = pages.iommu_buf_pa;
            let slot_dte = if active_slot == 1 { rt.d1 } else { rt.d2 };
            let (deny_list, deny_n) = denied[slot_idx];
            // SAFETY: `devtab_pa` owns 512 contiguous RESERVED pages (65,536 DTEs).
            let dtes = unsafe {
                core::slice::from_raw_parts_mut(devtab_pa as *mut Dte, iommu::FULL_DEVTAB_ENTRIES)
            };
            iommu::switch_devtab_to_slot(dtes, slot_dte, &deny_list[..deny_n], Dte::blocked(3));
            if !iommu_flush_all_units(rt, devtab_pa) {
                // HV-05: stale DTE caches could let the previous slot's devices DMA into
                // the new slot. Block every device, try once more, then reset.
                for dte in dtes.iter_mut() {
                    *dte = Dte::blocked(3);
                }
                let _ = iommu_flush_all_units(rt, devtab_pa);
                let _ = writeln!(
                    uart,
                    "\r\n[HV] FATAL (HV-05): AMD-Vi flush not confirmed on slot switch -> platform reset"
                );
                // SAFETY: ring 0, unrecoverable isolation failure.
                unsafe { svm::platform_reset_cf9() };
            }
            for (idx, unit) in rt.ivrs.units().iter().enumerate() {
                if let Some((_, evt_log_pa, _)) = iommu::unit_ring_addrs(devtab_pa, idx) {
                    // SAFETY: unit activated above with this private event log.
                    let (n, first) = unsafe { iommu::drain_event_log(unit.mmio_base, evt_log_pa) };
                    if n > 0 {
                        let _ = writeln!(
                            uart,
                            "\r\n[HV] AMD-Vi unit {idx}: {n} event(s), first code {first:?}"
                        );
                    }
                }
            }
        }
        // Slot-switch work above runs once per switch, with or without an IOMMU.
        iommu_current_slot = active_slot;
        slot_ran[slot_idx] = true;
        // HV-11: advance hardware PM Timer watchdog on every VMEXIT and roll back on expiry.
        let now_ms = sample_clock(acpi_plat.pm_tmr_port, &mut pm_clock, 0);
        if let WatchdogEvent::Expired {
            failed_slot,
            rollback_to,
        } = linux_watchdog.tick(now_ms)
        {
            let _ = writeln!(
                uart,
                "\r\n[HV] WATCHDOG EXPIRED (slot {failed_slot} hung at t={now_ms}ms) -> rolling back to slot {rollback_to}"
            );
            // SAFETY: ring 0, OSFXSR active.
            unsafe {
                if active_slot == 2 && rollback_to == 1 {
                    svm::save_extended_state(&mut ext2);
                    svm::restore_extended_state(&ext1);
                    svm::issue_ibpb();
                } else if active_slot == 1 && rollback_to == 2 {
                    svm::save_extended_state(&mut ext1);
                    svm::restore_extended_state(&ext2);
                    svm::issue_ibpb();
                }
            }
            active_slot = rollback_to;
            if active_slot == 1 {
                vmcb1.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
            } else {
                vmcb2.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
            }
        }
        let (vmcb, vmcb_pa, regs, my_pool, my_npt, my_slot, other_slot, shared_pa) =
            if active_slot == 1 {
                (
                    &mut *vmcb1,
                    pages.vmcb1_pa,
                    &mut regs1,
                    &mut pool1,
                    npt1,
                    slot1,
                    slot2,
                    slot1.base + 0x7000,
                )
            } else {
                (
                    &mut *vmcb2,
                    pages.vmcb2_pa,
                    &mut regs2,
                    &mut pool2,
                    npt2,
                    slot2,
                    slot1,
                    slot2.base + 0x7000,
                )
            };

        // SAFETY: ring 0, IF=0, SVM enabled, distinct valid guest/host VMCBs.
        unsafe { svm::vmrun_full(vmcb_pa, pages.host_vmcb_pa, regs) };

        let code = vmcb.exitcode();
        let rip = vmcb.rip();
        let nrip = vmcb.nrip();
        let rax = vmcb.rax();

        match code {
            exit_codes::NMI => {
                // HV-11: the NMI was taken on host IDT vector 2 after `stgi`. Decide
                // whether it was the watchdog's or a platform NMI for the guest.
                let watchdog_nmi = match (nmi_source, host_lapic_base) {
                    (svm::WatchdogNmiSource::PerfCounter, Some(lapic_base)) => {
                        // SAFETY: same preconditions as the initial arm above.
                        let raw = unsafe { svm::read_perf_counter0() };
                        let ours = svm::perf_counter_overflowed(raw);
                        if ours {
                            // SAFETY: as above.
                            unsafe {
                                svm::arm_perf_counter_nmi_watchdog(
                                    lapic_base,
                                    WATCHDOG_PERF_PERIOD_CYCLES,
                                );
                            }
                        }
                        ours
                    }
                    // Nested: the emulated timer is the only NMI source we expect.
                    (svm::WatchdogNmiSource::LapicTimerNested, _) => true,
                    _ => false,
                };
                if watchdog_nmi {
                    watchdog_nmi_ticks += 1;
                    if watchdog_nmi_ticks == 1 {
                        let _ = writeln!(
                            uart,
                            "\r\n[HV] watchdog NMI tick #1 ({nmi_source:?}, host NMIs={})",
                            host_env::HOST_NMI_COUNT.load(Ordering::Relaxed)
                        );
                    }
                } else {
                    // Platform NMI (SERR/IOCHK/hardware error): never swallow it.
                    foreign_nmis += 1;
                    if foreign_nmis <= 4 {
                        let _ = writeln!(
                            uart,
                            "\r\n[HV] platform NMI #{foreign_nmis} reflected into slot {active_slot}"
                        );
                    }
                    vmcb.inject_nmi();
                }
            }
            exit_codes::INTR => {}
            exit_codes::CPUID => {
                let leaf = rax as u32;
                let subleaf = regs.rcx as u32;
                let host_cpuid = svm::cpuid_count(leaf, subleaf);
                // HV-21: the SharedPage address is only disclosed to the guest kernel.
                let visible_shared = if vmcb.cpl() == 0 { shared_pa } else { 0 };
                let filtered =
                    svm::filter_cpuid(leaf, subleaf, host_cpuid, active_slot, visible_shared);
                vmcb.set_rax(u64::from(filtered.eax));
                regs.rbx = u64::from(filtered.ebx);
                regs.rcx = u64::from(filtered.ecx);
                regs.rdx = u64::from(filtered.edx);
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            exit_codes::MSR => {
                let is_write = vmcb.exitinfo1() != 0;
                let msr_id = regs.rcx as u32;
                let write_val = (regs.rdx << 32) | (rax & 0xFFFF_FFFF);
                match svm::emulate_msr_with_cr0(
                    msr_id,
                    is_write,
                    write_val,
                    vmcb.efer(),
                    vmcb.cr0(),
                ) {
                    MsrAction::ReturnValue(val) => {
                        vmcb.set_rax(val & 0xFFFF_FFFF);
                        regs.rdx = val >> 32;
                    }
                    MsrAction::UpdateEfer(new_efer) => vmcb.set_efer(new_efer),
                    MsrAction::InjectGp => {
                        vmcb.inject_exception(13, Some(0));
                        continue;
                    }
                    MsrAction::IgnoreWrite => {}
                    MsrAction::Passthrough => {
                        // SAFETY: ring 0, MSR was explicitly permitted by `emulate_msr_with_cr0`.
                        if is_write {
                            unsafe { svm::wrmsr(msr_id, write_val) };
                        } else {
                            let val = unsafe { svm::rdmsr(msr_id) };
                            vmcb.set_rax(val & 0xFFFF_FFFF);
                            regs.rdx = val >> 32;
                        }
                    }
                }
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            c if exit_codes::is_forbidden_svm_instr(c) => {
                // HV-03: inject #UD on nested SVM instructions.
                vmcb.inject_exception(6, None);
            }
            exit_codes::NPF => {
                let fault_pa = vmcb.exitinfo2();
                let is_write = (vmcb.exitinfo1() & 0x2) != 0; // HV-18: decode read vs write
                // HV-02: enforce strict cross-slot RAM isolation, block all HV
                // backing ranges, AMD FCH reset MMIO, and >48-bit GPAs.
                if fault_pa >= (1u64 << 48)
                    || hv_protected.contains(fault_pa)
                    || slot_bars[(active_slot as usize).saturating_sub(1).min(1)].contains(fault_pa)
                {
                    vmcb.inject_exception(13, Some(0)); // #GP(0)
                } else if (0xFEE0_0000..0xFEE0_1000).contains(&fault_pa) {
                    // HV-02 & NEW-08: map guest LAPIC MMIO to the dedicated RESERVED
                    // per-slot shadow page (completely outside Linux's E820 RAM).
                    let shadow_lapic_hpa = if active_slot == 1 {
                        pages.shadow_lapic1_pa
                    } else {
                        pages.shadow_lapic2_pa
                    };
                    let lapic_flags = GUEST_RAM_FLAGS | npt_pte::NO_EXECUTE;
                    if map_page_4k(my_pool, my_npt, 0xFEE0_0000, shadow_lapic_hpa, lapic_flags)
                        .is_err()
                    {
                        vmcb.inject_exception(13, Some(0));
                    }
                } else if fault_pa >= other_slot.base
                    && fault_pa < other_slot.base + other_slot.size
                {
                    let _ = writeln!(
                        uart,
                        "[HV] BLOCKED: Linux slot {active_slot} tried to access foreign slot PA 0x{fault_pa:x}"
                    );
                    vmcb.inject_exception(13, Some(0)); // #GP(0)
                } else if PcieFilter::is_in_mcfg_bounds(
                    ecam_base,
                    mcfg_start_bus,
                    mcfg_end_bus,
                    fault_pa,
                ) && (if active_slot == 2 {
                    &slot2_pcie
                } else {
                    &slot1_pcie
                })
                .decide_ecam_access_bounded(
                    ecam_base,
                    mcfg_start_bus,
                    mcfg_end_bus,
                    fault_pa,
                    is_write,
                ) != EcamAction::Passthrough
                {
                    // HV-18 & NEW-12: fetch guest instruction bytes via AMD SVM Decode Assists
                    // first, falling back to a 4-level guest CR3 VA->GPA->HPA walk confined to
                    // `my_slot`'s RAM so high-canonical Linux RIPs (`0xFFFF_FFFF_81...`) decode
                    // cleanly on both hardware and QEMU TCG.
                    let my_low_hpa = if active_slot == 1 { low1_hpa } else { low2_hpa };
                    let gpa_to_hpa = |gpa: u64, len: u64| -> Option<u64> {
                        let end = gpa.checked_add(len)?;
                        if end <= 0x10_0000 {
                            Some(my_low_hpa + gpa)
                        } else if gpa >= my_slot.base
                            && end <= my_slot.base + my_slot.size
                            && (end <= my_slot.base + 0x10_0000 || gpa >= my_slot.base + 0x20_0000)
                        {
                            Some(gpa)
                        } else {
                            None
                        }
                    };
                    let mut fetched = [0u8; 15];
                    let da_bytes = vmcb.guest_instr_bytes();
                    let code_bytes: &[u8] = if !da_bytes.is_empty() {
                        da_bytes
                    } else {
                        let guest_cr3 = vmcb.cr3();
                        let mut count = 0usize;
                        for (i, slot) in fetched.iter_mut().enumerate() {
                            let Some(va) = rip.checked_add(i as u64) else {
                                break;
                            };
                            let Some(gpa) = translate_guest_va_4level(guest_cr3, va, |pt_gpa| {
                                let hpa = gpa_to_hpa(pt_gpa, 8)?;
                                // SAFETY: `hpa..hpa+8` is verified within `my_slot`'s RAM.
                                Some(unsafe { core::ptr::read_unaligned(hpa as *const u64) })
                            }) else {
                                break;
                            };
                            let Some(hpa) = gpa_to_hpa(gpa, 1) else {
                                break;
                            };
                            // SAFETY: `hpa` is verified within `my_slot`'s RAM.
                            *slot = unsafe { core::ptr::read_volatile(hpa as *const u8) };
                            count += 1;
                        }
                        &fetched[..count]
                    };
                    if !is_write {
                        if let Some(read) = PcieFilter::decode_ecam_read(code_bytes) {
                            // NEW-12: update the destination exactly like the CPU would
                            // for an all-ones read (byte/word merges, AH..BH, zero-extend).
                            let merge =
                                |old: u64| bareswap_hv::pcie::merge_all_ones_read(old, read);
                            match read.gpr {
                                0 => vmcb.set_rax(merge(vmcb.rax())),
                                1 => regs.rcx = merge(regs.rcx),
                                2 => regs.rdx = merge(regs.rdx),
                                3 => regs.rbx = merge(regs.rbx),
                                4 => vmcb.set_rsp(merge(vmcb.rsp())),
                                5 => regs.rbp = merge(regs.rbp),
                                6 => regs.rsi = merge(regs.rsi),
                                7 => regs.rdi = merge(regs.rdi),
                                8 => regs.r8 = merge(regs.r8),
                                9 => regs.r9 = merge(regs.r9),
                                10 => regs.r10 = merge(regs.r10),
                                11 => regs.r11 = merge(regs.r11),
                                12 => regs.r12 = merge(regs.r12),
                                13 => regs.r13 = merge(regs.r13),
                                14 => regs.r14 = merge(regs.r14),
                                15 => regs.r15 = merge(regs.r15),
                                _ => {}
                            }
                            vmcb.set_rip(if nrip != 0 {
                                nrip
                            } else {
                                rip + u64::from(read.len)
                            });
                        } else {
                            // Undecodable read (AMD provides no nRIP on #NPF).
                            vmcb.inject_exception(13, Some(0));
                        }
                    } else if let Some(len) = PcieFilter::decode_ecam_mov_write(code_bytes) {
                        vmcb.set_rip(if nrip != 0 {
                            nrip
                        } else {
                            rip + u64::from(len)
                        });
                    } else if nrip != 0 {
                        vmcb.set_rip(nrip);
                    } else {
                        vmcb.inject_exception(13, Some(0));
                    }
                } else if !bareswap_hv::e820::npf_allowed(
                    fault_pa,
                    my_slot.base,
                    my_slot.base + my_slot.size,
                    memory_like,
                ) {
                    // HV-02: allow-list. Memory that is neither this slot's RAM nor
                    // MMIO (firmware/ACPI/runtime areas, spare RAM) is never mapped.
                    denied_npf += 1;
                    if denied_npf <= 8 {
                        let _ = writeln!(
                            uart,
                            "[HV] BLOCKED (HV-02): slot {active_slot} access to non-slot memory PA 0x{fault_pa:x}"
                        );
                    }
                    vmcb.inject_exception(13, Some(0));
                } else {
                    // HV-06, HV-02, NEW-02 & NEW-11: never 2 MiB-map inside ECAM, low 2 MiB
                    // (0..1 MiB already uses 4 KiB pages), or across any protected
                    // HV/foreign-slot range; use this slot's private NPT pool.
                    let page_2m = fault_pa & !0x1F_FFFF;
                    let page_4k = fault_pa & !0xFFF;
                    let overlaps_other = page_2m < other_slot.base + other_slot.size
                        && page_2m + 0x20_0000 > other_slot.base;
                    let in_ecam = PcieFilter::is_in_ecam(ecam_base, fault_pa);
                    let must_4k = page_2m == 0
                        || overlaps_other
                        || in_ecam
                        || hv_protected.overlaps(page_2m, 0x20_0000)
                        || slot_bars[(active_slot as usize).saturating_sub(1).min(1)]
                            .overlaps(page_2m, 0x20_0000)
                        || (!(page_2m >= my_slot.base
                            && page_2m + 0x20_0000 <= my_slot.base + my_slot.size)
                            && bareswap_hv::e820::regions_overlap(memory_like, page_2m, 0x20_0000));
                    let flags = if in_ecam {
                        GUEST_RAM_FLAGS | npt_pte::NO_EXECUTE
                    } else {
                        GUEST_RAM_FLAGS
                    };
                    let res = if must_4k {
                        map_page_4k(my_pool, my_npt, page_4k, page_4k, flags)
                    } else {
                        match map_identity_range(my_pool, my_npt, page_2m, 0x20_0000, flags) {
                            Err(bareswap_hv::npt::MapError::SmallPageConflict) => {
                                map_page_4k(my_pool, my_npt, page_4k, page_4k, flags)
                            }
                            other => other,
                        }
                    };
                    if res.is_err() {
                        // NEW-02: never kill the hypervisor on a single guest's #NPF;
                        // inject #GP(0) into the faulting guest instead.
                        let _ = writeln!(
                            uart,
                            "[HV] WARN: slot {active_slot} #NPF mapping PA 0x{fault_pa:x} failed -> injecting #GP(0)"
                        );
                        vmcb.inject_exception(13, Some(0));
                    }
                }
            }
            exit_codes::IOIO => {
                let io = IoioExitInfo::decode(vmcb.exitinfo1(), vmcb.exitinfo2());
                let next_rip = if io.next_rip > rip {
                    io.next_rip
                } else {
                    rip + 2
                };
                vmcb.set_rip(next_rip);
                if io.port == bareswap_hv::pcie::CONF1_ADDR_PORT && io.access_bytes == 4 {
                    // HV-19: latch CONFIG_ADDRESS per slot; never touch hardware here.
                    let idx = (active_slot as usize).saturating_sub(1).min(1);
                    if io.is_read {
                        vmcb.set_rax(u64::from(conf1_latch[idx]));
                    } else if !io.is_string {
                        conf1_latch[idx] = rax as u32;
                    }
                } else if bareswap_hv::pcie::CONF1_DATA_PORTS.contains(&io.port) {
                    // HV-19: same filter as ECAM; hidden or disabled -> all-ones / dropped.
                    let idx = (active_slot as usize).saturating_sub(1).min(1);
                    let latch = conf1_latch[idx];
                    let filter = if active_slot == 2 {
                        &slot2_pcie
                    } else {
                        &slot1_pcie
                    };
                    let forward = !io.is_string
                        && filter.decide_conf1(latch) == bareswap_hv::pcie::Conf1Decision::Forward;
                    if io.is_read {
                        let val = if forward {
                            // SAFETY: ring 0, single CPU owns CF8/CFC; filter allowed it.
                            unsafe {
                                bareswap_hv::pcie::conf1_hw_read(latch, io.port, io.access_bytes)
                            }
                        } else {
                            u32::MAX
                        };
                        vmcb.set_rax(bareswap_hv::pcie::merge_port_read(
                            rax,
                            io.access_bytes,
                            val,
                        ));
                    } else if forward {
                        // SAFETY: as above.
                        unsafe {
                            bareswap_hv::pcie::conf1_hw_write(
                                latch,
                                io.port,
                                io.access_bytes,
                                rax as u32,
                            );
                        }
                    }
                } else if (0x0CF8..=0x0CFB).contains(&io.port) && io.port != 0x0CF9 {
                    // Non-dword access to CF8/CFA/CFB: not an address latch; ignore.
                    if io.is_read {
                        vmcb.set_rax(bareswap_hv::pcie::merge_port_read(
                            rax,
                            io.access_bytes,
                            u32::MAX,
                        ));
                    }
                } else if (0x03F8..=0x03FF).contains(&io.port) {
                    if io.is_read {
                        let val: u8 = match io.port {
                            0x03FD => 0x60, // LSR: THRE | TEMT always ready
                            0x03FE => 0xB0, // MSR: DCD | DSR | CTS
                            _ => 0x00,
                        };
                        vmcb.set_rax((rax & !0xFF) | u64::from(val));
                    } else if io.port == 0x03F8 {
                        let ch = (rax & 0xFF) as u8;
                        // HV-21: prefix every guest line with its slot, and restart the
                        // prefix after any hypervisor log output or a slot change, so
                        // guest text never begins an unprefixed line that could forge
                        // an `[HV]` marker.
                        let writes = bareswap_hv::com::hv_log_writes();
                        if writes != serial_last_hv_writes || active_slot != serial_last_slot {
                            if !guest_line_start {
                                uart.write_byte(b'\r');
                                uart.write_byte(b'\n');
                            }
                            guest_line_start = true;
                        }
                        if guest_line_start {
                            let _ = write!(uart, "[S{active_slot}] ");
                        }
                        serial_last_hv_writes = bareswap_hv::com::hv_log_writes();
                        serial_last_slot = active_slot;
                        guest_line_start = ch == b'\n';
                        if uart.is_transmitter_idle() {
                            uart.write_byte(ch);
                        }
                        fb_con.write_byte(ch);
                    }
                } else if !io.is_read
                    && (io.port == 0x0CF9
                        || (io.port == 0x0064 && (rax & 0xFF) == 0xFE)
                        || (io.port == 0x0092 && (rax & 0x01) != 0))
                {
                    if active_slot == 1 && !slot1_booted {
                        slot1_booted = true;
                        let _ = writeln!(
                            uart,
                            "\r\n[HV] === Linux Slot 1 booted & yielded (0x{:X}) -> switching to Linux Slot 2 (RIP=0x{:x}) ===",
                            io.port,
                            vmcb2.rip()
                        );
                        fb_con.set_fg(0x00FA_CC15);
                        let _ = writeln!(
                            fb_con,
                            "\n[HV] === Linux Slot 1 OK (0x{:X}) -> switching to Linux Slot 2 ===",
                            io.port
                        );
                        fb_con.set_fg(0x00E2_E8F0);
                        draw_status_bar(pages.gop_fb, 0x00EA_B308, 4); // Yellow (4): Slot 1 OK -> Slot 2 booting
                        // SAFETY: ring 0, OSFXSR active.
                        unsafe {
                            svm::save_extended_state(&mut ext1);
                            svm::restore_extended_state(&ext2);
                            svm::issue_ibpb();
                        }
                        active_slot = 2;
                        vmcb2.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                    } else if active_slot == 2 && !slot2_booted {
                        let _ = writeln!(
                            uart,
                            "\r\n[HV] TWO-LINUX DEMO OK (Slot 1 + Slot 2 both booted & swapped under BareSwap AMD-V)!"
                        );
                        fb_con.set_fg(0x004A_DE80);
                        let _ = writeln!(
                            fb_con,
                            "\n[HV] TWO-LINUX DEMO OK (Slot 1 + Slot 2 both booted & swapped)!"
                        );
                        draw_status_bar(pages.gop_fb, 0x0022_C55E, 6); // Green (6): TWO-LINUX DEMO OK!
                        return;
                    }
                } else if io.is_read && (io.port == 0x0064 || io.port == 0x0092) {
                    vmcb.set_rax(rax & !0xFF);
                }
            }
            exit_codes::VMMCALL => {
                // HV-16: the test initrd's PID 1 issues this VMMCALL from ring 3, so
                // no CPL check here. This loop only runs with the explicit
                // `demo_mode` + `linux_demo` opt-in (BOOT-08) and never hosts a real
                // OS; the VMMCALL carries no request beyond "switch slot".
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 3 });
                if active_slot == 1 && !slot1_booted {
                    slot1_booted = true;
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] === Linux Slot 1 PID 1 live VMMCALL -> switching to Linux Slot 2 (RIP=0x{:x}) ===",
                        vmcb2.rip()
                    );
                    fb_con.set_fg(0x00FA_CC15);
                    let _ = writeln!(
                        fb_con,
                        "\n[HV] === Linux Slot 1 PID 1 VMMCALL -> switching to Slot 2 ==="
                    );
                    fb_con.set_fg(0x00E2_E8F0);
                    draw_status_bar(pages.gop_fb, 0x00EA_B308, 4); // Yellow (4): Slot 1 live in RAM -> Slot 2 booting
                    // SAFETY: ring 0, OSFXSR active.
                    unsafe {
                        svm::save_extended_state(&mut ext1);
                        svm::restore_extended_state(&ext2);
                        svm::issue_ibpb();
                    }
                    // HV-11: arm watchdog when handing off from Slot 1 to Slot 2.
                    let _ = linux_watchdog.arm(2, 1, now_ms);
                    active_slot = 2;
                    vmcb2.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                } else if active_slot == 2 && !slot2_booted {
                    slot2_booted = true;
                    let _ = linux_watchdog.heartbeat(2, 1, now_ms);
                    linux_watchdog.disarm();
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] === Linux Slot 2 PID 1 live VMMCALL -> resuming LIVE Linux Slot 1 (RIP=0x{:x}) ===",
                        vmcb1.rip()
                    );
                    fb_con.set_fg(0x0038_BDF8);
                    let _ = writeln!(
                        fb_con,
                        "\n[HV] === Linux Slot 2 PID 1 VMMCALL -> resuming LIVE Slot 1 ==="
                    );
                    fb_con.set_fg(0x00E2_E8F0);
                    draw_status_bar(pages.gop_fb, 0x0006_B6D4, 5); // Cyan (5): Slot 2 live in RAM -> resuming Slot 1
                    // SAFETY: ring 0, OSFXSR active.
                    unsafe {
                        svm::save_extended_state(&mut ext2);
                        svm::restore_extended_state(&ext1);
                        svm::issue_ibpb();
                    }
                    active_slot = 1;
                    vmcb1.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                } else if slot1_booted && slot2_booted {
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] TWO-LINUX DEMO OK (Slot 1 + Slot 2 both booted & live-swapped under BareSwap AMD-V)!"
                    );
                    fb_con.set_fg(0x004A_DE80);
                    let _ = writeln!(
                        fb_con,
                        "\n[HV] TWO-LINUX DEMO OK (Slot 1 + Slot 2 live round-trip swap)!"
                    );
                    draw_status_bar(pages.gop_fb, 0x0022_C55E, 6); // Green (6): TWO-LINUX LIVE SWAP OK!
                    return;
                }
            }
            exit_codes::SHUTDOWN => {
                // HV-12: a triple fault (e.g. `panic=1 reboot=triple`) is a crash, never
                // a successful boot/yield. Log it and reset the platform.
                let _ = writeln!(
                    uart,
                    "\r\n[HV] FATAL (HV-12): Linux slot {active_slot} triple fault (SHUTDOWN) at rip=0x{rip:x} -> platform reset"
                );
                draw_status_bar(pages.gop_fb, 0x00EF_4444, 7);
                // SAFETY: ring 0, unrecoverable guest state.
                unsafe { svm::platform_reset_cf9() };
            }
            exit_codes::HLT => {
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 1 });
                if active_slot == 1 && !slot1_booted {
                    slot1_booted = true;
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] === Linux Slot 1 booted & yielded (HLT) -> switching to Linux Slot 2 (RIP=0x{:x}) ===",
                        vmcb2.rip()
                    );
                    fb_con.set_fg(0x00FA_CC15);
                    let _ = writeln!(
                        fb_con,
                        "\n[HV] === Linux Slot 1 OK (HLT) -> switching to Linux Slot 2 ==="
                    );
                    fb_con.set_fg(0x00E2_E8F0);
                    draw_status_bar(pages.gop_fb, 0x00EA_B308, 4);
                    // SAFETY: ring 0, OSFXSR active.
                    unsafe {
                        svm::save_extended_state(&mut ext1);
                        svm::restore_extended_state(&ext2);
                        svm::issue_ibpb();
                    }
                    // HV-11: arm watchdog when handing off from Slot 1 to Slot 2.
                    let _ = linux_watchdog.arm(2, 1, now_ms);
                    active_slot = 2;
                    vmcb2.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                } else if active_slot == 2 && !slot2_booted {
                    slot2_booted = true;
                    let _ = linux_watchdog.heartbeat(2, 1, now_ms);
                    linux_watchdog.disarm();
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] === Linux Slot 2 booted & yielded (HLT) -> switching back to Linux Slot 1 ==="
                    );
                    fb_con.set_fg(0x004A_DE80);
                    let _ = writeln!(
                        fb_con,
                        "\n[HV] === Linux Slot 2 OK (HLT) -> switching back to Slot 1 ==="
                    );
                    fb_con.set_fg(0x00E2_E8F0);
                    // SAFETY: ring 0, OSFXSR active.
                    unsafe {
                        svm::save_extended_state(&mut ext2);
                        svm::restore_extended_state(&ext1);
                        svm::issue_ibpb();
                    }
                    active_slot = 1;
                    vmcb1.set_tlb_control(vmcb_ctrl::TLB_FLUSH_ASID);
                } else if slot1_booted && slot2_booted {
                    let _ = writeln!(
                        uart,
                        "\r\n[HV] TWO-LINUX DEMO OK (Slot 1 + Slot 2 both booted & swapped under BareSwap AMD-V)!"
                    );
                    fb_con.set_fg(0x004A_DE80);
                    let _ = writeln!(
                        fb_con,
                        "\n[HV] TWO-LINUX DEMO OK (Slot 1 + Slot 2 both booted & swapped)!"
                    );
                    draw_status_bar(pages.gop_fb, 0x0022_C55E, 6);
                    return;
                }
            }
            _ => {
                let _ = writeln!(
                    uart,
                    "[HV] Linux slot {active_slot} exit code=0x{code:x} rip=0x{rip:x} info1=0x{:x} info2=0x{:x}",
                    vmcb.exitinfo1(),
                    vmcb.exitinfo2()
                );
                fb_con.set_fg(0x00F8_7171);
                let _ = writeln!(
                    fb_con,
                    "\n[HV] EXIT slot={active_slot} code=0x{code:x} rip=0x{rip:x} info1=0x{:x} info2=0x{:x}",
                    vmcb.exitinfo1(),
                    vmcb.exitinfo2()
                );
                draw_status_bar(pages.gop_fb, 0x00EF_4444, 7); // Red (7): unexpected VMEXIT
                // HV-12: controlled reset instead of an endless HLT.
                // SAFETY: ring 0, unrecoverable exit.
                unsafe { svm::platform_reset_cf9() };
            }
        }
    }
    let _ = writeln!(
        uart,
        "[HV] ERROR: Linux scheduler exit budget exceeded -> platform reset"
    );
    fb_con.set_fg(0x00F8_7171);
    let _ = writeln!(fb_con, "\n[HV] ERROR: Linux scheduler exit budget exceeded");
    draw_status_bar(pages.gop_fb, 0x00EF_4444, 8); // Red (8): exit budget exceeded
    // SAFETY: ring 0; HV-12: never park the machine in an endless HLT.
    unsafe { svm::platform_reset_cf9() };
}

/// Read an optional binary file from the ESP into a `LOADER_DATA` buffer.
fn load_esp_optional_blob(rel_path: &str, max_bytes: usize) -> Option<LoadedKernel> {
    let mut fs = uefi::boot::get_image_file_system(uefi::boot::image_handle()).ok()?;
    let mut root = fs.open_volume().ok()?;
    let mut path_buf = [0u16; 64];
    let path = CStr16::from_str_with_buf(rel_path, &mut path_buf).ok()?;
    let handle = root
        .open(path, FileMode::Read, FileAttribute::empty())
        .ok()?;
    let mut file = handle.into_regular_file()?;
    let pages = max_bytes / (PAGE_SIZE as usize);
    let buf_ptr =
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages).ok()?;
    // SAFETY: `buf_ptr` owns `max_bytes` of freshly allocated LOADER_DATA.
    let buf = unsafe { core::slice::from_raw_parts_mut(buf_ptr.as_ptr(), max_bytes) };
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            return None;
        }
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return None,
        }
    }
    log_line(&alloc::format!(
        "[ESP] loaded {rel_path} ({} KiB)",
        total / 1024
    ));
    Some(LoadedKernel {
        pa: buf_ptr.as_ptr() as u64,
        len: total,
    })
}

/// Load an optional `\EFI\BARESWAP\vmlinuz` 64-bit Linux `bzImage` from the
/// ESP into a `LOADER_DATA` buffer before `ExitBootServices`.
fn load_esp_linux_kernel() -> Option<LoadedKernel> {
    let Ok(mut fs) = uefi::boot::get_image_file_system(uefi::boot::image_handle()) else {
        return None;
    };
    let Ok(mut root) = fs.open_volume() else {
        return None;
    };
    let mut path_buf = [0u16; 48];
    let Ok(path) = CStr16::from_str_with_buf(r"EFI\BARESWAP\vmlinuz", &mut path_buf) else {
        return None;
    };
    let Ok(handle) = root.open(path, FileMode::Read, FileAttribute::empty()) else {
        log_line(r"[ESP] no \EFI\BARESWAP\vmlinuz -> running 2-slot HV self-test");
        return None;
    };
    let mut file = handle.into_regular_file()?;

    let pages = MAX_LINUX_KERNEL_BYTES / (PAGE_SIZE as usize);
    let Ok(buf_ptr) =
        uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
    else {
        log_err("[ESP] failed to allocate 16 MiB buffer for vmlinuz");
        return None;
    };
    // SAFETY: `buf_ptr` owns `MAX_LINUX_KERNEL_BYTES` of freshly allocated LOADER_DATA.
    let buf = unsafe { core::slice::from_raw_parts_mut(buf_ptr.as_ptr(), MAX_LINUX_KERNEL_BYTES) };

    let mut total = 0usize;
    loop {
        if total == buf.len() {
            log_err("[ESP] vmlinuz exceeds 16 MiB limit");
            return None;
        }
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => {
                log_err(r"[ESP] failed while reading \EFI\BARESWAP\vmlinuz");
                return None;
            }
        }
    }

    match parse_bzimage(&buf[..total]) {
        Ok(info) => {
            log_line(&alloc::format!(
                "[ESP] loaded Linux bzImage ({} KiB, proto=0x{:x}, align=0x{:x}, init={} MiB)",
                total / 1024,
                info.version,
                info.kernel_alignment,
                info.init_size / (1024 * 1024)
            ));
            Some(LoadedKernel {
                pa: buf_ptr.as_ptr() as u64,
                len: total,
            })
        }
        Err(err) => {
            log_err(&alloc::format!(
                "[ESP] invalid Linux bzImage header: {err:?}"
            ));
            None
        }
    }
}

/// Shared SMP bring-up state passed to UEFI `MP_SERVICES::StartupAllAPs`.
struct ApBringupContext {
    per_cpu: *const PerCpuPages,
    count: usize,
    next_idx: AtomicUsize,
    ready: AtomicUsize,
}

/// UEFI MP Services procedure executed on each Application Processor (AP) to
/// enable AMD-V SVM (`EFER.SVME` + dedicated per-CPU `MSR_VM_HSAVE_PA`).
extern "efiapi" fn ap_enable_svm_proc(arg: *mut core::ffi::c_void) {
    if arg.is_null() {
        return;
    }
    // SAFETY: `arg` points to a live `ApBringupContext` on the BSP stack for
    // the synchronous duration of `startup_all_aps`.
    let ctx = unsafe { &*(arg as *const ApBringupContext) };
    let idx = ctx.next_idx.fetch_add(1, Ordering::AcqRel);
    if idx >= ctx.count {
        return;
    }
    // SAFETY: `idx < ctx.count` is within the `per_cpu` slice owned by BSP.
    let pages = unsafe { *ctx.per_cpu.add(idx) };
    // SAFETY: AP is running in ring 0 with its own dedicated 4 KiB HSAVE page.
    if unsafe { svm::enable_svm(pages.hsave_pa) }.is_ok() {
        ctx.ready.fetch_add(1, Ordering::AcqRel);
    }
}

/// Enable AMD-V SVM on all Application Processors via `EFI_MP_SERVICES_PROTOCOL`.
fn bring_up_ap_svm(per_cpu: &[PerCpuPages]) -> usize {
    if per_cpu.len() <= 1 {
        return 0;
    }
    let Ok(handle) = uefi::boot::get_handle_for_protocol::<MpServices>() else {
        return 0;
    };
    let Ok(mp) = uefi::boot::open_protocol_exclusive::<MpServices>(handle) else {
        return 0;
    };
    let mut ctx = ApBringupContext {
        per_cpu: per_cpu.as_ptr(),
        count: per_cpu.len(),
        next_idx: AtomicUsize::new(1), // index 0 is BSP
        ready: AtomicUsize::new(0),
    };
    // SAFETY: `ap_enable_svm_proc` only reads `ctx.per_cpu` and atomically
    // updates `ctx.next_idx`/`ctx.ready` while `startup_all_aps` blocks BSP.
    let _ = mp.startup_all_aps(
        false,
        ap_enable_svm_proc,
        (&raw mut ctx).cast::<core::ffi::c_void>(),
        None,
        None,
    );
    ctx.ready.load(Ordering::Acquire)
}

/// Full device path of `file` on the volume behind `volume` (BOOT-06).
fn file_device_path<'a>(
    volume: uefi::Handle,
    file: &CStr16,
    storage: &'a mut [core::mem::MaybeUninit<u8>],
) -> Option<&'a uefi::proto::device_path::DevicePath> {
    use uefi::boot::{OpenProtocolAttributes, OpenProtocolParams};
    use uefi::proto::device_path::DevicePath;
    use uefi::proto::device_path::build::{self, DevicePathBuilder};
    // SAFETY: `GetProtocol` takes no ownership; the handle stays valid during the
    // call and every node is copied into `storage` before the scope ends.
    let vol_dp = unsafe {
        uefi::boot::open_protocol::<DevicePath>(
            OpenProtocolParams {
                handle: volume,
                agent: uefi::boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .ok()?;
    let mut builder = DevicePathBuilder::with_buf(storage);
    for node in vol_dp.node_iter() {
        builder = builder.push(&node).ok()?;
    }
    builder = builder
        .push(&build::media::FilePath { path_name: file })
        .ok()?;
    builder.finalize().ok()
}

/// Attempt to chainload an existing UEFI OS bootloader (from `preferred_path`
/// or standard ESP locations across all mounted FAT volumes) via
/// `BootServices::load_image` + `start_image`.
fn chainload_fallback_os<'a>(
    preferred_path: Option<&'a str>,
    boot_log: &mut BootLogBuffer,
) -> Option<&'a str> {
    const FALLBACK_CANDIDATES: [&str; 4] = [
        r"EFI\Microsoft\Boot\bootmgfw.efi",
        r"EFI\systemd\systemd-bootx64.efi",
        r"EFI\ubuntu\grubx64.efi",
        r"EFI\BOOT\BOOTx64.efi.opencore.bak",
    ];
    // BOOT-05: cap chainloaded image at 16 MiB and block self-recursion.
    const MAX_CHAINLOAD_EFI_BYTES: usize = 16 * 1024 * 1024;
    let handles =
        uefi::boot::locate_handle_buffer(SearchType::from_proto::<SimpleFileSystem>()).ok()?;

    // BOOT-05: capture our own LoadedImage base/PE header bytes so we never
    // self-chainload even when installed as `\EFI\BOOT\BOOTX64.EFI`.
    let self_header: Option<[u8; 64]> =
        uefi::boot::open_protocol_exclusive::<LoadedImage>(uefi::boot::image_handle())
            .ok()
            .and_then(|img| {
                let (ptr, size) = img.info();
                if ptr.is_null() || size < 64 {
                    return None;
                }
                let mut hdr = [0u8; 64];
                // SAFETY: `LoadedImage::info()` guarantees at least `size >= 64` readable bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(ptr.cast::<u8>(), hdr.as_mut_ptr(), 64);
                }
                Some(hdr)
            });

    let mut try_path = |rel_path: &str| -> bool {
        let mut lower_buf = [0u8; 128];
        let lower_len = rel_path.len().min(lower_buf.len());
        for (i, b) in rel_path.bytes().take(lower_len).enumerate() {
            lower_buf[i] = b.to_ascii_lowercase();
        }
        let Ok(lower_str) = core::str::from_utf8(&lower_buf[..lower_len]) else {
            return false;
        };
        if lower_str.contains("bareswap") {
            return false;
        }
        let mut path_buf = [0u16; 128];
        let Ok(cpath) = CStr16::from_str_with_buf(rel_path, &mut path_buf) else {
            return false;
        };
        for &handle in handles.iter() {
            let Ok(mut fs) = uefi::boot::open_protocol_exclusive::<SimpleFileSystem>(handle) else {
                continue;
            };
            let Ok(mut root) = fs.open_volume() else {
                continue;
            };
            let Ok(file_handle) = root.open(cpath, FileMode::Read, FileAttribute::empty()) else {
                continue;
            };
            let Some(mut reg) = file_handle.into_regular_file() else {
                continue;
            };
            let mut image_bytes = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match reg.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if image_bytes.len().saturating_add(n) > MAX_CHAINLOAD_EFI_BYTES {
                            image_bytes.clear();
                            break;
                        }
                        image_bytes.extend_from_slice(&chunk[..n]);
                    }
                    Err(_) => {
                        image_bytes.clear();
                        break;
                    }
                }
            }
            if image_bytes.is_empty() {
                continue;
            }
            // BOOT-05: skip self-image if PE DOS/COFF header matches our running image.
            if let Some(ref own_hdr) = self_header
                && image_bytes.len() >= 64
                && image_bytes[..64] == own_hdr[..]
            {
                continue;
            }
            log_line(&alloc::format!(
                "[GUARD] chainloading {rel_path} ({} KiB)",
                image_bytes.len() / 1024
            ));
            let _ = writeln!(boot_log, "chainload_attempt={rel_path}");
            // BOOT-06: pass the full volume + file device path so the loader's
            // `LoadedImage.DeviceHandle` / `FilePath` identify its own partition.
            let mut dp_storage = [core::mem::MaybeUninit::<u8>::uninit(); 512];
            // Media FilePath nodes are absolute (`\EFI\...`); the loader derives
            // its own directory (e.g. bootmgr -> BCD) from it.
            let mut abs_buf = [0u16; 130];
            let mut abs_text = alloc::string::String::with_capacity(rel_path.len() + 1);
            abs_text.push('\\');
            abs_text.push_str(rel_path.trim_start_matches('\\'));
            let Ok(abs_path) = CStr16::from_str_with_buf(&abs_text, &mut abs_buf) else {
                continue;
            };
            let Some(full_dp) = file_device_path(handle, abs_path, &mut dp_storage) else {
                let _ = writeln!(boot_log, "chainload_skip_no_device_path={rel_path}");
                continue;
            };
            let Ok(child) = uefi::boot::load_image(
                uefi::boot::image_handle(),
                LoadImageSource::FromBuffer {
                    buffer: &image_bytes,
                    file_path: Some(full_dp),
                },
            ) else {
                continue;
            };
            if uefi::boot::start_image(child).is_ok() {
                return true;
            }
        }
        false
    };

    if let Some(p) = preferred_path
        && try_path(p)
    {
        return Some(p);
    }
    FALLBACK_CANDIDATES.into_iter().find(|&cand| try_path(cand))
}

/// Safe-key window: long enough for a human to react to the prompt (BOOT-09).
const SAFE_KEY_WINDOW_STEPS: u32 = 20;
const SAFE_KEY_STEP_MS: u64 = 100;

/// Poll UEFI `SimpleTextInput` for the `Esc` safe-key escape hatch over a
/// 2-second window (BOOT-09). Firmware key repeat turns a held key into a
/// stream of key events, so "hold Esc while booting" works too.
fn poll_safe_key() -> bool {
    log_line("[GUARD] Press or hold Esc within 2 s to bypass the hypervisor...");
    for step in 0..SAFE_KEY_WINDOW_STEPS {
        let pressed = uefi::system::with_stdin(|stdin| {
            let mut saw_esc = false;
            for _ in 0..16 {
                match stdin.read_key() {
                    Ok(Some(Key::Special(ScanCode::ESCAPE))) => saw_esc = true,
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            saw_esc
        });
        if pressed {
            return true;
        }
        if step + 1 < SAFE_KEY_WINDOW_STEPS {
            uefi::boot::stall(core::time::Duration::from_millis(SAFE_KEY_STEP_MS));
        }
    }
    false
}

/// Resident backing pointers for `bareswap_exit_boot_services_hook`.
#[derive(Clone, Copy)]
struct ExitBsHookState {
    hsave_pa: u64,
    host_vmcb_pa: u64,
    vmcb1_pa: u64,
    per_cpu_base_pa: u64,
    per_cpu_bytes: u64,
    iopm_pa: u64,
    msrpm_pa: u64,
    npt_pool_pa: u64,
    hv_stack_top_pa: u64,
    hv_stack_base_pa: u64,
    hv_stack_bytes: u64,
    host_tables_pa: u64,
    host_tables_bytes: u64,
    ist1_stack_top_pa: u64,
    hv_image_base_pa: u64,
    hv_image_bytes: u64,
    host_cr3_pa: u64,
    gop_fb: Option<GopFb>,
}

type RawExitBootServicesFn =
    unsafe extern "efiapi" fn(*mut core::ffi::c_void, usize) -> uefi::Status;

type RawGetMemoryMapFn = unsafe extern "efiapi" fn(
    *mut usize,
    *mut uefi::mem::memory_map::MemoryDescriptor,
    *mut usize,
    *mut usize,
    *mut u32,
) -> uefi::Status;

static ORIG_GET_MEMORY_MAP: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(core::ptr::null_mut());
/// HV image range reported as `EfiReservedMemoryType` to the OS loader (HV-01).
static HV_IMAGE_RESERVE_BASE: AtomicU64 = AtomicU64::new(0);
static HV_IMAGE_RESERVE_BYTES: AtomicU64 = AtomicU64::new(0);
/// Extra descriptors requested on top of the firmware's size so one split
/// of the image range always fits.
const MEMMAP_SPLIT_SLACK_DESCS: usize = 4;

/// `GetMemoryMap` hook for real-OS Blue-Pill mode (HV-01): every memory map
/// the OS loader receives reports the hypervisor image as
/// `EfiReservedMemoryType` instead of reclaimable `EfiLoaderCode`, so the OS
/// never reuses the resident hypervisor's code and statics. The firmware's
/// map key is unchanged, so `ExitBootServices(map_key)` still validates.
unsafe extern "efiapi" fn bareswap_get_memory_map_hook(
    size: *mut usize,
    map: *mut uefi::mem::memory_map::MemoryDescriptor,
    key: *mut usize,
    desc_size: *mut usize,
    desc_version: *mut u32,
) -> uefi::Status {
    let orig_ptr = ORIG_GET_MEMORY_MAP.load(Ordering::Acquire);
    if orig_ptr.is_null() || size.is_null() {
        return uefi::Status::INVALID_PARAMETER;
    }
    // SAFETY: `orig_ptr` was saved from `BootServices.get_memory_map`.
    let orig: RawGetMemoryMapFn = unsafe { core::mem::transmute(orig_ptr) };
    // SAFETY: `size` checked non-null; the caller owns it.
    let capacity = unsafe { *size };
    // SAFETY: forwarding the caller's arguments unchanged.
    let status = unsafe { orig(size, map, key, desc_size, desc_version) };
    let ds = if desc_size.is_null() {
        0
    } else {
        unsafe { *desc_size }
    };
    if status == uefi::Status::BUFFER_TOO_SMALL {
        // SAFETY: `size` is valid; leave room for the split descriptors.
        unsafe { *size += MEMMAP_SPLIT_SLACK_DESCS * ds };
        return status;
    }
    if status != uefi::Status::SUCCESS || map.is_null() || ds == 0 {
        return status;
    }
    let base = HV_IMAGE_RESERVE_BASE.load(Ordering::Acquire);
    let bytes = HV_IMAGE_RESERVE_BYTES.load(Ordering::Acquire);
    if bytes == 0 {
        return status;
    }
    // SAFETY: firmware filled `*size` bytes of the caller's `capacity`-byte buffer.
    let buf = unsafe { core::slice::from_raw_parts_mut(map.cast::<u8>(), capacity) };
    match bareswap_hv::efi_memmap::reserve_range_in_memory_map(
        buf,
        unsafe { *size },
        ds,
        base,
        bytes,
    ) {
        Ok(new_size) => {
            // SAFETY: `size` is valid.
            unsafe { *size = new_size };
            status
        }
        Err(bareswap_hv::efi_memmap::MemMapError::BufferTooSmall(need)) => {
            // SAFETY: `size` is valid; the OS retries with a larger buffer.
            unsafe { *size = need + MEMMAP_SPLIT_SLACK_DESCS * ds };
            uefi::Status::BUFFER_TOO_SMALL
        }
        // Never hand the OS a map that still marks the HV image as free.
        Err(bareswap_hv::efi_memmap::MemMapError::Invalid) => uefi::Status::DEVICE_ERROR,
    }
}

static ORIG_EXIT_BOOT_SERVICES: AtomicPtr<core::ffi::c_void> =
    AtomicPtr::new(core::ptr::null_mut());
static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static mut EXIT_BS_HOOK_STATE: ExitBsHookState = ExitBsHookState {
    hsave_pa: 0,
    host_vmcb_pa: 0,
    vmcb1_pa: 0,
    per_cpu_base_pa: 0,
    per_cpu_bytes: 0,
    iopm_pa: 0,
    msrpm_pa: 0,
    npt_pool_pa: 0,
    hv_stack_top_pa: 0,
    hv_stack_base_pa: 0,
    hv_stack_bytes: 0,
    host_tables_pa: 0,
    host_tables_bytes: 0,
    ist1_stack_top_pa: 0,
    hv_image_base_pa: 0,
    hv_image_bytes: 0,
    host_cr3_pa: 0,
    gop_fb: None,
};
static mut RESIDENT_BP_CTX: BluepillContext = BluepillContext {
    guest_vmcb_pa: 0,
    host_vmcb_pa: 0,
    regs: GuestRegs {
        rbx: 0,
        rcx: 0,
        rdx: 0,
        rsi: 0,
        rdi: 0,
        rbp: 0,
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    },
    resume_rip: 0,
    resume_rsp: 0,
    resume_rflags: 0,
    user_data: 0,
};

/// Resident hypervisor VMEXIT loop for a Blue-Pilled real UEFI OS (Slot 1).
extern "sysv64" fn resident_os_host_loop(ctx_ptr: *mut BluepillContext) -> ! {
    // SAFETY: `ctx_ptr` and `EXIT_BS_HOOK_STATE` are static backing memory.
    let ctx = unsafe { &mut *ctx_ptr };
    let st = unsafe { core::ptr::read(&raw const EXIT_BS_HOOK_STATE) };

    // HV-01: switch onto dedicated RESERVED host CR3 + GDT/TSS64/IDT with IST1
    // and non-resetting watchdog vector `WATCHDOG_IRQ_VECTOR` in REAL mode too.
    if st.host_cr3_pa != 0 {
        // SAFETY: `host_cr3_pa` owns 6 pinned RESERVED pages; ring 0, IF=0.
        unsafe {
            let cr3_pa = if svm::cpu_supports_1gib_pages() {
                let pml4 = &mut *(st.host_cr3_pa as *mut PageTable);
                let pdpt = &mut *((st.host_cr3_pa + PAGE_SIZE) as *mut PageTable);
                let cr3 = build_host_identity_cr3_1gib(
                    pml4,
                    pdpt,
                    st.host_cr3_pa,
                    st.host_cr3_pa + PAGE_SIZE,
                );
                if let Some(fb) = st.gop_fb {
                    let high_pdpt_pa = st.host_cr3_pa + 2 * PAGE_SIZE;
                    let high_pdpt = &mut *(high_pdpt_pa as *mut PageTable);
                    map_host_cr3_high_1gib(pml4, high_pdpt, high_pdpt_pa, fb.base);
                }
                cr3
            } else {
                let tables = &mut *(st.host_cr3_pa as *mut [PageTable; 6]);
                build_host_identity_cr3_2mib(tables, st.host_cr3_pa)
            };
            host_env::load_host_cr3(cr3_pa);
        }
    }
    if st.host_tables_pa != 0 {
        // SAFETY: `host_tables_pa` owns pinned RESERVED memory; ring 0, IF=0.
        unsafe {
            let host_tables = &mut *(st.host_tables_pa as *mut HostDescriptorTables);
            host_tables.init(st.ist1_stack_top_pa, host_env::host_default_isr_addr());
            host_tables.set_idt_gate(
                host_env::WATCHDOG_IRQ_VECTOR,
                host_env::host_watchdog_isr_addr(),
                0,
                false,
            );
            host_tables.load();
        }
    }
    // NEW-14: in REAL single-OS mode, do NOT reprogram the OS's Local APIC timer.

    // HV-02: build protected ranges BEFORE mapping NPT so protected pages are
    // NEVER mapped into the REAL-mode guest NPT.
    let mut hv_protected = ProtectedRanges::new();
    let mut prot_ok = true;
    prot_ok &= hv_protected.add(st.per_cpu_base_pa, st.per_cpu_bytes);
    prot_ok &= hv_protected.add(st.iopm_pa, 3 * PAGE_SIZE);
    prot_ok &= hv_protected.add(st.msrpm_pa, 2 * PAGE_SIZE);
    prot_ok &= hv_protected.add(st.npt_pool_pa, (NPT_POOL_PAGES as u64) * PAGE_SIZE);
    prot_ok &= hv_protected.add(st.hv_stack_base_pa, st.hv_stack_bytes);
    prot_ok &= hv_protected.add(st.host_tables_pa, st.host_tables_bytes);
    if st.host_cr3_pa != 0 {
        prot_ok &= hv_protected.add(st.host_cr3_pa, 6 * PAGE_SIZE);
    }
    if st.hv_image_base_pa != 0 && st.hv_image_bytes != 0 {
        prot_ok &= hv_protected.add(st.hv_image_base_pa, st.hv_image_bytes);
    }
    prot_ok &= hv_protected.add(0xFED8_0000, 0x2000);
    if !prot_ok {
        // SAFETY: ring 0, fail-closed reset on ProtectedRanges overflow.
        unsafe { svm::platform_reset_cf9() };
    }

    // Build a 4 GiB identity NPT skipping any 2 MiB chunk that overlaps
    // `hv_protected` (non-protected 4 KiB neighbors map lazily on #NPF, HV-02).
    let npt_frames = unsafe {
        core::slice::from_raw_parts_mut(st.npt_pool_pa as *mut PageTable, NPT_POOL_PAGES)
    };
    let mut pool = NptPool::new(npt_frames, st.npt_pool_pa);
    let Ok(npt_root) = create_root(&mut pool) else {
        draw_status_bar(st.gop_fb, 0x00EF_4444, 5);
        // SAFETY: ring 0, fatal NPT root alloc failure -> cold reset (HV-12).
        unsafe { svm::platform_reset_cf9() };
    };
    let mut addr = 0u64;
    while addr < 0x1_0000_0000 {
        if !hv_protected.overlaps(addr, 0x20_0000)
            && map_identity_range(&mut pool, npt_root, addr, 0x20_0000, GUEST_RAM_FLAGS).is_err()
        {
            draw_status_bar(st.gop_fb, 0x00EF_4444, 5);
            // SAFETY: ring 0, fatal NPT init failure -> cold reset (HV-12).
            unsafe { svm::platform_reset_cf9() };
        }
        addr += 0x20_0000;
    }

    let host = unsafe { svm::capture_host_state() };
    let vmcb = unsafe { &mut *(ctx.guest_vmcb_pa as *mut Vmcb) };
    bluepill::init_bluepill_vmcb(
        vmcb,
        &host,
        ctx.resume_rip,
        ctx.resume_rsp,
        ctx.resume_rflags,
        npt_root.phys,
        1,
        st.iopm_pa,
        st.msrpm_pa,
    );
    // HV-21: keep the OS's own PAT (memory types) instead of the reset default.
    // SAFETY: ring 0, IA32_PAT is architectural.
    vmcb.set_g_pat(unsafe { svm::rdmsr(msr::IA32_PAT) });
    unsafe { svm::vmsave(ctx.guest_vmcb_pa) };
    draw_status_bar(st.gop_fb, 0x0022_C55E, 6); // Green: real OS running inside AMD-V Slot 1

    loop {
        // SAFETY: ring 0, IF=0, SVM enabled, distinct guest/host VMCBs.
        unsafe { svm::vmrun_full(ctx.guest_vmcb_pa, ctx.host_vmcb_pa, &mut ctx.regs) };
        let code = vmcb.exitcode();
        let rip = vmcb.rip();
        let nrip = vmcb.nrip();
        let rax = vmcb.rax();

        match code {
            exit_codes::INTR | exit_codes::NMI => {
                // NEW-14 / HV-11: preemptive LAPIC NMI watchdog exit (NMI is consumed
                // cleanly on host IDT vector 2 / IST1 via `iretq`; watchdog already ticked).
            }
            exit_codes::CPUID => {
                let leaf = rax as u32;
                let subleaf = ctx.regs.rcx as u32;
                let host_cpuid = svm::cpuid_count(leaf, subleaf);
                let filtered = svm::filter_cpuid(leaf, subleaf, host_cpuid, 1, 0);
                vmcb.set_rax(u64::from(filtered.eax));
                ctx.regs.rbx = u64::from(filtered.ebx);
                ctx.regs.rcx = u64::from(filtered.ecx);
                ctx.regs.rdx = u64::from(filtered.edx);
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            exit_codes::MSR => {
                let is_write = vmcb.exitinfo1() != 0;
                let msr_id = ctx.regs.rcx as u32;
                let write_val = (ctx.regs.rdx << 32) | (rax & 0xFFFF_FFFF);
                if is_write {
                    // HV-09: filter platform MSR writes instead of injecting #GP.
                    // SAFETY: ring 0; SYSCFG and HWCR exist on every AMD64 CPU.
                    let current = match msr_id {
                        msr::SYSCFG | msr::HWCR => unsafe { svm::rdmsr(msr_id) },
                        _ => 0,
                    };
                    match svm::real_os_platform_msr_write(msr_id, write_val, current) {
                        svm::PlatformMsrWrite::NotPlatform => {}
                        svm::PlatformMsrWrite::Ignore => {
                            vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
                            continue;
                        }
                        svm::PlatformMsrWrite::Write(v) => {
                            // SAFETY: only allow-listed benign bits differ from hardware.
                            unsafe { svm::wrmsr(msr_id, v) };
                            vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
                            continue;
                        }
                    }
                }
                match svm::emulate_msr_with_cr0(
                    msr_id,
                    is_write,
                    write_val,
                    vmcb.efer(),
                    vmcb.cr0(),
                ) {
                    MsrAction::ReturnValue(val) => {
                        vmcb.set_rax(val & 0xFFFF_FFFF);
                        ctx.regs.rdx = val >> 32;
                    }
                    MsrAction::UpdateEfer(new_efer) => vmcb.set_efer(new_efer),
                    MsrAction::InjectGp => {
                        vmcb.inject_exception(13, Some(0));
                        continue;
                    }
                    MsrAction::IgnoreWrite => {}
                    MsrAction::Passthrough => {
                        // NEW-13: execute allowed passthrough MSR access in REAL mode.
                        // SAFETY: ring 0, MSR was explicitly permitted by `emulate_msr_with_cr0`.
                        if is_write {
                            unsafe { svm::wrmsr(msr_id, write_val) };
                        } else {
                            let val = unsafe { svm::rdmsr(msr_id) };
                            vmcb.set_rax(val & 0xFFFF_FFFF);
                            ctx.regs.rdx = val >> 32;
                        }
                    }
                }
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            c if exit_codes::is_forbidden_svm_instr(c) => {
                // HV-03: inject #UD on nested SVM instructions.
                vmcb.inject_exception(6, None);
            }
            exit_codes::NPF => {
                let fault_pa = vmcb.exitinfo2();
                if fault_pa >= (1u64 << 48) || hv_protected.contains(fault_pa) {
                    vmcb.inject_exception(13, Some(0));
                } else {
                    let page_2m = fault_pa & !0x1F_FFFF;
                    let page_4k = fault_pa & !0xFFF;
                    let res = if hv_protected.overlaps(page_2m, 0x20_0000) {
                        map_page_4k(&mut pool, npt_root, page_4k, page_4k, GUEST_RAM_FLAGS)
                    } else {
                        match map_identity_range(
                            &mut pool,
                            npt_root,
                            page_2m,
                            0x20_0000,
                            GUEST_RAM_FLAGS,
                        ) {
                            Err(bareswap_hv::npt::MapError::SmallPageConflict) => {
                                map_page_4k(&mut pool, npt_root, page_4k, page_4k, GUEST_RAM_FLAGS)
                            }
                            other => other,
                        }
                    };
                    if res.is_err() {
                        vmcb.inject_exception(13, Some(0));
                    }
                }
            }
            exit_codes::VMMCALL => {
                // HV-16: reject VMMCALL from guest ring 3 (CPL != 0).
                if vmcb.cpl() != 0 {
                    vmcb.inject_exception(6, None);
                } else {
                    vmcb.set_rip(if nrip != 0 { nrip } else { rip + 3 });
                }
            }
            exit_codes::HLT => {
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 1 });
            }
            _ => {
                // HV-12: trigger platform reset on fatal SHUTDOWN/INVALID instead of infinite HLT.
                draw_status_bar(st.gop_fb, 0x00EF_4444, 7);
                // SAFETY: ring 0, fatal unrecoverable guest/VMCB exit.
                unsafe { svm::platform_reset_cf9() };
            }
        }
    }
}

/// Intercepted `EFI_BOOT_SERVICES.ExitBootServices` entry point.
///
/// Forwards directly to firmware first; once firmware returns `EFI_SUCCESS`,
/// transparently transitions the calling OS into AMD-V Slot 1 via
/// [`bluepill::bluepill_enter`] and returns `EFI_SUCCESS` inside guest mode.
unsafe extern "efiapi" fn bareswap_exit_boot_services_hook(
    image_handle: *mut core::ffi::c_void,
    map_key: usize,
) -> uefi::Status {
    let orig_ptr = ORIG_EXIT_BOOT_SERVICES.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return uefi::Status::UNSUPPORTED;
    }
    // SAFETY: `orig_ptr` was saved from `BootServices.exit_boot_services`.
    let orig: RawExitBootServicesFn = unsafe { core::mem::transmute(orig_ptr) };
    let status = unsafe { orig(image_handle, map_key) };
    if status != uefi::Status::SUCCESS {
        // Firmware rejected stale map_key (normal retry path for Windows/Linux).
        return status;
    }
    if HOOK_ACTIVE.swap(false, Ordering::AcqRel) {
        // SAFETY: ring 0, BootServices exited, BSP owns static hook state.
        unsafe {
            svm::cli();
            let st = core::ptr::read(&raw const EXIT_BS_HOOK_STATE);
            if svm::enable_svm(st.hsave_pa).is_ok() {
                let ctx_ptr = &raw mut RESIDENT_BP_CTX;
                (*ctx_ptr).guest_vmcb_pa = st.vmcb1_pa;
                (*ctx_ptr).host_vmcb_pa = st.host_vmcb_pa;
                let _ = bluepill::bluepill_enter(
                    &mut *ctx_ptr,
                    st.hv_stack_top_pa,
                    resident_os_host_loop,
                );
            }
        }
    }
    uefi::Status::SUCCESS
}

/// Patch `EFI_BOOT_SERVICES.ExitBootServices` in the UEFI System Table and
/// recompute `BootServices.header.crc32`.
fn install_exit_boot_services_hook(pages: &BackingPages) -> bool {
    let Some(st_ptr) = uefi::table::system_table_raw() else {
        return false;
    };
    // SAFETY: called on BSP before `ExitBootServices` with valid UEFI System Table.
    unsafe {
        let bs = (*st_ptr.as_ptr()).boot_services;
        if bs.is_null() {
            return false;
        }
        EXIT_BS_HOOK_STATE = ExitBsHookState {
            hsave_pa: pages.hsave_pa,
            host_vmcb_pa: pages.host_vmcb_pa,
            vmcb1_pa: pages.vmcb1_pa,
            per_cpu_base_pa: pages.per_cpu_base_pa,
            per_cpu_bytes: pages.per_cpu_bytes,
            iopm_pa: pages.iopm_pa,
            msrpm_pa: pages.msrpm_pa,
            npt_pool_pa: pages.npt_pool_pa,
            hv_stack_top_pa: pages.hv_stack_top_pa,
            hv_stack_base_pa: pages.hv_stack_base_pa,
            hv_stack_bytes: pages.hv_stack_bytes,
            host_tables_pa: pages.host_tables_pa,
            host_tables_bytes: pages.host_tables_bytes,
            ist1_stack_top_pa: pages.ist1_stack_top_pa,
            hv_image_base_pa: pages.hv_image_base_pa,
            hv_image_bytes: pages.hv_image_bytes,
            host_cr3_pa: pages.host_cr3_pa,
            gop_fb: pages.gop_fb,
        };
        let orig = (*bs).exit_boot_services as *mut core::ffi::c_void;
        ORIG_EXIT_BOOT_SERVICES.store(orig, Ordering::Release);
        (*bs).exit_boot_services = bareswap_exit_boot_services_hook;
        // HV-01: report the HV image as reserved in every map the OS loader reads.
        HV_IMAGE_RESERVE_BASE.store(pages.hv_image_base_pa, Ordering::Release);
        HV_IMAGE_RESERVE_BYTES.store(pages.hv_image_bytes, Ordering::Release);
        let orig_gmm = (*bs).get_memory_map as *mut core::ffi::c_void;
        ORIG_GET_MEMORY_MAP.store(orig_gmm, Ordering::Release);
        (*bs).get_memory_map = bareswap_get_memory_map_hook;
        (*bs).header.crc = 0;
        let hdr_size = (*bs).header.size as usize;
        if (24..=4096).contains(&hdr_size) {
            let raw_bytes = core::slice::from_raw_parts(bs.cast::<u8>(), hdr_size);
            (*bs).header.crc = bootguard::crc32(raw_bytes);
        }
        HOOK_ACTIVE.store(true, Ordering::Release);
    }
    true
}

/// Restore `EFI_BOOT_SERVICES.ExitBootServices` and recompute CRC32 (BOOT-01).
fn uninstall_exit_boot_services_hook() {
    if !HOOK_ACTIVE.swap(false, Ordering::AcqRel) {
        return;
    }
    let orig_ptr = ORIG_EXIT_BOOT_SERVICES.load(Ordering::Acquire);
    let Some(st_ptr) = uefi::table::system_table_raw() else {
        return;
    };
    if orig_ptr.is_null() {
        return;
    }
    // SAFETY: called on BSP before ExitBootServices with saved original pointer.
    unsafe {
        let bs = (*st_ptr.as_ptr()).boot_services;
        if bs.is_null() {
            return;
        }
        let orig: RawExitBootServicesFn = core::mem::transmute(orig_ptr);
        (*bs).exit_boot_services = orig;
        let orig_gmm_ptr = ORIG_GET_MEMORY_MAP.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !orig_gmm_ptr.is_null() {
            let orig_gmm: RawGetMemoryMapFn = core::mem::transmute(orig_gmm_ptr);
            (*bs).get_memory_map = orig_gmm;
        }
        (*bs).header.crc = 0;
        let hdr_size = (*bs).header.size as usize;
        if (24..=4096).contains(&hdr_size) {
            let raw_bytes = core::slice::from_raw_parts(bs.cast::<u8>(), hdr_size);
            (*bs).header.crc = bootguard::crc32(raw_bytes);
        }
    }
}

/// Backing state passed to the Blue-Pill self-test host VMEXIT loop.
struct BluepillTestState {
    uart_ptr: *mut bareswap_hv::com::Uart,
    iopm_pa: u64,
    msrpm_pa: u64,
    npt_pool_pa: u64,
    gop_fb: Option<GopFb>,
}

/// Resident host VMEXIT loop for the live Blue-Pill transition proof.
extern "sysv64" fn bluepill_test_host_loop(ctx_ptr: *mut BluepillContext) -> ! {
    // SAFETY: `ctx_ptr` and `user_data` point to live stack/backing frames.
    let ctx = unsafe { &mut *ctx_ptr };
    let st = unsafe { &*(ctx.user_data as *const BluepillTestState) };
    let uart = unsafe { &mut *st.uart_ptr };

    // Build a 4 GiB identity NPT (2 MiB huge pages) for the live UEFI guest.
    // SAFETY: `npt_pool_pa` owns `NPT_POOL_PAGES` contiguous 4 KiB frames.
    let npt_frames = unsafe {
        core::slice::from_raw_parts_mut(st.npt_pool_pa as *mut PageTable, NPT_POOL_PAGES)
    };
    let mut pool = NptPool::new(npt_frames, st.npt_pool_pa);
    let Ok(bp_npt) = create_root(&mut pool) else {
        let _ = writeln!(uart, "[HV] ERROR: Blue-Pill NPT root alloc failed");
        loop {
            unsafe { svm::hlt() };
        }
    };
    if map_identity_range(&mut pool, bp_npt, 0, 0x1_0000_0000, GUEST_RAM_FLAGS).is_err() {
        let _ = writeln!(uart, "[HV] ERROR: Blue-Pill 4 GiB NPT map failed");
        loop {
            unsafe { svm::hlt() };
        }
    }

    // SAFETY: ring 0 in 64-bit long mode, valid guest VMCB.
    let host = unsafe { svm::capture_host_state() };
    let vmcb = unsafe { &mut *(ctx.guest_vmcb_pa as *mut Vmcb) };
    bluepill::init_bluepill_vmcb(
        vmcb,
        &host,
        ctx.resume_rip,
        ctx.resume_rsp,
        ctx.resume_rflags,
        bp_npt.phys,
        3,
        st.iopm_pa,
        st.msrpm_pa,
    );
    // HV-21: keep the OS's own PAT (memory types) instead of the reset default.
    // SAFETY: ring 0, IA32_PAT is architectural.
    vmcb.set_g_pat(unsafe { svm::rdmsr(msr::IA32_PAT) });
    unsafe { svm::vmsave(ctx.guest_vmcb_pa) };

    for _ in 0..1024u32 {
        // SAFETY: ring 0, IF=0, SVM enabled, distinct guest/host VMCBs.
        unsafe { svm::vmrun_full(ctx.guest_vmcb_pa, ctx.host_vmcb_pa, &mut ctx.regs) };
        let code = vmcb.exitcode();
        let rip = vmcb.rip();
        let nrip = vmcb.nrip();
        let rax = vmcb.rax();

        match code {
            exit_codes::INTR => {}
            exit_codes::CPUID => {
                let leaf = rax as u32;
                let subleaf = ctx.regs.rcx as u32;
                let host_cpuid = svm::cpuid_count(leaf, subleaf);
                let filtered = svm::filter_cpuid(leaf, subleaf, host_cpuid, 1, 0);
                vmcb.set_rax(u64::from(filtered.eax));
                ctx.regs.rbx = u64::from(filtered.ebx);
                ctx.regs.rcx = u64::from(filtered.ecx);
                ctx.regs.rdx = u64::from(filtered.edx);
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            exit_codes::MSR => {
                let is_write = vmcb.exitinfo1() != 0;
                let msr_id = ctx.regs.rcx as u32;
                let write_val = (ctx.regs.rdx << 32) | (rax & 0xFFFF_FFFF);
                match svm::emulate_msr_with_cr0(
                    msr_id,
                    is_write,
                    write_val,
                    vmcb.efer(),
                    vmcb.cr0(),
                ) {
                    MsrAction::ReturnValue(val) => {
                        vmcb.set_rax(val & 0xFFFF_FFFF);
                        ctx.regs.rdx = val >> 32;
                    }
                    MsrAction::UpdateEfer(new_efer) => vmcb.set_efer(new_efer),
                    MsrAction::InjectGp => {
                        vmcb.inject_exception(13, Some(0));
                        continue;
                    }
                    MsrAction::IgnoreWrite => {}
                    MsrAction::Passthrough => {
                        // NEW-13: execute allowed passthrough MSR access in REAL mode.
                        // SAFETY: ring 0, MSR was explicitly permitted by `emulate_msr_with_cr0`.
                        if is_write {
                            unsafe { svm::wrmsr(msr_id, write_val) };
                        } else {
                            let val = unsafe { svm::rdmsr(msr_id) };
                            vmcb.set_rax(val & 0xFFFF_FFFF);
                            ctx.regs.rdx = val >> 32;
                        }
                    }
                }
                vmcb.set_rip(if nrip != 0 { nrip } else { rip + 2 });
            }
            c if exit_codes::is_forbidden_svm_instr(c) => {
                // HV-03: inject #UD on nested SVM instructions.
                vmcb.inject_exception(6, None);
            }
            exit_codes::NPF => {
                let fault_pa = vmcb.exitinfo2();
                let page_2m = fault_pa & !0x1F_FFFF;
                let _ = map_identity_range(&mut pool, bp_npt, page_2m, 0x20_0000, GUEST_RAM_FLAGS);
            }
            exit_codes::VMMCALL if rax == BLUEPILL_STOP_MAGIC => {
                let checks_ok = ctx.regs.rcx == 1;
                if checks_ok {
                    let _ = writeln!(
                        uart,
                        "[HV] BLUE-PILL LIVE TRANSITION OK (CPUID=BareSwapHV, EFER.SVME=0, seamless guest return)!"
                    );
                    draw_status_bar(st.gop_fb, 0x0022_C55E, 6);
                } else {
                    let _ = writeln!(uart, "[HV] ERROR: Blue-Pill guest verification failed");
                    draw_status_bar(st.gop_fb, 0x00EF_4444, 7);
                }
                loop {
                    unsafe { svm::hlt() };
                }
            }
            _ => {
                let _ = writeln!(
                    uart,
                    "[HV] ERROR: unexpected Blue-Pill VMEXIT code=0x{code:x} rip=0x{rip:x}"
                );
                draw_status_bar(st.gop_fb, 0x00EF_4444, 7);
                loop {
                    unsafe { svm::hlt() };
                }
            }
        }
    }
    loop {
        unsafe { svm::hlt() };
    }
}

/// Prove live Blue-Pill transition: switches the currently executing CPU into
/// AMD-V guest mode on the same stack, verifies `CPUID 0x4000_0000` returns
/// `"BareSwapHV"` and `RDMSR EFER` hides `SVME`, then signals completion.
fn run_bluepill_self_test(uart: &mut bareswap_hv::com::Uart, pages: &BackingPages) {
    let mut test_state = BluepillTestState {
        uart_ptr: uart as *mut _,
        iopm_pa: pages.iopm_pa,
        msrpm_pa: pages.msrpm_pa,
        npt_pool_pa: pages.npt_pool_pa,
        gop_fb: pages.gop_fb,
    };
    let mut ctx = BluepillContext {
        guest_vmcb_pa: pages.vmcb1_pa,
        host_vmcb_pa: pages.host_vmcb_pa,
        regs: GuestRegs::default(),
        resume_rip: 0,
        resume_rsp: 0,
        resume_rflags: 0,
        user_data: (&raw mut test_state) as u64,
    };

    // SAFETY: ring 0, IF=0, SVM enabled, dedicated 64 KiB hypervisor stack.
    let rc = unsafe {
        bluepill::bluepill_enter(&mut ctx, pages.hv_stack_top_pa, bluepill_test_host_loop)
    };

    // --- NOW EXECUTING IN AMD-V GUEST MODE ON THE EXACT SAME STACK! ---
    let (_, hv_ebx, _, _) = svm::cpuid(0x4000_0000);
    // SAFETY: running in ring 0 inside guest mode; MSRPM intercepts EFER.
    let guest_efer = unsafe { svm::rdmsr(msr::EFER) };
    let ok = rc == 0 && hv_ebx == HV_VENDOR_EBX && (guest_efer & msr::EFER_SVME) == 0;
    // SAFETY: guest mode with VMMCALL intercept active.
    unsafe { bluepill::vmmcall_with_args(BLUEPILL_STOP_MAGIC, u64::from(ok)) };
}

/// Read optional `\EFI\BARESWAP\config.json` (up to 4 KiB) for protection overrides.
fn load_esp_config_overrides() -> bootguard::EspConfigOverrides {
    let empty = bootguard::EspConfigOverrides::empty();
    let Ok(mut fs) = uefi::boot::get_image_file_system(uefi::boot::image_handle()) else {
        return empty;
    };
    let Ok(mut root) = fs.open_volume() else {
        return empty;
    };
    let mut path_buf = [0u16; 48];
    let Ok(path) = CStr16::from_str_with_buf(r"EFI\BARESWAP\config.json", &mut path_buf) else {
        return empty;
    };
    let Ok(handle) = root.open(path, FileMode::Read, FileAttribute::empty()) else {
        return empty;
    };
    let Some(mut file) = handle.into_regular_file() else {
        return empty;
    };
    // BOOT-07: read up to 16 KiB; if the file exceeds 16 KiB, reject it as
    // invalid instead of silently truncating protection settings.
    let mut buf = [0u8; 16384];
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            let mut probe = [0u8; 1];
            if matches!(file.read(&mut probe), Ok(n) if n > 0) {
                log_err("[ESP] config.json exceeds 16 KiB limit -> ignoring oversized config");
                return empty;
            }
            break;
        }
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return empty,
        }
    }
    let Ok(text) = core::str::from_utf8(&buf[..total]) else {
        return empty;
    };
    bootguard::parse_esp_config_json(text)
}

/// Evaluate the NVRAM `BareSwapBootState` anti-brick guard (BOOT-04 fail-closed).
///
/// Treats ONLY `Status::NOT_FOUND` as uninstalled (USB test mode). Any read
/// error (e.g. `BUFFER_TOO_SMALL`), corrupted CRC32, or failed NVRAM write
/// fails closed by bypassing the hypervisor.
fn evaluate_nvram_boot_guard(
    safe_key_held: bool,
    max_failures_override: Option<u8>,
) -> BootDecision {
    if safe_key_held {
        return BootDecision::BypassSafeKey;
    }
    let mut name_buf = [0u16; 32];
    let Ok(name) = CStr16::from_str_with_buf("BareSwapBootState", &mut name_buf) else {
        return BootDecision::BypassFailLimit {
            fail_count: 1,
            max_failures: 1,
        };
    };
    let mut raw = [0u8; BOOT_GUARD_SIZE];
    let data = match uefi::runtime::get_variable(name, &BARESWAP_VENDOR, &mut raw) {
        Ok((data, _attrs)) => data,
        Err(err) if err.status() == Status::NOT_FOUND => {
            // Variable not installed -> portable USB test mode; do not touch host NVRAM.
            return BootDecision::LaunchHv;
        }
        Err(_) => {
            return BootDecision::BypassFailLimit {
                fail_count: 1,
                max_failures: 1,
            };
        }
    };
    let Some(mut state) = BootGuardState::decode(data) else {
        return BootDecision::BypassFailLimit {
            fail_count: 1,
            max_failures: 1,
        };
    };
    if let Some(limit) = max_failures_override {
        state.max_failures = limit.clamp(1, 5);
    }
    let decision = bootguard::evaluate_boot(&mut state, false);
    let encoded = state.encode();
    let attrs = VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS;
    if uefi::runtime::set_variable(name, &BARESWAP_VENDOR, attrs, &encoded).is_err() {
        return BootDecision::BypassFailLimit {
            fail_count: 1,
            max_failures: 1,
        };
    }
    decision
}

/// Persist the pre-`ExitBootServices` boot log to `\EFI\BARESWAP\BOOT.LOG`
/// when `\EFI\BARESWAP` exists and the ESP has at least 4 MiB free space.
fn write_esp_boot_log(log_bytes: &[u8]) {
    if log_bytes.is_empty() {
        return;
    }
    let Ok(mut fs) = uefi::boot::get_image_file_system(uefi::boot::image_handle()) else {
        return;
    };
    let Ok(mut root) = fs.open_volume() else {
        return;
    };
    let mut info_buf = [0u8; 256];
    if let Ok(fs_info) = root.get_info::<FileSystemInfo>(&mut info_buf)
        && fs_info.free_space() < MIN_ESP_FREE_BYTES_FOR_LOG
    {
        return;
    }
    let mut path_buf = [0u16; 48];
    let Ok(path) = CStr16::from_str_with_buf(r"EFI\BARESWAP\BOOT.LOG", &mut path_buf) else {
        return;
    };
    // BOOT-09: remove any existing BOOT.LOG first so stale trailing bytes never remain.
    if let Ok(old_handle) = root.open(path, FileMode::ReadWrite, FileAttribute::empty()) {
        let _ = old_handle.delete();
    }
    let Ok(handle) = root.open(path, FileMode::CreateReadWrite, FileAttribute::empty()) else {
        return;
    };
    if let Some(mut file) = handle.into_regular_file() {
        let _ = file.write(log_bytes);
        let _ = file.flush();
    }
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
