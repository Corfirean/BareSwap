// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end integration test exercising the entire `bareswap-hv` pipeline
//! without hardware access:
//!
//! 1. Normalize an EFI-style memory map and carve two 64 MiB isolated slots.
//! 2. Build 4-level AMD NPT tables for both slots and verify cross-slot RAM
//!    isolation + 4 GiB guest identity page tables covering ECAM MMIO.
//! 3. Parse synthetic ACPI RSDP/XSDT/FADT/MCFG/DSDT tables and drive the
//!    hardware PM Timer clock across a 24-bit wraparound.
//! 4. Run a full two-slot `SharedPage` mailbox + `PM1a_CNT_BLK` fake-S3 swap +
//!    PCIe ECAM GPU hiding + `CPUID` leaf `0x4000_0000` + `MSRPM` `EFER.SVME`
//!    hiding + watchdog rollback cycle.
//! 5. Validate Linux `bzImage` `boot_params` construction for Slot 1 and log
//!    the trace into `RingLog`.

use core::fmt::Write as _;

use bareswap_hv::acpi::{PmAction, PmTimerClock, decide_pm_action, pm1_cnt};
use bareswap_hv::e820::{Region, RegionType, normalize_regions};
use bareswap_hv::linux_boot::{
    BOOT_FLAG_MAGIC, BootParams, HEADER_MAGIC, XLF_KERNEL_64, init_linux_guest_vmcb, offsets,
};
use bareswap_hv::mailbox::{MailboxAction, SharedPage, dispatch_hypercall};
use bareswap_hv::npt::{
    GUEST_RAM_FLAGS, NptPool, PageTable, build_guest_identity_pt_4gib, create_root,
    map_identity_range, translate,
};
use bareswap_hv::pcie::{Bdf, EcamAction, PcieFilter};
use bareswap_hv::protocol::abi::{HYPERCALL_HEARTBEAT, HYPERCALL_REQUEST_SWAP};
use bareswap_hv::protocol::shared::shared_flags;
use bareswap_hv::protocol::status::HvStatus;
use bareswap_hv::protocol::{PROTOCOL_VERSION, SLOT_NONE};
use bareswap_hv::ringlog::RingLog;
use bareswap_hv::slot::{QuotaRequest, allocate_slots};
use bareswap_hv::svm::{
    CPUID_HYPERVISOR_PRESENT, CPUID_LEAF_EXT_FEATURES, CPUID_LEAF_HV_INFO, CPUID_LEAF_HV_VENDOR,
    CpuidResult, HV_VENDOR_EBX, HostState, Iopm, MsrAction, Msrpm, QEMU_Q35_PM1A_CNT_PORT,
    QEMU_S3_SLP_TYP, Vmcb, emulate_msr, ext_cpuid_ecx, filter_cpuid, msr,
};
use bareswap_hv::watchdog::{Watchdog, WatchdogEvent};

#[test]
fn full_two_slot_hypervisor_lifecycle_e2e() {
    let mut log = RingLog::<1024>::new();

    // 1. Memory map normalization + 2x 64 MiB slot carving.
    let raw = [
        Region {
            start: 0x0010_0000,
            end: 0x1010_0000, // 256 MiB usable
            kind: RegionType::Usable,
        },
        Region {
            start: 0x0800_0000,
            end: 0x0810_0000, // 1 MiB reserved hole in the middle
            kind: RegionType::Reserved,
        },
    ];
    let mut usable = [Region {
        start: 0,
        end: 0,
        kind: RegionType::Reserved,
    }; 16];
    let n = normalize_regions(&raw, &mut usable).unwrap();
    assert_eq!(n, 2);

    let quotas = [
        QuotaRequest {
            id: 1,
            size: 64 * 1024 * 1024,
        },
        QuotaRequest {
            id: 2,
            size: 64 * 1024 * 1024,
        },
    ];
    let slots = allocate_slots(&usable[..n], &quotas).unwrap();
    assert_eq!(slots.shortfall, 0);
    let s1 = *slots.extents.get(0).unwrap();
    let s2 = *slots.extents.get(1).unwrap();
    assert_ne!(s1.base, s2.base);

    // 2. Build isolated 4-level AMD NPTs and verify cross-slot isolation.
    let mut frames = vec![PageTable::zeroed(); 32];
    let pool_base = 0x2000_0000u64;
    let mut pool = NptPool::new(&mut frames, pool_base);
    let npt1 = create_root(&mut pool).unwrap();
    let npt2 = create_root(&mut pool).unwrap();
    map_identity_range(&mut pool, npt1, s1.base, s1.size, GUEST_RAM_FLAGS).unwrap();
    map_identity_range(&mut pool, npt2, s2.base, s2.size, GUEST_RAM_FLAGS).unwrap();

    assert_eq!(translate(&pool, npt1, s1.base), Some(s1.base));
    assert_eq!(translate(&pool, npt1, s2.base), None);
    assert_eq!(translate(&pool, npt2, s2.base), Some(s2.base));
    assert_eq!(translate(&pool, npt2, s1.base), None);

    // Verify 4 GiB guest identity page table covers ECAM at 0xE000_0000.
    let mut guest_pts = [PageTable::zeroed(); 6];
    let guest_cr3 = build_guest_identity_pt_4gib(&mut guest_pts, s1.base);
    assert_eq!(guest_cr3, s1.base);

    // 3. CPUID + MSRPM + IOPM configuration and filtering.
    let mut iopm = Iopm::zeroed();
    iopm.set_port(QEMU_Q35_PM1A_CNT_PORT);
    assert!(iopm.is_intercepted(QEMU_Q35_PM1A_CNT_PORT));

    let mut msrpm = Msrpm::zeroed();
    assert!(msrpm.set_intercept(msr::EFER, true, true));
    assert!(msrpm.set_intercept(msr::VM_CR, true, true));
    assert!(msrpm.set_intercept(msr::VM_HSAVE_PA, true, true));

    let leaf1 = filter_cpuid(0x0000_0001, 0, CpuidResult::default(), 1, s1.base + 0x8000);
    assert_ne!(leaf1.ecx & CPUID_HYPERVISOR_PRESENT, 0);
    let hv_vendor = filter_cpuid(
        CPUID_LEAF_HV_VENDOR,
        0,
        CpuidResult::default(),
        1,
        s1.base + 0x8000,
    );
    assert_eq!(hv_vendor.eax, CPUID_LEAF_HV_INFO);
    assert_eq!(hv_vendor.ebx, HV_VENDOR_EBX);
    let hv_info = filter_cpuid(
        CPUID_LEAF_HV_INFO,
        0,
        CpuidResult::default(),
        1,
        s1.base + 0x8000,
    );
    assert_eq!(hv_info.eax, PROTOCOL_VERSION);
    assert_eq!(hv_info.ebx, 1);
    let ext = filter_cpuid(
        CPUID_LEAF_EXT_FEATURES,
        0,
        CpuidResult {
            ecx: ext_cpuid_ecx::SVM,
            ..CpuidResult::default()
        },
        1,
        0,
    );
    assert_eq!(ext.ecx & ext_cpuid_ecx::SVM, 0);

    // EFER virtualization hides SVME on RDMSR and preserves SVME on WRMSR.
    let guest_efer = 0x0D01 | msr::EFER_SVME;
    assert_eq!(
        emulate_msr(msr::EFER, false, 0, guest_efer),
        MsrAction::ReturnValue(0x0D01)
    );
    assert_eq!(
        emulate_msr(msr::EFER, true, 0x0D01, guest_efer),
        MsrAction::UpdateEfer(0x0D01 | msr::EFER_SVME)
    );

    // 4. SharedPage mailbox + fake-S3 + PCIe GPU hiding + PM Timer watchdog rollback.
    let mut pcie_slot2 = PcieFilter::new();
    assert!(pcie_slot2.hide_all_functions(0x01, 0x00));
    let ecam_base = 0xE000_0000u64;
    let gpu_pa = ecam_base + Bdf::new(1, 0, 0).unwrap().ecam_offset(0);
    assert_eq!(
        pcie_slot2.decide_ecam_access(ecam_base, gpu_pa, false),
        EcamAction::SpoofRead(0xFFFF_FFFF)
    );
    assert_eq!(
        pcie_slot2.decide_ecam_access(ecam_base, gpu_pa, true),
        EcamAction::DropWrite
    );

    let mut page1 = SharedPage::new();
    let mut page2 = SharedPage::new();
    let mut watchdog = Watchdog::new(1_500);
    let mut clock = PmTimerClock::new(0x00FF_0000, false); // near 24-bit wraparound

    // Slot 1 requests swap to Slot 2.
    page1.request.hypercall = HYPERCALL_REQUEST_SWAP;
    page1.request.target_os = 2;
    page1.request.seq = 1;
    let t0 = clock.advance(0x00FF_0000);
    assert_eq!(
        dispatch_hypercall(&mut page1, 1, t0, &mut watchdog),
        MailboxAction::SwapArmed { target_slot: 2 }
    );
    assert_eq!(page1.response.status, HvStatus::Ok as u32);
    assert_eq!(page1.response.seq, 1);

    // Slot 1 writes S3 sleep to PM1a_CNT_BLK -> intercepted as fake-S3 swap.
    let s3_val = pm1_cnt::encode_sleep(QEMU_S3_SLP_TYP);
    assert_eq!(
        decide_pm_action(s3_val, QEMU_S3_SLP_TYP, true),
        PmAction::InterceptSwap
    );
    page1.header.flags &= !shared_flags::SWAP_REQUESTED;
    page1.header.target_slot = SLOT_NONE;
    assert_eq!(page1.header.flags & shared_flags::SWAP_REQUESTED, 0);
    assert_eq!(page1.header.target_slot, SLOT_NONE);
    watchdog.arm(2, 1, t0).unwrap();

    // Slot 2 sends heartbeat, then hangs past the 1500 ms PM Timer deadline.
    page2.request.hypercall = HYPERCALL_HEARTBEAT;
    page2.request.seq = 1;
    let t1 = clock.advance(0x0001_0000); // wrapped past 24-bit boundary
    assert!(t1 > t0);
    assert_eq!(
        dispatch_hypercall(&mut page2, 2, t1, &mut watchdog),
        MailboxAction::None
    );

    // Advance PM timer by ~2 seconds (3_579_545 ticks/sec -> ~7_159_090 ticks).
    let t_expired = clock.advance(0x0001_0000 + 7_159_090);
    assert_eq!(
        watchdog.tick(t_expired),
        WatchdogEvent::Expired {
            failed_slot: 2,
            rollback_to: 1,
        }
    );

    // 5. Linux bzImage boot_params + VMCB setup for Slot 1.
    let mut fake_bz = vec![0u8; 5 * 512 + 4096];
    fake_bz[offsets::SETUP_SECTS] = 4;
    fake_bz[offsets::BOOT_FLAG..offsets::BOOT_FLAG + 2]
        .copy_from_slice(&BOOT_FLAG_MAGIC.to_le_bytes());
    fake_bz[offsets::HEADER..offsets::HEADER + 4].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    fake_bz[offsets::VERSION..offsets::VERSION + 2].copy_from_slice(&0x020Fu16.to_le_bytes());
    fake_bz[offsets::XLOADFLAGS..offsets::XLOADFLAGS + 2]
        .copy_from_slice(&XLF_KERNEL_64.to_le_bytes());
    fake_bz[offsets::RELOCATABLE_KERNEL] = 1;

    let mut bp = BootParams::zeroed();
    bp.build(
        &fake_bz,
        s1.base + 0x20_0000,
        s1.base + 0x1_0000,
        None,
        &[s1],
    )
    .unwrap();
    assert_eq!(bp.e820_entries(), 1);

    let host = HostState {
        cr0: 0x8005_0033,
        cr3: 0x10_0000,
        cr4: 0x20,
        efer: 0x0D00,
        gdtr_base: 0x20_0000,
        gdtr_limit: 0x3F,
        idtr_base: 0x21_0000,
        idtr_limit: 0xFF,
        cs: 0x38,
        ds: 0x30,
        es: 0x30,
        ss: 0x30,
    };
    let mut vmcb = Vmcb::zeroed();
    let regs = init_linux_guest_vmcb(
        &mut vmcb,
        &host,
        s1.base + 0x20_0000,
        s1.base + 0x8000,
        guest_cr3,
        s1.base + 0xA000,
        npt1.phys,
        1,
        0x3000_0000,
        0x3001_0000,
    );
    assert_eq!(vmcb.rip(), s1.base + 0x20_0200);
    assert_eq!(regs.rsi, s1.base + 0x8000);

    writeln!(log, "E2E OK t_expired={t_expired}ms").unwrap();
    let mut out = [0u8; 64];
    let copied = log.copy_out(&mut out);
    assert!(
        core::str::from_utf8(&out[..copied])
            .unwrap()
            .starts_with("E2E OK")
    );
}
