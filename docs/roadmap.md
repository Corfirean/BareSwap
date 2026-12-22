# BareSwap Roadmap

Four stages. Each stage ends with something runnable and testable;
later stages never rewrite earlier public interfaces without a
versioned protocol bump.

## Stage 1 — UEFI prototype (complete)

Goal: prove the boot path and observability.

- [x] Workspace skeleton, licenses, CI, docs.
- [x] Protocol ABI v1 (frames, shared page, status codes) + tests.
- [x] Hypervisor core stubs: E820 normalization, slot allocation,
      watchdog state machine, 16550 UART, SVM/NPT/ACPI constants and
      pure decision logic + tests.
- [x] UEFI app: console + COM1 banner, `BootOrder`/`Boot####` dump.
- [x] QEMU smoke-test script (OVMF + serial output).
- [x] Agent crate: client trait, profiles, DTOs, platform hook stubs.
- [x] Tauri tray skeleton (fallback mode only).

Exit criterion: `bareswap-uefi.efi` boots in QEMU/OVMF, prints the
banner to the serial console and dumps the firmware boot order.

## Stage 2 — Minimal hypervisor in QEMU (complete)

Goal: run one guest under SVM and prove the freeze/resume primitive.

- [x] EFI memory map normalization + `ExitBootServices` + 2-slot RAM
      carving verified in QEMU/OVMF (`108` EFI descriptors -> `9` usable
      regions, two 64 MiB slots carved, shortfall `0 MiB`).
- [x] AMD SVM enable (`EFER.SVME` + `MSR_VM_HSAVE_PA`), 4 KiB VMCB
      builder, and register-preserving `VMRUN` trampoline verified with
      a 64-bit micro-guest (`VMMCALL` `0x81` + `HLT` `0x78`) in QEMU.
- [x] 4-level AMD NPT construction (4 KiB + 2 MiB huge pages, `USER` on
      all levels) isolating each 64 MiB slot; verified live with
      `VMEXIT_NPF (0x400)` blocking Slot 2 from Slot 1 RAM.
- [x] `IOPM` interception of QEMU Q35 `PM1a_CNT_BLK (0x0604)` + fake-S3
      two-slot freeze/resume swap (`Slot 1 -> Slot 2 -> Slot 1`) with
      RAM sentinel preservation verified in QEMU.
- [x] Watchdog wired to `HEARTBEAT` hypercalls and real hardware ACPI
      PM Timer (`RSDP -> XSDT -> FADT/DSDT/MCFG` discovery); verified
      live rollback drill in QEMU (`1503 ms` elapsed on `1500 ms` timeout).
- [x] Shared-page mailbox hypercall dispatcher (`bareswap-hv::mailbox`)
      and PCIe ECAM GPU filter (`bareswap-hv::pcie`) wired into the live
      UEFI hypervisor (`0xFFFF_FFFF` vendor/device spoofing for hidden GPU
      `01:00.0` at discovered `MCFG` base `0xE000_0000`, verified live in
      QEMU + native WSL2 `/dev/kvm -cpu host` on Zen 4).
- [x] Full AMD-V guest isolation primitives: `VMSAVE`/`VMLOAD` (`vmrun_full`),
      `CPUID` hypervisor discovery leaf (`0x4000_0000` `"BareSwapHV\0\0"`),
      8 KiB `MSRPM` (`EFER.SVME` hiding + `VM_CR`/`HSAVE` protection),
      per-slot `FXSAVE64`/`FXRSTOR64` FPU/SSE state, `EVENTINJ`, `RingLog`,
      and Linux 64-bit `bzImage`/`boot_params` builder (`linux_boot.rs`).
- [x] Boot and live-swap two real 64-bit Alpine Linux 6.12 `bzImage` kernels
      with userspace PID 1 `initrd` (`proto/stage1/mkinitrd.rs`) in isolated
      128 MiB NPT slots under BareSwap AMD-V via `VMMCALL` round-trip
      (`Slot 1 PID 1 -> Slot 2 PID 1 -> Slot 1 resumed live from RAM`, zero
      kernel panic; `test-qemu.ps1 -Linux`, 8/8 live assertions green).

Exit criterion: in QEMU, switch between two Linux VMs back and forth
without rebooting QEMU; rollback works when the target crashes. (**Stage 2 complete!**)

## Stage 3 — Agent + tray (in progress)

Goal: real OSes, real UI, safe install/uninstall.

- [x] Read-only ESP scan + bootloader classification (`BootloaderKind`,
      verified in QEMU finding `EFI\BOOT\BOOTX64.EFI`) + pure `BootOrder`
      encode/prepend/remove/rollback helpers + atomic `ProfileConfig`
      persistence + `BootBackup` + dry-run `InstallPlan`/`UninstallPlan`.
- [x] Read-only Windows Fast Startup (`HiberbootEnabled`) detection,
      conflict warnings (shared partitions, shared GPU), JSON diagnostics
      export, and Tauri 2 tray popover (`Swap` + `Settings` tabs).
- [x] Linux kernel mailbox driver (`/dev/bareswap`: `drivers/linux/bareswap_drv.c`,
      `bareswap_uapi.h`, `test_uapi.c`), Windows WDM mailbox driver
      (`\\.\BareSwap`: `drivers/windows/bareswap_drv.c`, `bareswap_vmmcall.asm`),
      `WindowsDeviceTransport`, and `auto_client()` in `bareswap-agent`/`bareswap-app`.
- [ ] Live NVRAM `BootOrder` write execution (requires elevated installer
      on target machine).

Exit criterion: on a QEMU machine with two real OS installs, a user can
install BareSwap from the tray app and swap between the OSes.

## Stage 4 — Real hardware (in progress)

Goal: the AMD B650 target machine.

- [x] Real ACPI table parsing (`RSDP -> XSDT/RSDT -> FADT/DSDT/MCFG`) +
      hardware PM Timer clock (`bareswap-hv::acpi`).
- [x] PCIe ECAM filtering (`bareswap-hv::pcie`): hide inactive GPU BDF
      returning `0xFFFF_FFFF`, verified live in QEMU.
- [x] `no_std` hypervisor `RingLog` buffer + SMP `PerCpuPages` /
      `detect_logical_cpus` topology support (`bareswap-hv::svm`) +
      non-destructive USB bring-up guide (`docs/hardware-bringup.md`).
- [x] Live non-destructive bare-metal USB verification on AMD B650 /
      Ryzen 7 7700X (`16` threads, Zen 4): 2-slot HV self-test (`FULL
      DEMO OK`), 2× Alpine Linux 6.12 PID 1 live `VMMCALL` round-trip
      hot-swap (zero panic, 0.179 s/slot), SMP AP AMD-V bring-up
      (`smp_aps_svm_enabled=15/15` via `EFI_MP_SERVICES_PROTOCOL`),
      anti-brick `BootGuard` (`Esc` safe-key + NVRAM fail-counter +
      UEFI `.efi` fallback chainload), and ESP `\EFI\BARESWAP\BOOT.LOG` +
      `config.json` overrides all verified on real hardware.
- [x] Anti-brick safety specification (`docs/safety-and-logging.md`),
      cross-OS live read-only probes (Windows S3/Fast Startup/Hibernation/
      BitLocker, Linux `mem_sleep`/ESP RW), rotating `swap-events.jsonl`,
      real Windows/Linux pre-swap platform hooks, and 4-tab desktop UI.
- [x] Stage 4 security & hypervisor hardening (wired & verified):
      - Dedicated 4 KiB-aligned hypervisor `GDT`/`TSS64`/`IDT` with `IST1`
        fault isolation and full `CS`/`DS`/`ES`/`SS`/`TR` reload (`host_env.rs`,
        HV-01) wired in DEMO, LINUX, and REAL modes, plus HV `LoadedImage`
        and backing-page protection in `ProtectedRanges` (HV-02, enforced
        before NPT mapping in REAL mode).
      - Extended CPU state isolation (`ExtendedCpuState`: host `CR4.OSXSAVE`
        + `CPUID 0xD` size check, 64-byte-aligned `XSAVE64`/`XRSTOR64` +
        `XCR0` + `DR0..=DR3` + `IBPB` on swap, HV-13).
      - `MSRPM` isolation (`Msrpm::allow_safe_guest_msrs()` default-deny in
        DEMO/LINUX; `Msrpm::allow_real_os_msrs()` in REAL single-OS mode so
        architectural OS MSRs pass through without `#GP`, NEW-13) +
        `emulate_msr_with_cr0` (HV-09/10) + CPUID/MSR Spectre bit filtering
        (`IBRS`/`STIBP`/`STIBP_ALWAYS_ON`/`SSBD` masked; `WRMSR IA32_PRED_CMD`
        passes directly to hardware so guest IBPB executes natively, NEW-10).
      - Zero-aliasing low-1 MiB shadow (`NEW-01`), 4 KiB fallback on
        `SmallPageConflict` (`NEW-02`), dedicated `RESERVED` per-slot shadow
        LAPIC pages (`NEW-08`), separate per-slot NPT pools (`NEW-11`),
        MCFG `start_bus..=end_bus` bounds (HV-06), `PcieFilter` ECAM `#NPF`
        read/write instruction decoding via AMD SVM Decode Assists with
        4-level guest `CR3` VA-walk fallback (HV-18 / NEW-12), consistent
        `gpu_pcie` BDF hiding across DEMO and LINUX (HV-07 / NEW-09), and
        HV-private `HvMailboxState` (HV-17).
      - Direct Win32 `CallNtPowerInformation` + `SetSuspendState` FFI (with
        `SeShutdownPrivilege` / `SeSystemEnvironmentPrivilege` verified via
        `GetLastError() == 0`), CIM `Win32_EncryptableVolume` probes
        (APP-02/11), Reset Boot Guard UI button + live-HV auto-confirm attempt
        (requires Administrator on Windows / root on Linux; elevated background
        service is `TODO(stage-4)`, NEW-03), fail-closed `os_family` UI
        selector (APP-06), Rust-side swap confirmation (APP-05), corrupt
        `profiles.json` blocking (APP-14), and two-phase `BootNext` trial ->
        `BootOrder` install plan (APP-10).
- [ ] Remaining bare-metal & architectural items (`TODO(stage-4)`):
      - Dedicated hypervisor host `CR3` page tables in `RESERVED` memory (HV-01).
      - Elevated background service / scheduled task for unattended Boot Guard
        `fail_count` confirmation on non-admin desktop sessions (NEW-03).
      - Live multi-core real-OS Blue-Pill AP transition (`smp.rs` tracks
        bring-up; real-OS `chainload_under_hv` remains fail-closed gated to
        1 CPU until per-AP `INIT`/`SIPI` interception is tested on AM5, HV-04).
      - Hardware AMD-Vi `DEVTAB_BASE`/`CONTROL.IommuEn` MMIO activation on
        bare-metal AM5 (4-level I/O page tables + `Dte`s are built and
        unit-tested in `iommu.rs`, not yet activated in hardware MMIO, HV-05).
      - Hardware preemptive LAPIC timer interrupt source + non-resetting IDT
        vector for hung busy-loop guests (currently cooperative PM Timer tick
        on VMEXIT, HV-11).

Exit criterion: daily-driver use on the target hardware with the
rollback path verified.

## Out of scope (v1)

- Intel VT-x, more than two slots, GPU sharing, live migration.