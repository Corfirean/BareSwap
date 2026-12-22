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

The plan for swapping two installed systems is in
[real-os-swap-design.md](real-os-swap-design.md) (draft, revised after
review): Design A, SMP in real-OS mode (phase P1, HV-04), in
[real-os-smp-design.md](real-os-smp-design.md); Design B, the swap path
(P2-P4: memory partition, runtime services broker, slot 2 UEFI firmware,
fake S3, shared-device reset, rollback); Design C, deferred hardening
(virtual IOMMU, Secure Boot for slot 2, SMM policy).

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
        fault isolation, non-resetting `WATCHDOG_IRQ_VECTOR` (`0xEE`), full
        `CS`/`DS`/`ES`/`SS`/`TR` reload (`host_env.rs`, HV-01), and dedicated
        `RESERVED` host identity `CR3` (1 GiB 0..512 GiB + high-MMIO GOP
        mapping via `map_host_cr3_high_1gib`, or 2 MiB 0..4 GiB fallback)
        wired in DEMO, LINUX, and REAL modes, plus HV `LoadedImage` and
        backing-page protection in `ProtectedRanges` (HV-02; note: HV image
        still resides in `EfiLoaderCode` until self-relocation into `RESERVED`).
      - Extended CPU state isolation (`ExtendedCpuState`: host `CR4.OSXSAVE`
        + `CPUID 0xD` size check, 64-byte-aligned `XSAVE64`/`XRSTOR64` +
        `XCR0` + `DR0..=DR3` + `IBPB` on swap, HV-13).
      - `MSRPM` isolation (`Msrpm::allow_safe_guest_msrs()` default-deny in
        DEMO/LINUX; `Msrpm::allow_real_os_msrs()` in REAL single-OS mode
        passing safe OS MSR reads including `SYSCFG`/`TOP_MEM`/`HWCR` while
        trapping SVM R/W and memory-routing/SMM writes, HV-09/NEW-13) +
        `emulate_msr_with_cr0` (HV-10) + CPUID/MSR Spectre bit filtering
        (`IBRS`/`STIBP`/`STIBP_ALWAYS_ON`/`SSBD` masked; `WRMSR IA32_PRED_CMD`
        passes directly to hardware so guest IBPB executes natively, NEW-10).
      - Zero-aliasing low-1 MiB shadow (`NEW-01`), 4 KiB fallback on
        `SmallPageConflict` (`NEW-02`), dedicated `RESERVED` per-slot shadow
        LAPIC pages (`NEW-08`), separate per-slot NPT pools (`NEW-11`),
        MCFG `start_bus..=end_bus` bounds + initial hidden-GPU BAR MMIO
        trapping (`BarTrapTable`, HV-06), `PcieFilter` ECAM `#NPF` read/write
        decoding (`8A`/`8B`/`66 8B`/`88`/`89`/`C6 /0`/`C7 /0`) via AMD SVM
        Decode Assists with 4-level guest `CR3` VA-walk fallback (HV-18 /
        NEW-12), `gpu_pcie` BDF hiding across DEMO and LINUX (HV-07), and
        HV-private `HvMailboxState` (HV-17).
      - AMD-Vi IOMMU full 2 MiB (65,536 DeviceID) `RESERVED` Device Table
        switching (`switch_devtab_to_slot` + `INVALIDATE_IOMMU_ALL` +
        `COMPLETION_WAIT` on every slot swap, blocking hidden GPU on Slot 2;
        implemented & unit-tested, pending bare-metal IVRS verification,
        HV-05 / NEW-15).
      - Preemptive NMI watchdog in LINUX mode (`INTERCEPT_NMI` + counting
        `iretq` handler on host IDT vector 2 / `IST1`). The NMI source is
        AMD `PERF_CTR0` counting guest-only cycles with an `LVTPC` NMI on
        bare metal (the LVT Timer has no delivery-mode field there), or the
        LVT Timer NMI when nested under another hypervisor; NMIs that are
        not the watchdog's are reflected into the guest. REAL mode leaves
        the OS's LAPIC untouched (HV-11 / NEW-14).
      - Multi-core SMP `INIT`/`SIPI` ICR decoder + real-mode AP VMCB builder
        (`smp.rs`, unit-tested; REAL `chainload_under_hv` remains fail-closed
        gated to 1 CPU pending bare-metal AM5 SMP bring-up, HV-04).
      - Direct Win32 `CallNtPowerInformation` + `SetSuspendState` FFI (with
        `SeShutdownPrivilege` / `SeSystemEnvironmentPrivilege` verified via
        `GetLastError() == 0`), CIM `Win32_EncryptableVolume` probes
        (APP-02/11), headless `bareswap-app --confirm-boot` CLI, UTF-8 Windows
        SYSTEM Task Scheduler XML & quoted Linux systemd unit generators
        (executed by `bareswap-app --register-boot-confirm`, which the NSIS
        `perMachine` install hook runs; it refuses executables outside
        admin/root-only directories and writes UTF-16 task XML / a root-owned
        systemd unit), Reset Boot Guard UI button (NEW-03), fail-closed
        `os_family` UI selector (APP-06), Rust-side swap confirmation (APP-05),
        corrupt `profiles.json` blocking (APP-14), and two-phase `BootNext`
        trial -> `BootOrder` install plan built from the real firmware
        `BootOrder` / `Boot####` variables (APP-10).
      - Round-6 hardening: the HV image is retyped `EfiReservedMemoryType`
        in every `GetMemoryMap` result handed to the OS loader (HV-01);
        LINUX `#NPF` outside the slot is allowed only for MMIO holes
        (HV-02); per-IOMMU-unit command/event rings with confirmed
        `COMPLETION_WAIT`, per-DeviceID invalidation when `EFR.IASup` is
        clear, and refusal to launch (or platform reset on a switch) when a
        flush is not confirmed (HV-05); each slot is denied the other slot's
        GPU and NVMe through ECAM, legacy CF8/CFC, sized BAR traps and the
        IOMMU (HV-06 / HV-07 / HV-19); REAL-mode platform MSR writes are
        filtered instead of faulting (HV-09); SHUTDOWN and unknown exits
        reset the platform (HV-12); the agent sends periodic heartbeats
        (HV-15); guest serial lines carry an `[S1]`/`[S2]` prefix and the
        OS's own PAT is kept (HV-21).

Exit criterion: daily-driver use on the target hardware with the
rollback path verified.

## Out of scope (v1)

- Intel VT-x, more than two slots, two OSes using one GPU at the same
  moment (time-sharing with a reset is in scope), live migration.