# BareSwap Architecture

How the pieces fit together. Product intent lives in
[specification.md](specification.md); delivery order in
[roadmap.md](roadmap.md).

## Big picture

```
            +----------------------------------------------+
            |              BareSwap hypervisor             |
            |   (thin SVM hypervisor, installed on ESP)    |
            |                                              |
            |  +------------------+  +------------------+  |
            |  | Slot 1 (Windows) |  | Slot 2 (Linux)  |  |
            |  | RAM quota 16 GiB |  | RAM quota 16GiB |  |
            |  | GPU 01:00.0      |  | iGPU            |  |
            |  +------------------+  +------------------+  |
            |            NPT per slot | watchdog          |
            +----------------------------------------------+
                 ^                        ^
     mailbox     |                        |  mailbox
   (shared page) |                        |
+----------------+---------+   +--------------------------+
| Agent (Windows service)  |   | Agent (systemd service)  |
| + Tauri tray popover     |   | (stage 4)                |
+--------------------------+   +--------------------------+
```

The diagram shows GPUs pinned per slot, as in the DEMO and LINUX
modes. For two installed systems the default is time-sharing: every
device belongs to the running slot and is reset on each swap, and only
devices that cannot be reset are pinned
([real-os-swap-design.md](real-os-swap-design.md)).

Boot flow:

1. UEFI firmware → BareSwap loader (first entry in `BootOrder`).
2. The loader verifies SVM support, builds slot maps from E820, loads
   both guests' RAM images (or keeps them resident), installs VMCBs.
3. The "active" slot is `VMRUN`; the other slot's RAM is untouched.
4. The guest OS boots exactly as it would on bare metal (NPT makes its
   page tables work unchanged).

## Crates

### bareswap-protocol (`no_std`, zero deps)

The wire ABI between OS-side agents and the hypervisor:

- `HvRequest` / `HvResponse`: 64-byte (`#[repr(C, align(64))]`) frames —
  one aligned cache line, with a `seq` field echoed from request to
  response so callers can distinguish fresh replies from stale mailbox
  contents.
- Shared page header (`SharedHeader`): 64-byte aligned, magic, protocol
  version, flags, heartbeat sequence number, slot ids, 64-bit monotonic
  `last_heartbeat_ms`.
- Hypercall IDs: `NOP`, `HEARTBEAT`, `REQUEST_SWAP`, `QUERY_STATUS`,
  `FREEZE`, `THAW`, `ROLLBACK`, `LOG` (see `abi.rs`).
- `HvStatus`: machine-readable status codes shared by all components.
- `SLOT_NONE` (`0`): reserved slot id meaning "none" / "not applicable".

Rule: the protocol crate never grows dependencies; serde DTOs for the
agent/app live in `bareswap-agent::dto`.

### bareswap-hv (`no_std`)

Hypervisor core logic, kept host-testable by splitting pure state
machines from hardware access:

- `e820`: normalize E820 and EFI memory maps (`normalize_e820`,
  `normalize_regions`) to sorted, non-overlapping, 4 KiB-aligned usable
  regions with `Reserved`/`AcpiReclaim`/`AcpiNvs` subtracted.
- `slot`: carve per-OS RAM quotas out of the map (top-down), report
  shortfalls; `SlotList` holds the resulting extents.
- `watchdog`: `Disarmed → AwaitingBoot → Watching` state machine;
  heartbeats extend the deadline; expiry yields a rollback event.
- `com`: 16550 UART driver (stage-1 observability and stage-2
  post-`ExitBootServices` console via QEMU serial).
- `svm`: CPUID feature decode + hypervisor discovery leaf filter
  (`0x4000_0000` `"BareSwapHV\0\0"`, `0x4000_0001` slot/SharedPage PA,
  Spectre `IBRS`/`STIBP`/`STIBP_ALWAYS_ON`/`SSBD` masking),
  4 KiB `Vmcb` layout builder + `EVENTINJ` + Decode Assists
  (`guest_instr_bytes`), 12 KiB `Iopm` bitmap, 8 KiB `Msrpm`
  (`allow_safe_guest_msrs` default-deny in DEMO/LINUX with native
  `WRMSR IA32_PRED_CMD` passthrough for guest IBPB; `allow_real_os_msrs`
  in REAL mode) + `emulate_msr_with_cr0`, `ExtendedCpuState` (host
  `CR4.OSXSAVE` + 64B-aligned `XSAVE64`/`XRSTOR64` + `XCR0` + `DR0..=DR3`
  + `IBPB`, wired on slot swaps), SMP `PerCpuPages` / `detect_logical_cpus`,
  `IoioExitInfo` decoder, `GuestRegs`, `HostState`, `enable_svm`,
  `platform_reset_cf9`, and `vmrun_full` (`VMSAVE`/`VMLOAD` + `VMRUN`)
  assembly trampoline behind the `amdsvm` feature (verified end-to-end in
  4-CPU QEMU). Also provides `INTERCEPT_NMI` and xAPIC periodic NMI timer
  programming (`arm_lapic_periodic_nmi_timer`, `compute_apic_timer_initial_count`,
  wired in LINUX mode with benign host IDT vector 2 / `IST1` `iretq`; REAL
  mode leaves the OS's LAPIC untouched).
- `iommu`: ACPI `IVRS` parser (`IVHD` `0x10`/`0x11`/`0x40` with MMIO
  deduplication; wired in `discover_acpi()` so discovered IOMMU MMIO
  apertures are added to `ProtectedRanges`), dedicated 4-level AMD-Vi
  I/O Page Table builder (`build_iommu_io_pt` with `Next Level` + `IR` +
  `IW` on every level), 256-bit AMD-Vi `Dte` + full 2 MiB (65,536 DeviceID)
  `switch_devtab_to_slot` + `INVALIDATE_IOMMU_ALL`/`COMPLETION_WAIT` and
  hardware MMIO activation (`activate_iommu_unit`, `submit_iommu_invalidate_and_wait`;
  unit-tested, pending bare-metal IVRS hardware verification).
- `host_env`: 4 KiB-aligned hypervisor host `GDT`, 104-byte `Tss64`
  (`IST1` `#DF`/`NMI`), 256-entry `IDT` with non-resetting
  `WATCHDOG_IRQ_VECTOR` (`0xEE`), dedicated `RESERVED` host `CR3` loader
  (`load_host_cr3`), and full `CS`/`DS`/`ES`/`SS`/`TR`/`IDTR` loader
  (`HostDescriptorTables::load()`, wired post-`ExitBootServices` in
  `stage2_main` and `resident_os_host_loop`).
- `smp`: pure `no_std` multi-core SMP AP guest coordinator (`INIT`/`SIPI`,
  freeze/resume, TLB shootdown for up to 32 CPUs), xAPIC ICR decoder
  (`decode_lapic_icr`), and real-mode AP VMCB initializer
  (`init_ap_real_mode_vmcb`).
- `npt`: pure 4-level AMD NPT builder/walker over per-slot `NptPool`
  instances supporting 4 KiB and 2 MiB huge pages,
  `build_guest_identity_pt_4gib` (covering ECAM MMIO), `ProtectedRanges`,
  4-level guest `CR3` virtual-to-physical translator
  (`translate_guest_va_4level`), and software translation checking
  `VALID` + `USER` at every level (verified live with `VMEXIT_NPF`
  isolation in QEMU).
- `linux_boot`: pure `no_std` 64-bit Linux `bzImage` parser, `BootParams`
  ("zero page") builder with slot E820 + cmdline + optional `initrd`, and
  `init_linux_guest_vmcb` (`startup_64`, verified live with two Alpine
  Linux 6.12 kernels in QEMU).
- `ringlog`: fixed-size `no_std` circular log buffer (`RingLog<4096>`)
  for serial-less hardware diagnostics.
- `mailbox`: pure `no_std` 4 KiB `SharedPage` hypercall dispatcher
  implementing the `bareswap-protocol` mailbox ABI with `seq` echoing.
- `pcie`: pure PCIe `Bdf` parser, MCFG-bounded ECAM offset decoder,
  x86-64 ECAM `MOV` read/write instruction decoders
  (`decode_ecam_mov_read`, `decode_ecam_mov_write`), and per-slot
  `PcieFilter` (hides inactive GPU and companion functions returning
  `0xFFFF_FFFF`).
- `acpi`: checksum-validated `RSDP`/`XSDT`/`RSDT`/`FADT`/`MCFG`/DSDT
  `\_S3` parsers, wrap-safe `PmTimerClock`, PM1 control block bit layout,
  and the pure `decide_pm_action` intercept decision (verified live in
  QEMU/OVMF).

### bareswap-uefi (`x86_64-unknown-uefi`)

The UEFI application binary:

- `bootvars` (host-tested): parse/encode `BootOrder`, `Boot####`
  (`EFI_LOAD_OPTION`), `BootloaderKind` classification, and safe
  prepend/remove/free-id helpers.
- `uefi_app` (UEFI target only): console + COM1 banner, CPUID/SMP probe,
  `EFI_MP_SERVICES_PROTOCOL` per-CPU SVM page allocation, `BootOrder`
  dump, read-only ESP scan, optional `\EFI\BARESWAP\vmlinuz` (+ `initrd`)
  dual-Linux AMD-V launcher, and full 2-slot self-test suite. The demos run
  only with an explicit opt-in in `\EFI\BARESWAP\config.json`:
  `protection.demo_mode` (self-test) plus `protection.linux_demo`
  (dual-Linux; refused while Secure Boot is on). With neither
  `demo_mode` nor `chainload_under_hv` set, the app chainloads the
  original OS loader (full device path, BOOT-06) or returns
  `EFI_ABORTED` so firmware continues `BootOrder` (BOOT-02 / BOOT-08).
  Per-slot devices come from `profiles[i].gpu_pcie` / `nvme_pcie`; each
  slot is denied the other slot's devices in ECAM, CF8/CFC, BARs and the
  IOMMU, and a malformed or shared assignment refuses launch (HV-07 /
  NEW-09).

The `uefi` crate dependency is target-gated so host `cargo test`/
`clippy` work without a panic-handler clash.

### bareswap-agent (std)

OS-side half:

- `client`: `HvClient` trait, `MailboxTransport`, `MailboxClient<T>`,
  `WindowsDeviceTransport` (`\\.\BareSwap`), `LinuxDeviceTransport`
  (`/dev/bareswap`), `auto_client()`, and `FallbackClient`.
- `dto`: serde DTOs (`AgentStatus`, `OsStatus`, `ConfigSnapshot`,
  `DiagnosticsBundle`) shared with `bareswap-app`.
- `store` & `installer`: atomic `ProfileConfig` persistence,
  `ConflictReport`, `BootBackup`, and side-effect-free
  `InstallPlan`/`UninstallPlan` dry-run planners.
- `profile::OsProfile`: slot id, name, EFI loader path, RAM quota, GPU
  PCIe address, owned partitions (GPT `PARTUUID`s); validation +
  case-insensitive, deduplicated overlap detection.
- `platform::PlatformOps`: per-OS hooks including live read-only Windows
  Fast Startup (`HiberbootEnabled`) detection and `efivarfs` `BootNext`
  encoding helpers.

### bareswap-app (std, Tauri 2)

Tray application: system tray icon, left-click popover with `Swap` and
`Settings` tabs (OS cards, RAM sliders, GPU BDF binding, Fast Startup +
conflict warnings, `Install Plan` dry-run preview, JSON diagnostics
export), right-click menu (Settings / Real Sleep / Reboot to UEFI /
Quit). Popover hides on focus loss. Connects via `auto_client()`.

### Kernel mailbox drivers (`drivers/`)

- `drivers/linux/`: `/dev/bareswap` Linux kernel module (`bareswap_drv.c`,
  `bareswap_uapi.h`, `Makefile`, `test_uapi.c` C11 ABI test).
- `drivers/windows/`: `\\.\BareSwap` Windows WDM driver
  (`bareswap_drv.c`, `bareswap_win_uapi.h`, `bareswap_vmmcall.asm`).

## Swap sequence (target design)

1. UI → agent: `request_swap(target)`.
2. Agent → hypervisor mailbox: `REQUEST_SWAP` (pre-swap hooks already
   done: fs sync, session pause).
3. Hypervisor arms the watchdog (`AwaitingBoot`, rollback = current
   slot) and enables the PM1a intercept.
4. Agent triggers OS sleep; OS writes `SLP_EN|SLP_TYPE(S3)` to
   `PM1a_CNT_BLK`.
5. Hypervisor intercepts: parks every CPU in the host, keeps the
   current slot's RAM frozen, resets every shared device, switches NPT
   and IOMMU to the target, and enters the target at its S3 waking
   vector with freshly initialised CPU state (or cold-boots it). Full
   design: [real-os-swap-design.md](real-os-swap-design.md).
6. Target OS heartbeats → watchdog moves to `Watching`.
7. No heartbeat within the deadline → rollback: resume the previous
   slot, mark the failed one cold, notify the UI.

## Failure handling

- SVM unavailable → loader refuses to install; plain boot chain kept.
- Swap request without hypervisor → agent offers BootNext reboot only
  (yellow tray dot).
- Watchdog expiry → automatic rollback (spec §5).
- Corrupted install → original `BootOrder` backup restores normal boot.