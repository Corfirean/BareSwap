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

## Stage 2 — Minimal hypervisor in QEMU (in progress)

Goal: run one guest under SVM and prove the freeze/resume primitive.

- [x] EFI memory map normalization + `ExitBootServices` + 2-slot RAM
      carving verified in QEMU/OVMF (`107` EFI descriptors -> `9` usable
      regions, two 64 MiB slots carved, shortfall `0 MiB`).
- [x] AMD SVM enable (`EFER.SVME` + `MSR_VM_HSAVE_PA`), 4 KiB VMCB
      builder, and register-preserving `VMRUN` trampoline verified with
      a 64-bit micro-guest (`VMMCALL` `0x81` + `HLT` `0x78`) in QEMU.
- [ ] VMCB setup + `VMRUN` for a single Linux guest in QEMU.
- [ ] NPT construction from the E820 map; guest isolated to its slot.
- [ ] PM1a intercept: QEMU ACPI exposure, `SLP_EN` trap →
      "fake S3" freeze of the guest.
- [ ] Second slot: RAM-resident freeze + resume (the actual swap).
- [ ] Watchdog wired to real heartbeats; rollback tested by crashing
      the guest after swap.

Exit criterion: in QEMU, switch between two Linux VMs back and forth
without rebooting QEMU; rollback works when the target crashes.

## Stage 3 — Agent + tray (usable alpha)

Goal: real OSes, real UI, safe install/uninstall.

- [ ] ESP scan + bootloader classification (Windows Boot Manager,
      GRUB, systemd-boot, OpenCore).
- [ ] Hypervisor installation flow with `BootOrder` rewrite + backup +
      rollback UI.
- [ ] Windows agent service: mailbox driver interface, pre/post-swap
      hooks, Fast Startup detection, S3 trigger.
- [ ] Tray popover: status, OS cards, Swap button, hotkey, settings
      (RAM slider, GPU binding, conflict warnings, log export).
- [ ] BootNext fallback path ("reboot to UEFI") from the tray menu.

Exit criterion: on a QEMU machine with two real OS installs, a user can
install BareSwap from the tray app and swap between the OSes.

## Stage 4 — Real hardware

Goal: the AMD B650 target machine.

- [ ] Real ACPI table parsing (RSDP → XSDT → FADT → PM1a registers).
- [ ] PCIe ECAM filtering: exclusive GPU assignment (RX 6900 XT +
      iGPU), hide the inactive GPU from the guest.
- [ ] UART logging pipeline from hypervisor to agent.
- [ ] Linux agent (systemd service, `/dev/bareswap` mailbox).
- [ ] Watchdog tuning + recovery drills on real hardware.
- [ ] Data-corruption audit: shared partitions, Fast Startup, hibernation
      files.

Exit criterion: daily-driver use on the target hardware with the
rollback path verified.

## Out of scope (v1)

- Intel VT-x, more than two slots, GPU sharing, live migration.