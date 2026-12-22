# BareSwap Specification

This document is the product specification: what BareSwap is, what it
must do, and the constraints it operates under. Implementation status
lives in [roadmap.md](roadmap.md); mechanics live in
[architecture.md](architecture.md).

## 1. Goal

One machine, two complete OS installations (typically Windows 11 + a
Linux distro), switchable in seconds without a full reboot:

- Each OS boots normally (standard UEFI boot chain, no custom kernels).
- Each OS runs as a guest of a thin hypervisor with a fixed RAM quota.
- Devices are time-shared: the running OS owns every device, and each
  device is reset when it changes owner. A device that cannot be reset
  safely is pinned to one OS and hidden from the other (PCIe device
  filtering). Disk partitions stay per OS; shared partitions are
  flagged as conflicts. Details: [real-os-swap-design.md](real-os-swap-design.md).
- Switching = "fake S3": the current OS believes it is sleeping; the
  hypervisor actually hands the machine to the other slot.
- A watchdog guarantees that a failed swap rolls back to the previous OS.

### Non-goals (v1)

- More than two OS slots.
- Live migration of a running OS between slots.
- Two OSes using one GPU at the same moment (devices are time-shared,
  with a reset between owners).
- Supporting OSes other than Windows and Linux guests.

## 2. Swap mechanics (the core trick)

1. The agent (running inside the active OS) writes a swap request into
   the hypervisor shared page: target slot, pre-swap hook results.
2. The agent triggers the OS sleep path (Windows: `SetSuspendState`;
   Linux: `mem` to `/sys/power/state`).
3. The OS firmware interface writes `SLP_EN` (+ `SLP_TYPE=S3`) to the
   ACPI PM1a control block (`PM1a_CNT_BLK`).
4. The hypervisor intercepts that write instead of letting power gate:
   - the current slot's RAM stays allocated to it (frozen state),
   - the target slot's VM is resumed (its RAM was kept or reloaded),
   - the target OS sees a resume-from-S3 event and continues.
5. If the target OS does not send a heartbeat within N seconds, the
   watchdog rolls back: the previous slot is resumed and the failed one
   is marked cold.

Fallback path (no hypervisor / broken swap): plain UEFI boot via the
`BootNext` variable — the machine reboots into the chosen OS normally.

## 3. Components

### 3.1 UEFI discovery & setup (stage 1/3)

- Scan the ESP for bootloaders (`EFI/Microsoft/Boot/bootmgfw.efi`,
  `EFI/<distro>/grub.efi`, systemd-boot, OpenCore).
- Read `BootOrder`/`Boot####` from NVRAM; map options to OS profiles.
- Build a hardware inventory (RAM map via E820, GPUs via PCIe ECAM,
  disks via device paths).
- Install the BareSwap hypervisor loader as the first boot entry and
  keep the original `BootOrder` for full rollback.

### 3.2 Hypervisor core (stage 1/2/4)

- RAM slotting: carve each OS slot out of the E820 usable map according
  to its quota; overlapping reservations are rejected.
- Nested page tables (AMD NPT): each guest sees only its own RAM slice
  plus allowed MMIO; when ACPI `IVRS` reports AMD-Vi IOMMU hardware,
  4-level AMD-Vi I/O page tables and a full 2 MiB (65,536-entry) `RESERVED`
  Device Table are switched per slot with `INVALIDATE_IOMMU_ALL` +
  `COMPLETION_WAIT` (`bareswap-hv::iommu`, HV-05; unit-tested, pending
  bare-metal IVRS verification).
- ACPI interception: PM1a `SLP_EN` handling as described in §2.
- PCIe filtering: hide pinned devices from the slot that does not own
  them (ECAM config-space virtualization); reset shared devices on
  every swap.
- Watchdog & recovery: heartbeat protocol, rollback to the previous
  slot, cold-boot fallback via `BootNext`.

### 3.3 Runtime swap hooks (stage 3)

- Pre-swap: force filesystem syncs, pause user sessions, verify the
  target slot is bootable, check partition-conflict warnings.
- Post-swap: resume services, notify the tray UI, start heartbeats.

### 3.4 Agent & tray UI (stage 3)

- Background agent per OS: talks to the hypervisor over the shared-page
  mailbox; performs platform hooks.
- Tray popover (Tauri 2): OS list with status (active / sleeping in
  RAM / cold), RAM/GPU summary per OS, one-click Swap, hotkey to toggle.
- Settings: RAM quota sliders, device pinning (and the monitor binding
  of a pinned GPU), disk conflict checks, log export.
- Status indicator: green = hypervisor active; yellow = fallback mode
  (only "reboot to UEFI" available).

## 4. UI constraints

- The popover is compact: per-OS card shows name, state, RAM/GPU bar —
  no full system monitors.
- Swap must be reachable by a global hotkey.
- All destructive actions (uninstall, BootOrder reset) require explicit
  confirmation and offer the rollback path.

## 5. Reliability requirements

- A failed swap must never leave both OSes unbootable: the original
  UEFI boot chain is always preserved.
- The watchdog rollback must work even if the target OS crashes during
  early boot.
- Fast Startup (Windows hiberboot) must be detected and reported; it
  locks the NTFS hibernation file and is a data-corruption risk when
  both OSes write shared partitions.

## 6. Platform targets

- Development & testing: QEMU (OVMF, AMD SVM exposed via CPU flags).
- Hardware target: AMD B650 (AM5), Ryzen with SVM+NPT, dual GPU
  (discrete + iGPU), Windows + Linux dual boot.
- Intel VT-x support is out of scope for v1.