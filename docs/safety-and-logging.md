# BareSwap Safety, Anti-Brick Protection & Logging Specification

This document specifies BareSwap's defense-in-depth protections against
bricking, ESP corruption, filesystem/OS damage, and silent boot failures
across all supported v1 OS combinations (**Windows + Linux**,
**Linux + Linux**, **Windows + Windows**). The swap of two installed
systems ([real-os-swap-design.md](real-os-swap-design.md)) covers
Windows + Linux first; the other combinations follow later.

## 1. Threat Model & Non-Negotiable Invariants

1. **Zero-Brick Boot Chain**: BareSwap MUST never overwrite, delete, or
   corrupt any third-party bootloader (`\EFI\BOOT\BOOTX64.EFI`,
   `\EFI\Microsoft\Boot\bootmgfw.efi`, `\EFI\ubuntu\grubx64.efi`,
   `\EFI\systemd\systemd-bootx64.efi`, `\EFI\OC\OpenCore.efi`). All
   BareSwap binaries, configs, and logs live exclusively under
   `\EFI\BARESWAP\`.
2. **Automatic Recovery From Any Hang or Crash**: Two consecutive failed
   boots MUST automatically bypass the hypervisor and chainload the
   user's original OS without requiring a recovery USB stick.
3. **Zero Concurrent RW Filesystem Sharing**: Two simultaneously live
   OSes (one active, one frozen in RAM) MUST NEVER mount the same
   writable filesystem (NTFS, ext4, Btrfs, XFS, exFAT, FAT32) or the
   same Linux swap partition.
4. **Crash-Consistent Disks On Power Loss**: Every swap MUST flush OS
   page caches (`sync` / `FlushFileBuffers`) before triggering fake-S3
   so a sudden power outage leaves the frozen OS's disks journal-clean.
5. **Post-Mortem Observability**: Every boot, swap, watchdog rollback,
   and safety block MUST leave a durable, readable log trail even when
   no serial cable is attached.

---

## 2. Three-Layer Logging Architecture

### Layer A — UEFI Pre-`ExitBootServices` Persistent Log (ESP)
- Location: `\EFI\BARESWAP\logs\boot-0.log` (current boot), rotated on
  startup into `boot-1.log` .. `boot-4.log` (last 5 boots, max 64 KiB
  each, max 320 KiB total).
- **Space Guard**: Before writing, UEFI checks ESP free space. If free
  space is `< 4 MiB`, ESP file logging is skipped silently (zero risk
  of filling the ESP and breaking Windows Update or Linux `bootctl`).
- **Contents**: Timestamp (UEFI `GetTime`), BareSwap version, CPUID
  SVM/NPT/NRIPS/CPUs, `BootOrder` snapshot, `BareSwapBootState`
  (`fail_count`, `last_event`), discovered bootloaders, `config.json`
  validation status, and decision (`LAUNCH_HV` vs `BYPASS_SAFE_KEY` vs
  `BYPASS_FAIL_LIMIT`).

### Layer B — Hypervisor Runtime Ring Log (`bareswap-hv::ringlog`)
- 16 KiB lock-free `no_std` ring buffer in hypervisor-owned RAM.
- Records every post-`ExitBootServices` event with ACPI PM Timer
  millisecond timestamps:
  - ACPI discovery (`PM1a_CNT_BLK`, `PM_TMR`, `MCFG`, `S3_SLP_TYP`)
  - Slot RAM carving & NPT root creation
  - PCIe ECAM hidden BDFs (GPU + NVMe controllers)
  - Every `REQUEST_SWAP`, fake-S3 intercept, FPU/VMCB switch,
    `HEARTBEAT`, `#NPF` violation, and `WATCHDOG ROLLBACK`.
- **Guest Readout**: Protocol hypercall `HYPERCALL_READ_LOG` (`id = 8`)
  copies the newest hypervisor log bytes directly into the `SharedPage`
  log window (4-byte little-endian length prefix + UTF-8 payload) so the
  guest agent can persist the hypervisor log after every swap or rollback.
- **On-Screen Fallback**: Fatal UEFI/HV errors always render onto the
  GOP framebuffer console (`FbConsole`) with a red status bar.

### Layer C — Guest Agent Event Log (`swap-events.jsonl`)
- Stored atomically in the OS app-data directory (`%APPDATA%\BareSwap\`
  on Windows, `~/.local/share/bareswap/` on Linux), rotated at 5 MiB.
- Every swap attempt logs: pre-swap check results (Fast Startup,
  BitLocker, shared mounts, ESP state), flush duration, hypervisor
  response, post-swap resume confirmation, and pulled HV `RingLog` tail.
- One-click **Export Diagnostics Bundle** in the UI packages:
  `ProfileConfig` (sanitized), `BootBackup`, `swap-events.jsonl`,
  pulled HV `RingLog`, and (when accessible) `\EFI\BARESWAP\logs\`.

---

## 3. Five-Layer Anti-Brick Protection

### 3.1 Boot Guard (Dead-Man Switch & Safe-Key Escape)
- Stored in UEFI NVRAM variable `BareSwapBootState` under BareSwap's
  own vendor GUID (`8B4A1E20-7C3F-4D9A-9E11-524153574150`, 16-byte
  versioned struct with CRC32):
  - `magic: u32` (`0x4253_4253` = `"BSBS"`)
  - `version: u16` (`1`)
  - `fail_count: u8` (consecutive unconfirmed boots)
  - `max_failures: u8` (default `2`)
  - `flags: u32` (`TRIAL_BOOT`, `BYPASS_ONCE`, `LAST_ROLLBACK`)
  - `fallback_boot_id: u16` (original `Boot####` to chainload on bypass)
  - `checksum: u32`
- **Lifecycle**:
  1. **Install Trial (`BootNext`)**: Installer NEVER modifies
     `BootOrder` on first install. It copies `bareswap-uefi.efi` to
     `\EFI\BARESWAP\`, creates `Boot####`, sets `TRIAL_BOOT`, and sets
     one-shot `BootNext = BareSwap`. Only after the user boots into the
     OS and confirms health does the agent promote BareSwap in
     `BootOrder` (saving `BootBackup` in both OS config dir and
     `\EFI\BARESWAP\boot-backup.json`).
  2. **Pre-HV Increment**: Before `ExitBootServices`, `bareswap-uefi.efi`
     reads `BareSwapBootState`:
     - If the user presses or holds `Esc` during the 2-second safe-key
       window (polled via UEFI `SimpleTextInput`),
       immediately bypass HV and return/chainload `fallback_boot_id`.
     - If `fail_count >= max_failures`, log `BYPASS_FAIL_LIMIT`, clear
       `fail_count` or keep recovery flag, and immediately bypass HV to
       boot the original OS.
     - Otherwise increment `fail_count += 1` and persist to NVRAM before
       entering SVM.
  3. **Post-Boot Disarm**: Once the guest OS reaches userspace,
     `bareswap-agent` resets `fail_count = 0` via `efivarfs` on Linux
     or `SetFirmwareEnvironmentVariableW` (with `SeSystemEnvironmentPrivilege`
     verified via `GetLastError() == 0`) on Windows. Currently triggered
     manually via the **Reset Boot Guard** UI button (requires Administrator
     on Windows / root on Linux) or headlessly via `bareswap-app --confirm-boot`;
     `bareswap-agent::installer` generates UTF-8 Windows `NT AUTHORITY\SYSTEM`
     Task Scheduler XML and Linux `systemd` oneshot unit manifests as part of
     the dry-run `InstallPlan` (actual task registration is not yet automated).

### 3.2 Storage & Filesystem Isolation (Dual Mode)
BareSwap supports both hardware and software disk isolation:

| Mode | Topology | Mechanism | Protection Level |
| --- | --- | --- | --- |
| **Mode A: Dedicated NVMe/SATA per OS** (pinned storage; strongest, needs two drives) | Each OS has its own physical PCIe storage controller | Hide the inactive slot's PCIe device BDF (`bus:dev.fn`) via `PcieFilter` + initial BAR MMIO trapping (`BarTrapTable`) + AMD-Vi IOMMU 4-level I/O page tables with full 65,536-entry Device Table switching on slot swap (`iommu.rs`, pending bare-metal IVRS verification) | **ECAM + BAR MMIO + AMD-Vi I/O PT** (per-slot NVMe BDF list and full BAR size probing remain planned; verify IOMMU logs on target hardware) |
| **Mode B: Shared Disk, Separate Partitions** (default with one drive) | Both OSes share one physical NVMe/SSD; the controller is reset on every swap | Pre-swap hook enforces: (1) block swap if any partition in `other_slot.partitions` is mounted RW; (2) flush all filesystems (`sync` / `FlushFileBuffers`); (3) unmount shared data volumes or block swap if busy; (4) ESP kept `ro` or unmounted during swap | **Software-enforced** — prevents dirty cache collisions |

### 3.3 OS Combination Safety Matrix

| Combination | Mandatory Blockers (Swap / Install Refused) | Automated Pre-Swap Actions | Warnings & Recovery |
| --- | --- | --- | --- |
| **Windows 11 + Linux** | 1. Windows Fast Startup (`HiberbootEnabled == 1`)<br>2. Windows Hibernation enabled (`hiberfil.sys` active)<br>3. Shared writable NTFS/ext4/exFAT partition mounted in both slots<br>4. Same pinned device (GPU or storage) assigned to both slots | Windows: `FlushFileBuffers` on all volumes, verify no shared volume mounted, notify tray, `SetSuspendState(FALSE, FALSE, FALSE)`<br>Linux: `sync`, verify `/boot/efi` is `ro` or unmounted, verify no shared partition mounted, `systemd-sleep` / `/sys/power/state` | **BitLocker**: warn that chainloading under HV alters TPM PCR4/PCR7; require user confirmation that BitLocker recovery key is backed up.<br>**Modern Standby (S0ix)**: detect via `powercfg /a`; require S3 support.<br>**Windows Update**: may rewrite `BootOrder` to put Windows first — non-destructive; agent detects drift and offers 1-click re-enable. |
| **Linux + Linux** | 1. Shared `swap` partition (`swapon --show` overlap)<br>2. Shared writable data/root partition<br>3. Kernel `resume=` pointing to another slot's swap<br>4. Same pinned device (GPU or storage) assigned to both slots | `sync`, unmount/remount-ro `/boot/efi`, verify no shared mounts, trigger S3 via `/sys/power/state` | Kernel updates (`mkinitcpio`/`update-initramfs`/`grub-mkconfig`) stay isolated to each distro's own `/boot` and `\EFI\<distro>\`. |
| **Windows + Windows** | 1. Fast Startup or Hibernation enabled on either install<br>2. Shared writable NTFS partition mounted in both installs<br>3. Shared BCD/ESP bootloader path without distinct boot entries<br>4. Same pinned device (GPU or storage) assigned to both slots | `FlushFileBuffers`, dismount any shared data volume, trigger S3 | Prefer Mode A (separate NVMe per Windows install) so each Windows instance has an independent EFI/BCD and cannot mount the other's `C:` volume. |

### 3.4 Watchdog & Power-Loss Safety
- Every swap arms the hardware ACPI PM Timer watchdog (default 15 s
  for real OS resume, configurable 5–60 s in Settings).
- If the target OS fails to send a `HEARTBEAT` hypercall before the
  deadline, the hypervisor rolls back to the previous slot, marks the
  target slot `Cold`, and logs `WATCHDOG_ROLLBACK` in `RingLog`.
- If AC power is lost while Slot A is frozen in RAM and Slot B is
  active, Slot A's filesystems were flushed before fake-S3, so both OSes
  cold-boot cleanly on the next power-on.

---

## 4. Cross-OS Configuration & UI Architecture

- **Single Canonical Schema**: `ProfileConfig` (`bareswap-agent::store`)
  extended with:
  - Per-slot `nvme_pcie: Option<String>` (Mode A hardware disk hiding;
    segment 0, distinct from the GPU and from the other slot's devices,
    HV-07). Dedicated-NVMe mode without `nvme_pcie` on both slots is a
    swap blocker (`NVME_ISOLATION_UNCONFIGURED`).
  - `protection.demo_mode` / `protection.linux_demo`: explicit opt-ins for
    the UEFI self-test and dual-Linux demo (absent = off, BOOT-02/08).
  - `safety: SafetyConfig` (`max_boot_failures`, `watchdog_timeout_secs`,
    `require_bitlocker_ack`, `allow_shared_disk_mode`, `esp_logging`)
  - `hotkey: String` (e.g. `Ctrl+Alt+S`)
- **ESP Config Mirror**: `\EFI\BARESWAP\config.json` (read-only for the
  UEFI hypervisor, written atomically with temp-file + rename by the
  agent after validation).
- **Tauri 2 UI Tabs (Windows & Linux)**:
  1. **Swap**: Compact OS cards (Active / Sleeping in RAM / Cold), RAM &
     GPU summary, one-click Swap, global hotkey badge, HV status pill
     (Green = active, Yellow = fallback).
  2. **Settings**: Per-OS RAM quota, GPU PCIe BDF, dedicated NVMe PCIe
     BDFs (Mode A) or partition list (Mode B), watchdog timeout, hotkey.
  3. **Safety & Logs**: Live pre-flight checklist (Fast Startup,
     BitLocker, S3 support, disk/GPU conflicts, Boot Guard `fail_count`,
     `BootOrder` backup status), dry-run `InstallPlan` / `UninstallPlan`
     preview with confirmation, live HV + Agent log viewer, and 1-click
     **Export Diagnostics** + **Emergency Restore BootOrder**.

---

## 5. Verification Plan

1. **Pure unit tests (`cargo test --workspace`)**:
   - `BootGuardState` binary encode/decode, CRC32 validation, fail-count
     increment/reset, bypass decision (`SafeKey`, `FailLimit`, `Ok`).
   - `PcieFilter` hiding both GPU and NVMe controller BDFs.
   - `SafetyAudit` matrix across `Windows+Linux`, `Linux+Linux`, and
     `Windows+Windows` (Fast Startup, BitLocker, shared swap, shared
     mounts, S0ix-only, dedicated NVMe vs shared disk).
   - `HYPERCALL_READ_LOG` mailbox dispatch & ring-buffer pagination.
   - `SwapEventLog` JSONL append/rotation and diagnostics export.
2. **QEMU/OVMF automated tests (`test-qemu.ps1` + `-Linux`)**:
   - Verify boot-guard NVRAM state, ESP log rotation, and `HYPERCALL_READ_LOG`.
   - Hypervisor markers are anchored at line start (`^[HV]`) and guest
     markers must carry their slot prefix (`[S1]` / `[S2]`); any
     `[HV] FATAL` / `ERROR` / `BLOCKED` line fails the run (HV-21).
   - OVMF and `vmlinuz` are checked against pinned SHA-256 values
     (`SHA256SUMS`, `-TrustOnFirstUse` on the first run, CI-03).
3. **Real Hardware (AMD Ryzen 7 7700X / AM5 B650 via USB)**:
   - Safe-key (`Esc`) bypass test.
   - Simulated `fail_count >= 2` automatic recovery bypass test.
   - ESP `boot-0.log` inspection after bare-metal reboot.
