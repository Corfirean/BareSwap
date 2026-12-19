# BareSwap Real-Hardware Bring-Up Guide (Stage 4)

This guide covers safe, **non-destructive** bring-up of BareSwap on real AMD
x86-64 hardware (e.g. AMD Ryzen 7 7700X on an AM5 / B650 motherboard) without
modifying the host Windows installation, `BootOrder`, or internal SSD.

## 1. Prerequisites

1. **UEFI BIOS settings**:
   - Enable **SVM Mode** (AMD-V) in BIOS (`Advanced -> CPU Configuration -> SVM Mode`).
   - Disable **Secure Boot** temporarily (until `bareswap-uefi.efi` is signed with a custom MOK/PK).
2. **Windows safety check**:
   - Disable **Windows Fast Startup** (`Control Panel -> Power Options -> Choose what the power buttons do -> Turn on fast startup = OFF`, or `powercfg /h off`).
   - `bareswap-app` automatically detects `HiberbootEnabled` (read-only) and displays a warning banner if Fast Startup is active.
3. **Separate USB flash drive** (≥ 128 MiB, FAT32) — never touch the internal Windows ESP during bring-up!

## 2. Preparing the Safe Test USB Stick

Build the UEFI hypervisor binary:

```powershell
cargo build --release -p bareswap-uefi --target x86_64-unknown-uefi
```

Format a spare USB flash drive as **FAT32** and create:

```text
<USB>:\EFI\BOOT\BOOTX64.EFI   <- copy from target\x86_64-unknown-uefi\release\bareswap-uefi.efi
```

(Optional) To run the two-Linux AMD-V test on bare metal, also place an x86-64
Linux 6.x `bzImage` at `<USB>:\EFI\BARESWAP\VMLINUZ`.

## 3. Booting Safely via BIOS Boot Menu

1. Reboot and press the motherboard **One-Time Boot Menu** key (`F8` on ASUS, `F11` on MSI/ASRock, `F12` on Gigabyte).
2. Select `UEFI: <Your USB Drive>`.
3. Observe the UEFI console (and COM1 serial header if attached at `115200 8N1`):
   - `cpu svm=true npt=true nrips=true logical_cpus=16`
   - `BootOrder` and `Boot####` entries (read-only dump)
   - `[ESP] found ...` bootloader discovery
   - `[HV] ACPI: RSDP=... PM1a=... PM_TMR=... S3_SLP_TYP=... MCFG=...`
   - `[HV] FULL DEMO OK (...)`
4. Remove the USB drive and power-cycle — Windows boots completely untouched!

## 4. Installing the Mailbox Driver (Test Environment Only)

- **Linux**: `cd drivers/linux && make && sudo insmod bareswap_drv.ko` -> creates `/dev/bareswap`.
- **Windows**: build `drivers/windows/bareswap_drv.sys` with WDK 10/11 (see `drivers/windows/README.md`) on a test-signing dual-boot partition -> exposes `\\.\BareSwap`.
- `bareswap-app` automatically detects either driver via `bareswap_agent::client::auto_client()` and switches from yellow fallback mode to green active mode.
