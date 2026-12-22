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
<USB>:\EFI\BOOT\BOOTX64.EFI       <- copy from target\x86_64-unknown-uefi\release\bareswap-uefi.efi
<USB>:\EFI\BARESWAP\config.json  <- {"version":1,"protection":{"demo_mode":true}}
```

The self-test runs only with `"demo_mode": true` (BOOT-02). Without it the
app boots the original OS loader or returns to the firmware boot menu.

(Optional) To run the two-Linux AMD-V hot-swap test on bare metal, add
`"linux_demo": true` next to `demo_mode`, disable Secure Boot (the unsigned
kernel is refused otherwise, BOOT-08), and also place:

```text
<USB>:\EFI\BARESWAP\VMLINUZ   <- x86-64 Linux 6.x bzImage (e.g. Alpine vmlinuz-virt)
<USB>:\EFI\BARESWAP\INITRD    <- optional initramfs (built by proto/stage1/mkinitrd.rs)
```

When `INITRD` is present, both Linux slots boot cleanly into PID 1 userspace
with zero kernel panic, detect `"BareSwapHV"` via `CPUID 0x4000_0001`, and
perform a live round-trip `VMMCALL` hot-swap (`Slot 1 -> Slot 2 -> Slot 1
resumed in-place from RAM`).

## 3. Booting Safely via BIOS Boot Menu

1. Reboot and press the motherboard **One-Time Boot Menu** key (`F8` on ASUS, `F11` on MSI/ASRock, `F12` on Gigabyte).
2. Select `UEFI: <Your USB Drive>`.
3. Observe the UEFI console, GOP status banner, and live on-screen framebuffer console (or COM1 serial header at `115200 8N1`):
   - `cpu svm=true npt=true nrips=true logical_cpus=16`
   - `BootOrder` and `Boot####` entries (read-only dump)
   - `[ESP] found ...` bootloader discovery
   - Top GOP status bar: **Blue (2)** Slot 1 booting -> **Yellow (4)** Slot 1 live, switching to Slot 2 -> **Cyan (5)** Slot 2 live, resuming Slot 1 -> **Green (6)** `FULL DEMO OK` / `TWO-LINUX DEMO OK`.
4. Remove the USB drive and power-cycle — Windows boots completely untouched!

## 4. Verified Bare-Metal Hardware

| Platform | CPU | Mode | Result |
| --- | --- | --- | --- |
| AM5 B650 | AMD Ryzen 7 7700X (`16` threads, `svm=true npt=true nrips=true`) | 2-slot HV self-test (`BOOTX64.EFI`) | **PASS** (Green bar, 6 blocks, `FULL DEMO OK`) |
| AM5 B650 | AMD Ryzen 7 7700X (`16` threads, Zen 4) | 2× Alpine Linux `6.12.115-0-virt` + PID 1 `INITRD` (`VMMCALL` round-trip) | **PASS** (Green bar, 6 blocks, 0.179 s/slot, Slot 1 resumed live from RAM at 0.453 s, zero panic) |
| AM5 B650 | AMD Ryzen 7 7700X (`16` threads, Zen 4) | SMP AP bring-up (`EFI_MP_SERVICES_PROTOCOL`) + ESP `BOOT.LOG` + `BootGuard` | **PASS** (`smp_aps_svm_enabled=15/15`, 16/16 logical CPUs AMD-V enabled, `\EFI\BARESWAP\BOOT.LOG` persisted) |

## 5. Installing the Mailbox Driver (Test Environment Only)

- **Linux**: `cd drivers/linux && make && sudo insmod bareswap_drv.ko` -> creates `/dev/bareswap`.
- **Windows**: build `drivers/windows/bareswap_drv.sys` with WDK 10/11 (see `drivers/windows/README.md`) on a test-signing dual-boot partition -> exposes `\\.\BareSwap`.
- `bareswap-app` automatically detects either driver via `bareswap_agent::client::auto_client()` and switches from yellow fallback mode to green active mode.
