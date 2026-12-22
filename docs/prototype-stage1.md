# Stage 1 prototype: running the UEFI app in QEMU

This is the stage-1 smoke test: build `bareswap-uefi.efi`, boot it under
OVMF in QEMU, and watch the banner + `BootOrder` dump on the serial
console.

## Prerequisites

- Rust toolchain (pinned nightly via `rust-toolchain.toml`).
- QEMU with KVM optional: `qemu-system-x86_64` on PATH (on Windows:
  `winget install SoftwareFreedomConservancy.QEMU`; `run-qemu.ps1` also
  checks `C:\Program Files\qemu`).
- OVMF firmware images (EDK2 UEFI):
  - Windows: download the latest prebuilt archive from
    [rust-osdev/ovmf-prebuilt](https://github.com/rust-osdev/ovmf-prebuilt/releases),
    and copy `x64/code.fd` -> `proto/stage1/ovmf/OVMF_CODE.fd` and
    `x64/vars.fd` -> `proto/stage1/ovmf/OVMF_VARS.fd`.
  - Linux: usually `/usr/share/OVMF/OVMF_CODE.fd` and
    `/usr/share/OVMF/OVMF_VARS.fd` (packages `ovmf` / `edk2-ovmf`).

> The `ovmf/` and `work/` directories are gitignored; never commit
> firmware or disk images.

## Run

```powershell
# from the repository root (Windows PowerShell)
.\proto\stage1\run-qemu.ps1

# decode AMD SVM + NPT under software TCG
.\proto\stage1\run-qemu.ps1 -Cpu EPYC

# native hardware nested SVM + NPT + NRIPS via WSL2 /dev/kvm
.\proto\stage1\run-qemu.ps1 -Kvm

# first run only: pin the SHA-256 of your OVMF files after checking them
.\proto\stage1\run-qemu.ps1 -TrustOnFirstUse
```

OVMF images (and the `vmlinuz` used by `test-qemu.ps1 -Linux`) are checked
against a `SHA256SUMS` file next to them. A missing or mismatching pin
stops the script; `-TrustOnFirstUse` records the current hashes once you
have verified the downloads (CI-03).

The script:

1. Builds `bareswap-uefi` for `x86_64-unknown-uefi` (release).
2. Compiles `proto/stage1/mkesp.rs` (when missing, stale, or `-Rebuild`
   is passed) and builds a fresh MBR-partitioned FAT16 ESP image
   (`proto/stage1/work/esp.img`, partition type `0xEF`) with the app at
   `\EFI\BOOT\BOOTX64.EFI` and `\EFI\BARESWAP\config.json` containing
   `"demo_mode": true` (`mkesp --config=<file>`, written with a VFAT long
   file name entry). Without that opt-in the app runs no demo: it boots
   the original OS or returns to firmware `BootOrder` (BOOT-02).
3. Boots QEMU (`-machine q35 -m 256M`) with OVMF and serial output
   attached directly to the PowerShell console (`-nographic`; pass `-Gui`
   to also open a graphical window with `-serial mon:stdio`).

On Linux, run the equivalent commands from the script header manually.

In the two-Linux demo (`test-qemu.ps1 -Linux`, `"linux_demo": true`) each
slot hands over to the other only through its PID 1 `VMMCALL`. With an
initrd present, guest `HLT` is not intercepted: kernel idle is an ordinary
wait for the next interrupt, not a yield. Legacy PCI config access through
`0xCF8`/`0xCFC` is emulated with the slot's device filter (HV-19), so both
kernels enumerate the bus; because the demo assigns no devices, the kernel
command line adds `initcall_blacklist=ahci_pci_driver_init` to keep both
slots off the shared SATA boot disk.

## What you should see

```
[COM1] 16550 UART initialized (115200 8N1)

=== BareSwap UEFI stage-1 prototype ===
hv version: 0.1.0 (stage-1 prototype)
cpu svm=true npt=true nrips=false

BootOrder (4 entries):
  Boot0000
  ...
Boot0000: ACTIVE - "BootManagerMenuApp"
...
```

The `[COM1]` self-check line is written directly via our 16550 UART
driver; subsequent lines go through UEFI `stdout` (which OVMF mirrors
to COM1 without duplicating lines). Post-`ExitBootServices` (stage 2),
hypervisor logging switches exclusively to `bareswap_hv::com::Uart`.

## Troubleshooting

- **Black screen / no output**: run without `-Gui` so QEMU uses
  `-nographic` and prints COM1 straight into the terminal.
- **"BootOrder: unreadable" / not found**: normal on a fresh OVMF image
  with no boot entries; the app still prints its banner and SVM probe.
- **SVM checks**: stage 1 only decodes CPUID; if you want to see the
  SVM feature decode, run with `-cpu host` on an AMD machine (or
  `-cpu EPYC` under TCG).