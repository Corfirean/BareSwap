# Stage 1 prototype: running the UEFI app in QEMU

This is the stage-1 smoke test: build `bareswap-uefi.efi`, boot it under
OVMF in QEMU, and watch the banner + `BootOrder` dump on the serial
console.

## Prerequisites

- Rust toolchain (pinned nightly via `rust-toolchain.toml`).
- QEMU with KVM optional: `qemu-system-x86_64` on PATH.
- OVMF firmware images (EDK2 UEFI):
  - Windows: download `OVMF_CODE.fd` + `OVMF_VARS.fd` from a trusted
    EDK2 build (e.g. the release assets of
    [tasmod/qemu-ovmf-windows](https://github.com/tasmod/qemu-ovmf-windows/releases))
    and place them in `proto/stage1/ovmf/`.
  - Linux: usually `/usr/share/OVMF/OVMF_CODE.fd` and
    `/usr/share/OVMF/OVMF_VARS.fd` (packages `ovmf` / `edk2-ovmf`).

> The `ovmf/` and `work/` directories are gitignored; never commit
> firmware or disk images.

## Run

```powershell
# from the repository root (Windows PowerShell)
.\proto\stage1\run-qemu.ps1
```

The script:

1. Builds `bareswap-uefi` for `x86_64-unknown-uefi` (release).
2. Creates a fresh UEFI disk image in `proto/stage1/work/` with the
   app at `\EFI\BOOT\BOOTX64.EFI` (using `efiformat`-free raw FAT image
   generation via `fslabel`/`mcopy` if available, otherwise it reuses
   an existing ESP image).
3. Boots QEMU with OVMF, serial redirected to stdio, and SVM exposed
   (`-cpu host,+vmcb_clean` not required for stage 1 — the app only
   reads CPUID).

On Linux, run the equivalent commands from the script header manually.

## What you should see

```
=== BareSwap UEFI stage-1 prototype ===
hv version: 0.1.0

BootOrder (N entries):
  Boot0000
  ...
Boot0000: ACTIVE - "Windows Boot Manager"
...
```

The same banner is written to COM1 (16550), so it also appears in the
QEMU serial console (`-serial mon:stdio`).

## Troubleshooting

- **Black screen / no output**: make sure QEMU was started with
  `-serial mon:stdio`; the UEFI console output and the COM1 output are
  independent.
- **"BootOrder: not found"**: normal on a fresh OVMF image with no boot
  entries; the app still prints its banner.
- **SVM checks**: stage 1 only decodes CPUID; if you want to see the
  SVM feature decode, run with `-cpu host` on an AMD machine (or
  `-cpu EPYC` under TCG).