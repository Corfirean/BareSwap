# BareSwap

[![CI](https://github.com/Corfirean/BareSwap/actions/workflows/ci.yml/badge.svg)](https://github.com/Corfirean/BareSwap/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Two operating systems on one PC, and you switch between them the way you
would put a laptop to sleep and wake it up. No reboot, no firmware menu,
and the OS you leave keeps its open windows in RAM.

BareSwap is a small UEFI hypervisor for AMD CPUs, plus a tray app that
asks it to swap.

> **Status: research prototype.** Two Linux kernels already boot and swap
> back and forth under the hypervisor, in QEMU and on a real AMD B650
> board. Swapping two installed systems (Windows and Linux) is not done
> yet. Please don't install this on a machine you depend on.

## How it works

The hypervisor starts from the EFI System Partition before either OS.
Each OS then boots as usual, but inside its own "slot": a fixed share of
RAM, its own GPU and its own disk.

A swap goes like this:

1. You press **Swap** in the tray app.
2. The app puts the current OS to sleep (ACPI S3), just like the Sleep
   button does.
3. The hypervisor catches the moment the OS writes to the sleep register.
   Instead of powering down, it freezes that slot, leaving its memory where
   it is, and resumes the other one.
4. If the other OS doesn't check in within a few seconds, a watchdog
   switches back.

```
          ┌──────────── RAM ────────────┐
          │   Slot 1         Slot 2     │
          │  (Windows)      (Linux)     │
          │   running       frozen      │
          └──────┬───────────────┬──────┘
                 │  fake S3 ⇄    │
        ┌────────┴───────────────┴────────┐
        │   BareSwap hypervisor (AMD-V)   │
        │ NPT · IOMMU · PCIe filter · WDT │
        └─────────────────────────────────┘
                     UEFI firmware
```

Each slot sees only its own memory (nested page tables) and its own
devices. The PCIe filter hides the other slot's GPU and NVMe drive, and
the IOMMU keeps those devices from reaching the slot's RAM through DMA.

## What works today

| Area | State |
|---|---|
| Hypervisor core: SVM, nested paging, per-slot memory | Works in QEMU and on real hardware |
| Freeze one slot and resume the other (fake S3) | Works in QEMU with test guests |
| Two Alpine Linux kernels swapping live | Works in QEMU and on Ryzen 7 7700X / B650 |
| Watchdog with automatic rollback | Works in QEMU |
| Hiding devices from a slot (ECAM, CF8/CFC, BARs) | Works in QEMU |
| AMD-Vi IOMMU isolation | Written and unit-tested, not yet checked on hardware |
| Boot guard: Esc to skip, fail counter, fallback to your OS | Works on real hardware |
| Tray app, safety checks, install plan | Works. Writing the firmware boot order is still manual |
| Swapping two installed systems (Windows + Linux) | Not done |
| Multi-core guests in the real-OS mode | Not done. That mode runs on one CPU |

The full checklist is in [docs/roadmap.md](docs/roadmap.md).

## Requirements

- An AMD CPU with SVM (AMD-V). Intel VT-x is not supported.
- Rust nightly. The exact version is pinned in `rust-toolchain.toml`, and
  rustup installs it on first build.
- For testing: QEMU and OVMF firmware images.

## Build

```sh
cargo build --workspace        # host crates and the tray app
cargo test --workspace

cargo build --release -p bareswap-uefi --target x86_64-unknown-uefi
# -> target/x86_64-unknown-uefi/release/bareswap-uefi.efi
```

## Try it in QEMU

Put `OVMF_CODE.fd` and `OVMF_VARS.fd` into `proto/stage1/ovmf/`, then:

```powershell
# hypervisor self-test: slot isolation, fake S3 swap, watchdog
.\proto\stage1\test-qemu.ps1 -TrustOnFirstUse

# two Linux kernels swapping under the hypervisor
.\proto\stage1\test-qemu.ps1 -Linux -TrustOnFirstUse
```

The Linux test also needs a kernel: download Alpine's `vmlinuz-virt` and
save it as `proto/stage1/work/vmlinuz`. The test builds the tiny initrd
itself.

`-TrustOnFirstUse` records the SHA-256 of the firmware and the kernel on
the first run, and later runs refuse files that don't match. Drop the flag
once the hashes are pinned. Details and the
expected output are in [docs/prototype-stage1.md](docs/prototype-stage1.md).

## Try it on real hardware

Use a spare USB stick. Don't touch the internal disk. The steps are in
[docs/hardware-bringup.md](docs/hardware-bringup.md). By default the app
does nothing risky: unless `config.json` explicitly enables a demo, it
just boots your normal OS. Holding Esc during start-up skips the
hypervisor entirely.

## Repository layout

| Path | What's inside |
|---|---|
| `crates/bareswap-protocol` | Hypercall ABI shared by every part. No dependencies |
| `crates/bareswap-hv` | Hypervisor core (`no_std`): paging, SVM, IOMMU, PCIe, ACPI, watchdog |
| `crates/bareswap-uefi` | UEFI application that loads the hypervisor and starts the slots |
| `crates/bareswap-agent` | OS-side library: profiles, safety checks, install plan, platform hooks |
| `crates/bareswap-app` | Tauri 2 tray app |
| `drivers/` | Small Linux and Windows drivers that pass requests to the hypervisor |
| `proto/stage1/` | QEMU scripts and helpers that build the test disk image |
| `docs/` | Specification, architecture, roadmap, safety notes |

## Documentation

- [Specification](docs/specification.md): what BareSwap should do and why
- [Architecture](docs/architecture.md): how the pieces fit together
- [Roadmap](docs/roadmap.md): what's done and what's next
- [Safety and logging](docs/safety-and-logging.md): how it avoids bricking your machine
- [Hardware bring-up](docs/hardware-bringup.md): first boot on a real PC

## Contributing

Issues and pull requests are welcome. Before you open a PR, read
[CONTRIBUTING.md](CONTRIBUTING.md); the short version is: `cargo fmt`,
clippy with no warnings, tests passing, Conventional Commits. If you use
an AI coding agent, point it at [AGENTS.md](AGENTS.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE),
at your option.
