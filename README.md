# BareSwap

> Switch between two full OS installations (e.g. Windows + Linux) on one
> machine in seconds — without rebooting through firmware.

**Status: stage 1 (prototype skeleton).** Nothing here boots a real swap
yet; the repository contains the architecture, the wire protocol, and
compile-ready stubs for every component. See [docs/roadmap.md](docs/roadmap.md).

## The idea

BareSwap installs a thin type-1 hypervisor (AMD-V/SVM) on the EFI System
Partition. Both OSes keep booting normally, but each one runs inside its
own VM with a strict RAM quota. Switching OSes does not reboot the
machine:

1. The tray agent requests a swap and tells the current OS to enter S3.
2. The OS writes `SLP_EN` to the ACPI PM1 control block.
3. The hypervisor intercepts that write, freezes the current OS (its RAM
   stays allocated to it), and wakes the target slot instead.
4. A watchdog rolls back to the previous OS if the target never checks in.

The result feels like `Ctrl+Alt+F2`, but with two complete operating
systems, each with its own GPU and RAM budget.

## Workspace layout

| Crate | Target | Purpose |
|---|---|---|
| `crates/bareswap-protocol` | `no_std` | Wire ABI: hypercall frames, status codes, shared page |
| `crates/bareswap-hv` | `no_std` | Hypervisor core: E820, slot allocation, watchdog, UART, SVM/NPT stubs, ACPI intercept logic |
| `crates/bareswap-uefi` | `x86_64-unknown-uefi` | UEFI app: console/COM banner, `BootOrder` dump (ESP scan lands in stage 3) |
| `crates/bareswap-agent` | std | OS-side agent: hypervisor client, OS profiles, platform hooks |
| `crates/bareswap-app` | std | Tauri 2 tray application (popover UI, menu, status) |

## Building

The toolchain is pinned in `rust-toolchain.toml` (nightly, needed for the
`x86_64-unknown-uefi` target and edition 2024).

```sh
# host crates (protocol, hv, agent, app)
cargo build --workspace
cargo test --workspace

# UEFI application
cargo build -p bareswap-uefi --target x86_64-unknown-uefi

# tray app (Windows)
cargo build -p bareswap-app
```

A QEMU-based smoke test for the UEFI app lives in
[`proto/stage1/`](proto/stage1/README.md).

## Documentation

- [docs/specification.md](docs/specification.md) — full product specification
- [docs/architecture.md](docs/architecture.md) — how the pieces fit together
- [docs/roadmap.md](docs/roadmap.md) — the four delivery stages
- [AGENTS.md](AGENTS.md) — rules for AI coding agents working in this repo
- [CONTRIBUTING.md](CONTRIBUTING.md) — commit style, testing, review guide

## Safety note

BareSwap touches hypervisor state, NVRAM boot variables and OS power
management. Until stage 4 it is a research prototype: **do not install it
on a machine you care about.** The QEMU prototype path is the supported
one.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.