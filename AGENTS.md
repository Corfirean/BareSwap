# AGENTS.md — rules for AI coding agents

This file defines how AI agents (and humans) must work in this repository.
Follow it exactly; when in doubt, ask before deviating.

## Project identity

- BareSwap: a UEFI thin hypervisor + OS-switching system (dual-boot "hot
  swap" via fake S3, PCIe filtering, watchdog) with a Tauri tray agent.
- Public repo, English everywhere: code, docs, comments, commit messages,
  issue templates. Never commit Russian (or any non-English) text to the
  repo; converse with the maintainer in whichever language they use.

## Repository rules

1. **Workspace layout is fixed.** Five crates under `crates/`:
   `bareswap-protocol`, `bareswap-hv`, `bareswap-uefi`, `bareswap-agent`,
   `bareswap-app`. Do not add crates without asking.
2. **`no_std` discipline.** `bareswap-protocol` and `bareswap-hv` are
   `no_std` (with `cfg_attr(not(test), no_std)` so host tests can use
   `std`). `bareswap-uefi` is `no_std`+`no_main` on the UEFI target and
   std on the host (its `bootvars` module is host-tested). Hardware access
   must be isolated in small functions with `// SAFETY:` comments and
   `TODO(stage-N)` markers for unimplemented parts.
3. **Testable logic stays pure.** Parsing, allocation, state machines:
   plain functions over slices/structs with unit tests. Inline asm and
   port I/O never run in host tests.
4. **Protocol is dependency-free.** `bareswap-protocol` has zero
   dependencies, not even `serde`. Serde DTOs live in `bareswap-agent`.
5. **Stage markers.** Unimplemented functionality is marked
   `TODO(stage-N)` referencing `docs/roadmap.md`. Do not leave silent
   `todo!()`/`unimplemented!()` in shipped paths; stubs return a proper
   error variant instead.
6. **Lints are strict.** CI runs `cargo clippy --workspace --all-targets
   -- -D warnings` and the same for `bareswap-uefi` on
   `--target x86_64-unknown-uefi`. Code must be clippy-clean before any
   commit. `cargo fmt --all` is mandatory.
7. **Commits: Conventional Commits.** `feat:`, `fix:`, `docs:`, `chore:`,
   `test:`, `refactor:`, `ci:`. Subject ≤ 72 chars, imperative mood,
   English. One logical change per commit.
8. **Never commit** generated artifacts: `target/`, `proto/stage1/work/`,
   OVMF firmware, disk images (see `.gitignore`).
9. **Licensing.** New files start with the SPDX header
   `// SPDX-License-Identifier: MIT OR Apache-2.0`.
10. **Docs stay in sync.** Any change to ABI (`bareswap-protocol`),
    boot flow, or stage scope must update the relevant file in `docs/`.

## Toolchain

- Pinned nightly in `rust-toolchain.toml` (components: rustfmt, clippy,
  rust-src; target: `x86_64-unknown-uefi`).
- Workspace edition 2024, MSRV 1.98.
- `bareswap-agent` and `bareswap-app` must stay compatible with stable
  Rust where practical (the app is what users run).

## Verification checklist before committing

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p bareswap-uefi --target x86_64-unknown-uefi -- -D warnings
cargo test --workspace
cargo build -p bareswap-uefi --target x86_64-unknown-uefi
```