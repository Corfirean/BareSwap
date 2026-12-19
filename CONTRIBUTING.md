# Contributing to BareSwap

Thanks for your interest! BareSwap is an early-stage research prototype
(stage 1 of 4); the skeleton, protocol and docs are the current focus.

## Ground rules

- Read [AGENTS.md](AGENTS.md) first — it defines the workspace layout,
  `no_std` discipline, stage markers and lint policy that every change
  must follow.
- English only: code, comments, docs, commits, issues.
- Be explicit about the stage a change belongs to; mark unfinished work
  with `TODO(stage-N)`.

## Commit style

Conventional Commits:

```
feat: add SLP_EN intercept decision logic
fix: correct PM1a SLP_TYPE bit layout
docs: document stage-2 swap trampoline
chore: bump uefi to 0.42
```

- Subject: imperative, ≤ 72 characters.
- Body (optional): why, not what. Reference issues as `Closes #123`.

## Development workflow

1. Fork/branch, keep branches focused.
2. Make the change; keep the workspace green:

   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo clippy -p bareswap-uefi --target x86_64-unknown-uefi -- -D warnings
   cargo test --workspace
   cargo build -p bareswap-uefi --target x86_64-unknown-uefi
   ```

3. Pure logic needs unit tests. Hardware paths need a documented
   `// SAFETY:` comment and, if untestable on the host, a `TODO(stage-N)`.
4. Open a pull request describing: what, why, how it was tested, and
   which roadmap stage it advances.

## Testing policy

- Host-testable crates (`bareswap-protocol`, `bareswap-hv`,
  `bareswap-agent`, `bareswap-uefi::bootvars`): unit tests are required
  for new logic.
- UEFI binary and Tauri app: build verification in CI; manual testing
  via the QEMU script in `proto/stage1/` (UEFI) is welcome in PRs.

## Safety

Do not install BareSwap components on a daily-driver machine until
stage 4. Bugs in NVRAM handling or S3 interception can brick boots.

## License

By contributing you agree that your contributions are licensed under
MIT OR Apache-2.0, dual-licensed as described in the repository root.