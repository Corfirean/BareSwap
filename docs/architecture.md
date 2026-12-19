# BareSwap Architecture

How the pieces fit together. Product intent lives in
[specification.md](specification.md); delivery order in
[roadmap.md](roadmap.md).

## Big picture

```
            +----------------------------------------------+
            |              BareSwap hypervisor             |
            |   (thin SVM hypervisor, installed on ESP)    |
            |                                              |
            |  +------------------+  +------------------+  |
            |  | Slot 1 (Windows) |  | Slot 2 (Linux)  |  |
            |  | RAM quota 16 GiB |  | RAM quota 16GiB |  |
            |  | GPU 01:00.0      |  | iGPU            |  |
            |  +------------------+  +------------------+  |
            |            NPT per slot | watchdog          |
            +----------------------------------------------+
                 ^                        ^
     mailbox     |                        |  mailbox
   (shared page) |                        |
+----------------+---------+   +--------------------------+
| Agent (Windows service)  |   | Agent (systemd service)  |
| + Tauri tray popover     |   | (stage 4)                |
+--------------------------+   +--------------------------+
```

Boot flow:

1. UEFI firmware → BareSwap loader (first entry in `BootOrder`).
2. The loader verifies SVM support, builds slot maps from E820, loads
   both guests' RAM images (or keeps them resident), installs VMCBs.
3. The "active" slot is `VMRUN`; the other slot's RAM is untouched.
4. The guest OS boots exactly as it would on bare metal (NPT makes its
   page tables work unchanged).

## Crates

### bareswap-protocol (`no_std`, zero deps)

The wire ABI between OS-side agents and the hypervisor:

- `HvRequest` / `HvResponse`: 64-byte (`#[repr(C, align(64))]`) frames —
  one aligned cache line, with a `seq` field echoed from request to
  response so callers can distinguish fresh replies from stale mailbox
  contents.
- Shared page header (`SharedHeader`): 64-byte aligned, magic, protocol
  version, flags, heartbeat sequence number, slot ids, 64-bit monotonic
  `last_heartbeat_ms`.
- Hypercall IDs: `NOP`, `HEARTBEAT`, `REQUEST_SWAP`, `QUERY_STATUS`,
  `FREEZE`, `THAW`, `ROLLBACK`, `LOG` (see `abi.rs`).
- `HvStatus`: machine-readable status codes shared by all components.
- `SLOT_NONE` (`0`): reserved slot id meaning "none" / "not applicable".

Rule: the protocol crate never grows dependencies; serde DTOs for the
agent/app live in `bareswap-agent::dto`.

### bareswap-hv (`no_std`)

Hypervisor core logic, kept host-testable by splitting pure state
machines from hardware access:

- `e820`: normalize E820 and EFI memory maps (`normalize_e820`,
  `normalize_regions`) to sorted, non-overlapping, 4 KiB-aligned usable
  regions with `Reserved`/`AcpiReclaim`/`AcpiNvs` subtracted.
- `slot`: carve per-OS RAM quotas out of the map (top-down), report
  shortfalls; `SlotList` holds the resulting extents.
- `watchdog`: `Disarmed → AwaitingBoot → Watching` state machine;
  heartbeats extend the deadline; expiry yields a rollback event.
- `com`: 16550 UART driver (stage-1 observability and stage-2
  post-`ExitBootServices` console via QEMU serial).
- `svm`: CPUID feature decode, 4 KiB `Vmcb` layout builder, 12 KiB
  `Iopm` bitmap, `IoioExitInfo` decoder, `GuestRegs`, `HostState`,
  `enable_svm`, and the register-preserving `vmrun_with_regs` assembly
  trampoline behind the `amdsvm` feature (verified end-to-end in QEMU).
- `npt`: pure 4-level AMD NPT builder/walker over `NptPool` supporting
  4 KiB and 2 MiB huge pages, `build_guest_identity_pt`, and software
  translation checking `VALID` + `USER` at every level (verified live
  with `VMEXIT_NPF` isolation in QEMU).
- `mailbox`: pure `no_std` 4 KiB `SharedPage` hypercall dispatcher
  implementing the `bareswap-protocol` mailbox ABI with `seq` echoing.
- `pcie`: pure PCIe `Bdf` parser, ECAM offset decoder, and per-slot
  `PcieFilter` (hides inactive GPU and companion functions).
- `acpi`: checksum-validated `RSDP`/`XSDT`/`RSDT`/`FADT`/`MCFG`/DSDT
  `\_S3` parsers, wrap-safe `PmTimerClock`, PM1 control block bit layout,
  and the pure `decide_pm_action` intercept decision (verified live in
  QEMU/OVMF).

### bareswap-uefi (`x86_64-unknown-uefi`)

The UEFI application binary:

- `bootvars` (host-tested): parse `BootOrder` (array of `u16` ids) and
  `Boot####` (`EFI_LOAD_OPTION`: attributes, UTF-16 description, device
  path) payloads.
- `uefi_app` (UEFI target only): console banner, COM1 banner, BootOrder
  dump. Stage 3 adds ESP scanning (SimpleFileSystem handles) and
  hypervisor installation with rollback.

The `uefi` crate dependency is target-gated so host `cargo test`/
`clippy` work without a panic-handler clash.

### bareswap-agent (std)

OS-side half:

- `client::HvClient` trait + `FallbackClient` (no hypervisor installed:
  status = `NotSupported`, swap requests fail with `NoHypervisor`).
- `dto`: serde DTOs (`AgentStatus`, `OsStatus`) shared with `bareswap-app`.
- `profile::OsProfile`: slot id, name, EFI loader path, RAM quota, GPU
  PCIe address, owned partitions (GPT `PARTUUID`s); validation +
  case-insensitive, deduplicated overlap detection.
- `platform::PlatformOps`: per-OS hooks (Fast Startup check, S3 entry,
  reboot-to-firmware, fs sync). Windows/Linux stubs return
  `NotImplemented` until stages 3/4.

### bareswap-app (std, Tauri 2)

Tray application: system tray icon, left-click popover (OS cards with
state + Swap button), right-click menu (Settings / Real Sleep / Reboot
to UEFI / Quit). Popover hides on focus loss. All hypervisor access
goes through `bareswap-agent::client`, currently in fallback mode.

## Swap sequence (target design)

1. UI → agent: `request_swap(target)`.
2. Agent → hypervisor mailbox: `REQUEST_SWAP` (pre-swap hooks already
   done: fs sync, session pause).
3. Hypervisor arms the watchdog (`AwaitingBoot`, rollback = current
   slot) and enables the PM1a intercept.
4. Agent triggers OS sleep; OS writes `SLP_EN|SLP_TYPE(S3)` to
   `PM1a_CNT_BLK`.
5. Hypervisor intercepts: freeze current slot, resume target slot
   (`VMRUN` with its VMCB), deliver an S3-resume event to the target.
6. Target OS heartbeats → watchdog moves to `Watching`.
7. No heartbeat within the deadline → rollback: resume the previous
   slot, mark the failed one cold, notify the UI.

## Failure handling

- SVM unavailable → loader refuses to install; plain boot chain kept.
- Swap request without hypervisor → agent offers BootNext reboot only
  (yellow tray dot).
- Watchdog expiry → automatic rollback (spec §5).
- Corrupted install → original `BootOrder` backup restores normal boot.