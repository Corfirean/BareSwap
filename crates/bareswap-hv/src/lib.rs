// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap thin hypervisor core.
//!
//! Design goals (see `docs/architecture.md`):
//!
//! * Partition physical RAM into per-OS slots (quotas from the OS profile).
//! * Intercept ACPI S3 (`PM1a_CNT_BLK.SLP_EN`) so a requested swap becomes a
//!   freeze + handoff instead of a real power-off.
//! * Filter PCIe devices per slot so guest drivers do not fight over the
//!   "other" OS's GPU.
//! * Watchdog: if the target OS does not come back in N seconds, roll back
//!   to the previous OS or reboot into the plain UEFI menu.
//!
//! Crate policy:
//!
//! * `no_std` (host tests may link `std`).
//! * Pure logic (parsers, allocators, state machines) lives in testable
//!   modules without hardware access.
//! * Hardware-facing code (port I/O, VMX/SVM instructions, MSR access) is
//!   isolated in small modules and gated behind features/`cfg`.
//! * Every stub carries a `TODO(stage-N):` marker referencing the roadmap
//!   (`docs/roadmap.md`).

#![cfg_attr(not(test), no_std)]

pub mod acpi;
pub mod bluepill;
pub mod com;
pub mod e820;
pub mod efi_memmap;
pub mod host_env;
pub mod iommu;
pub mod linux_boot;
pub mod mailbox;
pub mod npt;
pub mod pcie;
pub mod ringlog;
pub mod slot;
pub mod smp;
pub mod svm;
pub mod watchdog;

pub use bareswap_protocol as protocol;

/// Hypervisor build identity, printed at boot and in log exports.
pub const HV_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (stage-1 prototype)");
