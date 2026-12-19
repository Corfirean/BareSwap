// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire protocol and shared-memory ABI for BareSwap.
//!
//! This crate is the contract between:
//!
//! * `bareswap-agent` (the OS-side tray agent),
//! * `bareswap-uefi` (the UEFI installer / bootloader stub),
//! * `bareswap-hv` (the thin hypervisor).
//!
//! Rules for this crate (see AGENTS.md):
//!
//! * `no_std`-compatible: no `std`, no heap in the hot path.
//! * ABI-stable: all cross-boundary types are `#[repr(C)]` with fixed-width
//!   integers. Never change field order or widths without bumping
//!   [`PROTOCOL_VERSION`] and documenting the migration.
//! * Frames are exactly one cache line (64 bytes) so the hypervisor can copy
//!   them with a single aligned read/write.
//! * Any change here requires updating `docs/architecture.md` and adding a
//!   layout test (size/offset assertions).

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod abi;
pub mod shared;
pub mod status;

/// Protocol magic written at the start of every frame/header.
/// ASCII: `"BSWP"`.
pub const MAGIC: u32 = 0x42_53_57_50;

/// Current protocol version. Bump on ANY layout or semantic change.
pub const PROTOCOL_VERSION: u32 = 1;

/// Size of one hypercall frame / shared header, in bytes (one cache line).
pub const FRAME_SIZE: usize = 64;

/// Reserved slot id meaning "no slot" / "not applicable".
pub const SLOT_NONE: u32 = 0;
