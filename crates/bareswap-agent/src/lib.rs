// SPDX-License-Identifier: MIT OR Apache-2.0

//! BareSwap OS agent.
//!
//! The agent is the OS-side half of BareSwap (spec §3-§4). It:
//!
//! * talks to the hypervisor through the shared-page mailbox
//!   ([`bareswap_protocol`]) once installed,
//! * keeps the OS profile (RAM quota, GPU binding, owned partitions),
//! * performs platform hooks around a swap (sync, S3 entry, Fast Startup
//!   checks).
//!
//! Stage 1 status: the protocol/client layer is real; platform hooks are
//! documented stubs returning [`platform::PlatformError::NotImplemented`].
//! The tray UI (stage 3) consumes this crate through [`client::HvClient`].

#![deny(unsafe_op_in_unsafe_fn)]

pub mod client;
pub mod dto;
pub mod eventlog;
pub mod installer;
pub mod platform;
pub mod profile;
pub mod safety;
pub mod store;

pub use bareswap_protocol as protocol;
