// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hypercall ABI (agent -> hypervisor).
//!
//! The agent requests a swap by writing an [`HvRequest`] frame into the
//! shared page (see [`crate::shared`]) and then enters S3. The hypervisor
//! picks the frame up before power is cut and, if the swap was requested,
//! freezes the current OS instead of powering off, then hands control to the
//! target OS wake vector.
//!
//! Wired via `VMMCALL` and the 4 KiB shared-page mailbox in `bareswap-uefi`
//! (DEMO/LINUX modes; REAL-mode mailbox dispatch is pending), `drivers/linux`,
//! and `drivers/windows`.

use crate::{FRAME_SIZE, MAGIC, PROTOCOL_VERSION};

/// Hypercall identifiers (field `hypercall` in [`HvRequest`]).
pub const HYPERCALL_NOP: u32 = 0;
/// Agent liveness ping; resets the hypervisor watchdog.
pub const HYPERCALL_HEARTBEAT: u32 = 1;
/// Ask the hypervisor to swap to `target_os` on the next sleep entry.
pub const HYPERCALL_REQUEST_SWAP: u32 = 2;
/// Read the current hypervisor/OS status.
pub const HYPERCALL_QUERY_STATUS: u32 = 3;
/// Freeze the current OS context without cutting power (used by swap).
pub const HYPERCALL_FREEZE: u32 = 4;
/// Resume a frozen OS context.
pub const HYPERCALL_THAW: u32 = 5;
/// Abort a pending swap and stay in the current OS (watchdog rollback).
pub const HYPERCALL_ROLLBACK: u32 = 6;
/// Append a log line to the hypervisor ring buffer (for log export).
pub const HYPERCALL_LOG: u32 = 7;
/// Copy the hypervisor ring-log tail into the shared-page log window.
pub const HYPERCALL_READ_LOG: u32 = 8;

/// Agent -> hypervisor request frame.
///
/// Layout: 16 x `u32` = 64 bytes (cache-line aligned). `magic`/`version`
/// guard against a stale agent talking to a new hypervisor (or vice versa).
/// `seq` is echoed back in [`HvResponse::seq`] so the agent can distinguish
/// fresh responses from stale mailbox contents.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HvRequest {
    /// [`MAGIC`](crate::MAGIC).
    pub magic: u32,
    /// [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION).
    pub version: u32,
    /// One of the `HYPERCALL_*` constants.
    pub hypercall: u32,
    /// Target OS slot id (`0` = [`SLOT_NONE`](crate::SLOT_NONE), not
    /// applicable / current slot for queries).
    pub target_os: u32,
    /// Bitflags from [`shared_flags`](crate::shared::shared_flags).
    pub flags: u32,
    /// Monotonic request sequence number echoed in [`HvResponse::seq`].
    pub seq: u32,
    /// Zeroed padding; reserved for future use.
    pub reserved: [u32; 10],
}

impl HvRequest {
    /// A valid, zeroed request frame of the current protocol version.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            hypercall: HYPERCALL_NOP,
            target_os: crate::SLOT_NONE,
            flags: 0,
            seq: 0,
            reserved: [0; 10],
        }
    }

    /// Check that the frame comes from a compatible agent.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.magic == MAGIC && self.version == PROTOCOL_VERSION
    }
}

impl Default for HvRequest {
    fn default() -> Self {
        Self::new()
    }
}

/// Hypervisor -> agent response frame.
///
/// Layout: 16 x `u32` = 64 bytes (cache-line aligned). Written by the
/// hypervisor into the same shared page; the agent polls `seq` and
/// `status` after a hypercall.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HvResponse {
    /// [`MAGIC`](crate::MAGIC).
    pub magic: u32,
    /// [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION).
    pub version: u32,
    /// One of the [`HvStatus`](crate::status::HvStatus) codes.
    pub status: u32,
    /// Slot id of the OS the hypervisor considers active.
    pub active_os: u32,
    /// Echoed [`HvRequest::seq`] for the request this response answers.
    pub seq: u32,
    /// Zeroed padding; reserved for future use.
    pub reserved: [u32; 11],
}

impl HvResponse {
    /// A valid, zeroed response frame of the current protocol version.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            status: crate::status::HvStatus::Ok.as_code(),
            active_os: crate::SLOT_NONE,
            seq: 0,
            reserved: [0; 11],
        }
    }

    /// Check that the frame comes from a compatible hypervisor.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.magic == MAGIC && self.version == PROTOCOL_VERSION
    }
}

impl Default for HvResponse {
    fn default() -> Self {
        Self::new()
    }
}

// Compile-time guards: frames must stay exactly one aligned cache line.
const _: () = assert!(core::mem::size_of::<HvRequest>() == FRAME_SIZE);
const _: () = assert!(core::mem::align_of::<HvRequest>() == FRAME_SIZE);
const _: () = assert!(core::mem::size_of::<HvResponse>() == FRAME_SIZE);
const _: () = assert!(core::mem::align_of::<HvResponse>() == FRAME_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_frame_is_valid_when_fresh() {
        let req = HvRequest::new();
        assert!(req.is_valid());
    }

    #[test]
    fn request_frame_rejects_wrong_magic() {
        let mut req = HvRequest::new();
        req.magic = 0xDEAD_BEEF;
        assert!(!req.is_valid());
    }

    #[test]
    fn request_frame_rejects_wrong_version() {
        let mut req = HvRequest::new();
        req.version = PROTOCOL_VERSION + 1;
        assert!(!req.is_valid());
    }

    #[test]
    fn response_frame_is_valid_when_fresh() {
        let resp = HvResponse::new();
        assert!(resp.is_valid());
        assert_eq!(resp.status, crate::status::HvStatus::Ok.as_code());
    }

    #[test]
    fn frame_field_offsets_are_stable() {
        assert_eq!(core::mem::offset_of!(HvRequest, magic), 0);
        assert_eq!(core::mem::offset_of!(HvRequest, version), 4);
        assert_eq!(core::mem::offset_of!(HvRequest, hypercall), 8);
        assert_eq!(core::mem::offset_of!(HvRequest, target_os), 12);
        assert_eq!(core::mem::offset_of!(HvRequest, flags), 16);
        assert_eq!(core::mem::offset_of!(HvRequest, seq), 20);
        assert_eq!(core::mem::offset_of!(HvRequest, reserved), 24);

        assert_eq!(core::mem::offset_of!(HvResponse, magic), 0);
        assert_eq!(core::mem::offset_of!(HvResponse, version), 4);
        assert_eq!(core::mem::offset_of!(HvResponse, status), 8);
        assert_eq!(core::mem::offset_of!(HvResponse, active_os), 12);
        assert_eq!(core::mem::offset_of!(HvResponse, seq), 16);
        assert_eq!(core::mem::offset_of!(HvResponse, reserved), 20);
    }

    #[test]
    fn frames_roundtrip_through_raw_bytes() {
        let req = HvRequest {
            hypercall: HYPERCALL_REQUEST_SWAP,
            target_os: 1,
            seq: 42,
            ..HvRequest::new()
        };
        // SAFETY: HvRequest is repr(C), 64 bytes, all integer fields with no padding.
        let bytes: [u8; FRAME_SIZE] = unsafe { core::mem::transmute(req) };
        // SAFETY: `bytes` came directly from a valid HvRequest of identical size.
        let back: HvRequest = unsafe { core::mem::transmute(bytes) };
        assert_eq!(req, back);
    }
}
