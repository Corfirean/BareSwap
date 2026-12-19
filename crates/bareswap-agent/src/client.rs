// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hypervisor client abstraction.
//!
//! The tray app and background services depend on [`HvClient`], never on a
//! concrete transport. Stage 1 ships [`FallbackClient`] (no hypervisor
//! installed yet); stage 2/3 add the real mailbox driver (Windows kernel
//! driver / `/dev/bareswap` on Linux).

use bareswap_protocol::{abi::HvRequest, status::HvStatus};

/// Operations the agent needs from the hypervisor.
pub trait HvClient {
    /// Query the hypervisor's current status.
    fn status(&mut self) -> HvStatus;

    /// Request a swap to `target_slot`. The hypervisor arms the S3
    /// interception; the caller then triggers OS sleep.
    fn request_swap(&mut self, target_slot: u32) -> Result<HvStatus, ClientError>;

    /// Send a heartbeat (resets the hypervisor wake watchdog).
    fn heartbeat(&mut self) -> Result<(), ClientError>;

    /// Build the request frame for `hypercall` (shared by transports).
    fn build_request(&self, hypercall: u32, target_slot: u32, seq: u32) -> HvRequest {
        let mut req = HvRequest::new();
        req.hypercall = hypercall;
        req.target_os = target_slot;
        req.seq = seq;
        req
    }
}

/// Client-side transport errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    /// No hypervisor present: the agent can only offer the BootNext
    /// reboot fallback (spec: yellow status dot).
    NoHypervisor,
    /// The mailbox transport failed (driver missing, page unmapped, ...).
    Transport,
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoHypervisor => f.write_str("hypervisor not installed"),
            Self::Transport => f.write_str("hypervisor transport error"),
        }
    }
}

impl core::error::Error for ClientError {}

/// Fallback client used when no hypervisor is installed.
///
/// Status is always [`HvStatus::NotSupported`]; swap requests fail with
/// [`ClientError::NoHypervisor`] so the UI can show the "reboot to UEFI"
/// path instead.
#[derive(Debug, Default)]
pub struct FallbackClient;

impl HvClient for FallbackClient {
    fn status(&mut self) -> HvStatus {
        HvStatus::NotSupported
    }

    fn request_swap(&mut self, _target_slot: u32) -> Result<HvStatus, ClientError> {
        Err(ClientError::NoHypervisor)
    }

    fn heartbeat(&mut self) -> Result<(), ClientError> {
        Err(ClientError::NoHypervisor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bareswap_protocol::abi::HYPERCALL_REQUEST_SWAP;

    #[test]
    fn fallback_reports_not_supported() {
        let mut c = FallbackClient;
        assert_eq!(c.status(), HvStatus::NotSupported);
        assert_eq!(c.request_swap(1), Err(ClientError::NoHypervisor));
        assert_eq!(c.heartbeat(), Err(ClientError::NoHypervisor));
    }

    #[test]
    fn build_request_fills_fields() {
        let c = FallbackClient;
        let req = c.build_request(HYPERCALL_REQUEST_SWAP, 2, 7);
        assert!(req.is_valid());
        assert_eq!(req.hypercall, HYPERCALL_REQUEST_SWAP);
        assert_eq!(req.target_os, 2);
        assert_eq!(req.seq, 7);
    }
}
