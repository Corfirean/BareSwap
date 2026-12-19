// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hypervisor client abstraction.
//!
//! The tray app and background services depend on [`HvClient`], never on a
//! concrete transport. Stage 1 ships [`FallbackClient`] (no hypervisor
//! installed yet); stage 2/3 add the real mailbox driver (Windows kernel
//! driver / `/dev/bareswap` on Linux).

use bareswap_protocol::{
    SLOT_NONE,
    abi::{
        HYPERCALL_HEARTBEAT, HYPERCALL_QUERY_STATUS, HYPERCALL_REQUEST_SWAP, HvRequest, HvResponse,
    },
    shared::SharedHeader,
    status::HvStatus,
};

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

/// Low-level transport carrying 64-byte [`HvRequest`]/[`HvResponse`] frames
/// between the OS agent and the BareSwap mailbox driver (`/dev/bareswap` on
/// Linux, `\\.\BareSwap` on Windows, or an in-memory harness in tests).
pub trait MailboxTransport {
    /// Submit `req` to the hypervisor (copy to `SharedPage + 0x40`, execute
    /// `VMMCALL`, read `HvResponse` from `SharedPage + 0x80`).
    fn call(&mut self, req: &HvRequest) -> Result<HvResponse, ClientError>;

    /// Read the 64-byte [`SharedHeader`] from `SharedPage + 0x00`.
    fn read_header(&mut self) -> Result<SharedHeader, ClientError>;
}

/// Real hypervisor client backed by any [`MailboxTransport`] (e.g.
/// `/dev/bareswap` ioctl driver).
#[derive(Debug)]
pub struct MailboxClient<T: MailboxTransport> {
    transport: T,
    next_seq: u32,
}

impl<T: MailboxTransport> MailboxClient<T> {
    /// Wrap `transport` with a monotonic sequence counter starting at `1`.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            next_seq: 1,
        }
    }

    /// Borrow the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Read the raw [`SharedHeader`] from the shared page.
    pub fn read_header(&mut self) -> Result<SharedHeader, ClientError> {
        let hdr = self.transport.read_header()?;
        if !hdr.is_valid() {
            return Err(ClientError::Transport);
        }
        Ok(hdr)
    }

    fn alloc_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        seq
    }

    fn send(&mut self, hypercall: u32, target_slot: u32) -> Result<HvStatus, ClientError> {
        let seq = self.alloc_seq();
        let req = self.build_request(hypercall, target_slot, seq);
        let resp = self.transport.call(&req)?;
        if !resp.is_valid() || resp.seq != seq {
            return Err(ClientError::Transport);
        }
        HvStatus::from_code(resp.status).ok_or(ClientError::Transport)
    }
}

impl<T: MailboxTransport> HvClient for MailboxClient<T> {
    fn status(&mut self) -> HvStatus {
        self.send(HYPERCALL_QUERY_STATUS, SLOT_NONE)
            .unwrap_or(HvStatus::InternalError)
    }

    fn request_swap(&mut self, target_slot: u32) -> Result<HvStatus, ClientError> {
        self.send(HYPERCALL_REQUEST_SWAP, target_slot)
    }

    fn heartbeat(&mut self) -> Result<(), ClientError> {
        match self.send(HYPERCALL_HEARTBEAT, SLOT_NONE)? {
            HvStatus::Ok => Ok(()),
            _ => Err(ClientError::Transport),
        }
    }
}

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

    struct MockDriverTransport {
        active_slot: u32,
        corrupt_seq: bool,
        last_req: Option<HvRequest>,
    }

    impl MailboxTransport for MockDriverTransport {
        fn call(&mut self, req: &HvRequest) -> Result<HvResponse, ClientError> {
            self.last_req = Some(*req);
            let mut resp = HvResponse::new();
            resp.active_os = self.active_slot;
            resp.seq = if self.corrupt_seq {
                req.seq.wrapping_add(1)
            } else {
                req.seq
            };
            resp.status = match req.hypercall {
                HYPERCALL_QUERY_STATUS | HYPERCALL_HEARTBEAT => HvStatus::Ok as u32,
                HYPERCALL_REQUEST_SWAP if req.target_os != self.active_slot => HvStatus::Ok as u32,
                HYPERCALL_REQUEST_SWAP => HvStatus::BadTarget as u32,
                _ => HvStatus::NotSupported as u32,
            };
            Ok(resp)
        }

        fn read_header(&mut self) -> Result<SharedHeader, ClientError> {
            let mut hdr = SharedHeader::new();
            hdr.active_slot = self.active_slot;
            Ok(hdr)
        }
    }

    #[test]
    fn mailbox_client_executes_status_heartbeat_swap_and_detects_bad_seq() {
        let transport = MockDriverTransport {
            active_slot: 1,
            corrupt_seq: false,
            last_req: None,
        };
        let mut client = MailboxClient::new(transport);

        assert_eq!(client.status(), HvStatus::Ok);
        assert_eq!(client.read_header().unwrap().active_slot, 1);
        assert_eq!(client.heartbeat(), Ok(()));
        assert_eq!(client.request_swap(2), Ok(HvStatus::Ok));
        assert_eq!(client.request_swap(1), Ok(HvStatus::BadTarget));
        assert_eq!(client.transport().last_req.unwrap().seq, 4);

        // Stale/corrupted response seq must be rejected as Transport error.
        let mut bad = MailboxClient::new(MockDriverTransport {
            active_slot: 1,
            corrupt_seq: true,
            last_req: None,
        });
        assert_eq!(bad.request_swap(2), Err(ClientError::Transport));
        assert_eq!(bad.heartbeat(), Err(ClientError::Transport));
    }
}
