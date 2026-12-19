// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared-page mailbox hypercall dispatcher.
//!
//! Pure `no_std` implementation of the 4 KiB shared-page ABI defined in
//! `bareswap_protocol::shared`:
//!
//! | Offset | Size | Contents      |
//! |--------|------|---------------|
//! | `0x00` | 64 B | `SharedHeader`|
//! | `0x40` | 64 B | `HvRequest`   |
//! | `0x80` | 64 B | `HvResponse`  |
//! | `0xC0` | ...  | reserved      |

use bareswap_protocol::abi::{
    HYPERCALL_HEARTBEAT, HYPERCALL_LOG, HYPERCALL_NOP, HYPERCALL_QUERY_STATUS,
    HYPERCALL_REQUEST_SWAP, HYPERCALL_ROLLBACK, HvRequest, HvResponse,
};
use bareswap_protocol::shared::{SharedHeader, shared_flags};
use bareswap_protocol::status::HvStatus;
use bareswap_protocol::{FRAME_SIZE, MAGIC, PROTOCOL_VERSION, SLOT_NONE};

use crate::watchdog::Watchdog;

/// 4 KiB-aligned shared mailbox page between the OS agent and hypervisor.
#[repr(C, align(4096))]
pub struct SharedPage {
    /// Shared status header at offset `0x00`.
    pub header: SharedHeader,
    /// Agent -> hypervisor request frame at offset `0x40`.
    pub request: HvRequest,
    /// Hypervisor -> agent response frame at offset `0x80`.
    pub response: HvResponse,
    /// Remaining reserved bytes of the 4 KiB page.
    pub reserved: [u8; 4096 - 3 * FRAME_SIZE],
}

const _: () = assert!(core::mem::size_of::<SharedPage>() == 4096);
const _: () = assert!(core::mem::align_of::<SharedPage>() == 4096);
const _: () = assert!(core::mem::offset_of!(SharedPage, header) == 0x00);
const _: () = assert!(core::mem::offset_of!(SharedPage, request) == 0x40);
const _: () = assert!(core::mem::offset_of!(SharedPage, response) == 0x80);

impl SharedPage {
    /// Create a freshly initialized shared page.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            header: SharedHeader::new(),
            request: HvRequest::new(),
            response: HvResponse::new(),
            reserved: [0; 4096 - 3 * FRAME_SIZE],
        }
    }
}

impl Default for SharedPage {
    fn default() -> Self {
        Self::new()
    }
}

/// Side effect requested by the dispatched hypercall for the HV main loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxAction {
    /// No further scheduler action required.
    None,
    /// Swap was armed for `target_slot`; wait for `PM1a_CNT_BLK` `SLP_EN`.
    SwapArmed {
        /// Target OS slot id.
        target_slot: u32,
    },
    /// Pending swap was cancelled / rollback requested.
    RollbackRequested,
    /// Agent appended a log entry for export.
    LogSubmitted,
}

/// Process `page.request` against `active_slot` and `watchdog`, writing the
/// response frame (with echoed `seq`) into `page.response`.
pub fn dispatch_hypercall(
    page: &mut SharedPage,
    active_slot: u32,
    now_ms: u64,
    watchdog: &mut Watchdog,
) -> MailboxAction {
    let req = page.request;
    let mut action = MailboxAction::None;

    let status = if !req.is_valid() {
        HvStatus::ProtocolMismatch
    } else {
        match req.hypercall {
            HYPERCALL_NOP | HYPERCALL_QUERY_STATUS => HvStatus::Ok,
            HYPERCALL_HEARTBEAT => {
                page.header.heartbeat_seq = req.seq;
                page.header.last_heartbeat_ms = now_ms;
                let _ = watchdog.heartbeat(active_slot, req.seq, now_ms);
                HvStatus::Ok
            }
            HYPERCALL_REQUEST_SWAP => {
                if req.target_os == SLOT_NONE || req.target_os == active_slot {
                    HvStatus::BadTarget
                } else if page.header.flags & shared_flags::SWAP_REQUESTED != 0 {
                    HvStatus::Busy
                } else {
                    page.header.flags |= shared_flags::SWAP_REQUESTED;
                    page.header.target_slot = req.target_os;
                    action = MailboxAction::SwapArmed {
                        target_slot: req.target_os,
                    };
                    HvStatus::Ok
                }
            }
            HYPERCALL_ROLLBACK => {
                page.header.flags &= !shared_flags::SWAP_REQUESTED;
                page.header.target_slot = SLOT_NONE;
                action = MailboxAction::RollbackRequested;
                HvStatus::Ok
            }
            HYPERCALL_LOG => {
                action = MailboxAction::LogSubmitted;
                HvStatus::Ok
            }
            _ => HvStatus::NotSupported,
        }
    };

    page.header.active_slot = active_slot;
    page.response = HvResponse {
        magic: MAGIC,
        version: PROTOCOL_VERSION,
        status: status.as_code(),
        active_os: active_slot,
        seq: req.seq,
        reserved: [0; 11],
    };
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_protocol_mismatch() {
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(1_000);
        page.request.magic = 0xDEAD_BEEF;
        page.request.seq = 9;
        let act = dispatch_hypercall(&mut page, 1, 100, &mut wd);
        assert_eq!(act, MailboxAction::None);
        assert_eq!(page.response.status, HvStatus::ProtocolMismatch.as_code());
        assert_eq!(page.response.seq, 9);
    }

    #[test]
    fn query_and_nop_echo_seq_and_active_slot() {
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(1_000);
        page.request.hypercall = HYPERCALL_QUERY_STATUS;
        page.request.seq = 42;
        let act = dispatch_hypercall(&mut page, 2, 50, &mut wd);
        assert_eq!(act, MailboxAction::None);
        assert_eq!(page.response.status, HvStatus::Ok.as_code());
        assert_eq!(page.response.active_os, 2);
        assert_eq!(page.response.seq, 42);
    }

    #[test]
    fn request_swap_validates_target_and_busy_state() {
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(1_000);

        // Bad target: 0 or same slot.
        page.request.hypercall = HYPERCALL_REQUEST_SWAP;
        page.request.target_os = 0;
        dispatch_hypercall(&mut page, 1, 0, &mut wd);
        assert_eq!(page.response.status, HvStatus::BadTarget.as_code());

        page.request.target_os = 1;
        dispatch_hypercall(&mut page, 1, 0, &mut wd);
        assert_eq!(page.response.status, HvStatus::BadTarget.as_code());

        // Valid swap request.
        page.request.target_os = 2;
        page.request.seq = 3;
        let act = dispatch_hypercall(&mut page, 1, 0, &mut wd);
        assert_eq!(act, MailboxAction::SwapArmed { target_slot: 2 });
        assert_eq!(page.response.status, HvStatus::Ok.as_code());
        assert_ne!(page.header.flags & shared_flags::SWAP_REQUESTED, 0);
        assert_eq!(page.header.target_slot, 2);

        // Second concurrent swap returns Busy.
        page.request.seq = 4;
        dispatch_hypercall(&mut page, 1, 0, &mut wd);
        assert_eq!(page.response.status, HvStatus::Busy.as_code());

        // Rollback clears pending swap.
        page.request.hypercall = HYPERCALL_ROLLBACK;
        let rb = dispatch_hypercall(&mut page, 1, 0, &mut wd);
        assert_eq!(rb, MailboxAction::RollbackRequested);
        assert_eq!(page.header.flags & shared_flags::SWAP_REQUESTED, 0);
        assert_eq!(page.header.target_slot, SLOT_NONE);
    }

    #[test]
    fn heartbeat_updates_header_and_watchdog() {
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(1_000);
        wd.arm(2, 1, 100).unwrap();

        page.request.hypercall = HYPERCALL_HEARTBEAT;
        page.request.seq = 7;
        let act = dispatch_hypercall(&mut page, 2, 500, &mut wd);
        assert_eq!(act, MailboxAction::None);
        assert_eq!(page.response.status, HvStatus::Ok.as_code());
        assert_eq!(page.header.heartbeat_seq, 7);
        assert_eq!(page.header.last_heartbeat_ms, 500);
        assert!(matches!(
            wd.state(),
            crate::watchdog::WatchdogState::Watching { last_seq: 7, .. }
        ));
    }

    #[test]
    fn log_and_unknown_hypercall() {
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(1_000);

        page.request.hypercall = HYPERCALL_LOG;
        assert_eq!(
            dispatch_hypercall(&mut page, 1, 0, &mut wd),
            MailboxAction::LogSubmitted
        );

        page.request.hypercall = 999;
        assert_eq!(
            dispatch_hypercall(&mut page, 1, 0, &mut wd),
            MailboxAction::None
        );
        assert_eq!(page.response.status, HvStatus::NotSupported.as_code());
    }
}
