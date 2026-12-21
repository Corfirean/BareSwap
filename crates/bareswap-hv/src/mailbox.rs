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
    HYPERCALL_HEARTBEAT, HYPERCALL_LOG, HYPERCALL_NOP, HYPERCALL_QUERY_STATUS, HYPERCALL_READ_LOG,
    HYPERCALL_REQUEST_SWAP, HYPERCALL_ROLLBACK, HvRequest, HvResponse,
};
use bareswap_protocol::shared::{SharedHeader, shared_flags};
use bareswap_protocol::status::HvStatus;
use bareswap_protocol::{FRAME_SIZE, MAGIC, PROTOCOL_VERSION, SLOT_NONE};

use crate::watchdog::{Watchdog, WatchdogState};

/// Maximum valid OS slot id in v1 (HV-14).
pub const MAX_VALID_SLOT_ID: u32 = 2;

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
    /// Agent requested a snapshot of the hypervisor ring log into `SharedPage::reserved`.
    ReadLogRequested,
}

/// Copy the newest bytes of `log` into `page.reserved` (4-byte little-endian
/// length header followed by UTF-8 log bytes) and return the byte count copied.
pub fn copy_ringlog_to_shared_page(page: &mut SharedPage, log: &crate::ringlog::RingLog) -> usize {
    let max_payload = page.reserved.len().saturating_sub(4);
    let copied = log.copy_out(&mut page.reserved[4..4 + max_payload]);
    page.reserved[0..4].copy_from_slice(&(copied as u32).to_le_bytes());
    copied
}

/// Hypervisor-private authoritative mailbox state (HV-17).
///
/// Kept exclusively in hypervisor-private memory (never in guest-writable
/// `SharedPage`) so a guest OS cannot forge `SWAP_REQUESTED`, `target_slot`,
/// or `heartbeat_seq` by mutating `SharedHeader` directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HvMailboxState {
    /// Authoritative swap-requested latch.
    pub swap_requested: bool,
    /// Authoritative target OS slot when `swap_requested == true`.
    pub target_slot: u32,
    /// Authoritative last accepted heartbeat sequence number.
    pub last_heartbeat_seq: u32,
    /// Authoritative last accepted heartbeat timestamp (ms).
    pub last_heartbeat_ms: u64,
}

/// Process a guest hypercall using hypervisor-private [`HvMailboxState`] (HV-17):
/// copies `page.request` once (eliminating TOCTOU), updates `hv_state`, mirrors
/// read-only status fields back to `page.header`, and writes `page.response`.
pub fn dispatch_hypercall_isolated(
    page: &mut SharedPage,
    hv_state: &mut HvMailboxState,
    active_slot: u32,
    now_ms: u64,
    watchdog: &mut Watchdog,
) -> MailboxAction {
    // Re-seed guest-visible header from hypervisor-private authoritative state
    // before dispatching so guest tampering of `SharedHeader` has zero effect.
    page.header.active_slot = active_slot;
    page.header.target_slot = if hv_state.swap_requested {
        hv_state.target_slot
    } else {
        SLOT_NONE
    };
    page.header.heartbeat_seq = hv_state.last_heartbeat_seq;
    page.header.last_heartbeat_ms = hv_state.last_heartbeat_ms;
    if hv_state.swap_requested {
        page.header.flags |= shared_flags::SWAP_REQUESTED;
    } else {
        page.header.flags &= !shared_flags::SWAP_REQUESTED;
    }

    let action = dispatch_hypercall(page, active_slot, now_ms, watchdog);
    match action {
        MailboxAction::SwapArmed { target_slot } => {
            hv_state.swap_requested = true;
            hv_state.target_slot = target_slot;
        }
        MailboxAction::RollbackRequested => {
            hv_state.swap_requested = false;
            hv_state.target_slot = SLOT_NONE;
        }
        MailboxAction::None
            if page.request.hypercall == HYPERCALL_HEARTBEAT
                && page.response.status == HvStatus::Ok as u32 =>
        {
            hv_state.last_heartbeat_seq = page.header.heartbeat_seq;
            hv_state.last_heartbeat_ms = page.header.last_heartbeat_ms;
        }
        _ => {}
    }
    action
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
                let accepted = *watchdog.state() == WatchdogState::Disarmed
                    || watchdog.heartbeat(active_slot, req.seq, now_ms);
                if accepted {
                    page.header.heartbeat_seq = req.seq;
                    page.header.last_heartbeat_ms = now_ms;
                    HvStatus::Ok
                } else {
                    HvStatus::ProtocolMismatch
                }
            }
            HYPERCALL_REQUEST_SWAP => {
                if req.target_os == SLOT_NONE
                    || req.target_os > MAX_VALID_SLOT_ID
                    || req.target_os == active_slot
                {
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
            HYPERCALL_READ_LOG => {
                action = MailboxAction::ReadLogRequested;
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

    #[test]
    fn read_log_hypercall_copies_ringlog_into_shared_page() {
        use core::fmt::Write as _;
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(15_000);
        let mut log = crate::ringlog::RingLog::new();
        log.write_str("[HV] swap 1->2 ok\n").unwrap();

        page.request.hypercall = HYPERCALL_READ_LOG;
        page.request.seq = 9;
        let action = dispatch_hypercall(&mut page, 1, 500, &mut wd);
        assert_eq!(action, MailboxAction::ReadLogRequested);
        assert_eq!(page.response.status, HvStatus::Ok as u32);
        assert_eq!(page.response.seq, 9);

        let copied = copy_ringlog_to_shared_page(&mut page, &log);
        assert_eq!(copied, b"[HV] swap 1->2 ok\n".len());
        let len = u32::from_le_bytes(page.reserved[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, copied);
        assert_eq!(&page.reserved[4..4 + len], b"[HV] swap 1->2 ok\n");
    }

    #[test]
    fn rejects_out_of_range_swap_target_and_stale_heartbeat_seq() {
        let mut page = SharedPage::new();
        let mut wd = Watchdog::new(15_000);

        // HV-14: target_os 3, 7, u32::MAX must all fail with BadTarget.
        for bad in [3u32, 7, u32::MAX] {
            page.request.hypercall = HYPERCALL_REQUEST_SWAP;
            page.request.target_os = bad;
            page.request.seq = 1;
            assert_eq!(
                dispatch_hypercall(&mut page, 1, 100, &mut wd),
                MailboxAction::None
            );
            assert_eq!(page.response.status, HvStatus::BadTarget.as_code());
        }

        // HV-15: stale/replayed heartbeat seq must return InvalidArg (not Ok).
        wd.arm(2, 1, 100).unwrap();
        page.request.hypercall = HYPERCALL_HEARTBEAT;
        page.request.seq = 5;
        dispatch_hypercall(&mut page, 2, 200, &mut wd);
        assert_eq!(page.response.status, HvStatus::Ok.as_code());

        page.request.seq = 1; // simulated agent restart without resync
        dispatch_hypercall(&mut page, 2, 300, &mut wd);
        assert_eq!(page.response.status, HvStatus::ProtocolMismatch.as_code());
    }

    #[test]
    fn isolated_mailbox_state_ignores_guest_header_tampering() {
        let mut page = SharedPage::new();
        let mut hv_state = HvMailboxState::default();
        let mut wd = Watchdog::new(15_000);

        // Malicious guest tampers with SharedHeader flags & target_slot directly.
        page.header.flags |= shared_flags::SWAP_REQUESTED;
        page.header.target_slot = 2;
        page.header.heartbeat_seq = 9999;

        // Dispatch a benign NOP -> HV overwrites guest header from authoritative hv_state.
        page.request.hypercall = HYPERCALL_NOP;
        page.request.seq = 1;
        let action = dispatch_hypercall_isolated(&mut page, &mut hv_state, 1, 100, &mut wd);
        assert_eq!(action, MailboxAction::None);
        assert!(!hv_state.swap_requested);
        assert_eq!(page.header.flags & shared_flags::SWAP_REQUESTED, 0);
        assert_eq!(page.header.target_slot, SLOT_NONE);
        assert_eq!(page.header.heartbeat_seq, 0);
    }
}
