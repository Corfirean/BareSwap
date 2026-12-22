// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared memory page between agent and hypervisor.
//!
//! The hypervisor publishes a page (physical address exchanged at install
//! time / boot) that both sides mmap. Layout:
//!
//! | Offset | Size | Contents                          |
//! |--------|------|-----------------------------------|
//! | 0x00   | 64 B | [`SharedHeader`]                  |
//! | 0x40   | 64 B | [`HvRequest`](crate::abi::HvRequest)  mailbox (agent writes) |
//! | 0x80   | 64 B | [`HvResponse`](crate::abi::HvResponse) mailbox (hv writes)   |
//! | 0xC0   | 64 B | reserved / future mailboxes       |
//!
//! Exposed to user-mode agents via `/dev/bareswap` (`drivers/linux`) and
//! `\\.\BareSwap` (`drivers/windows`) kernel mailbox drivers (DEMO/LINUX
//! hypervisor mailbox active; REAL-mode mailbox dispatch is pending).

use crate::MAGIC;

/// Bitflags for [`SharedHeader::flags`] and [`HvRequest::flags`](crate::abi::HvRequest::flags).
pub mod shared_flags {
    /// Hypervisor is present and initialized.
    pub const HV_PRESENT: u32 = 1 << 0;
    /// A swap was requested and is pending.
    pub const SWAP_REQUESTED: u32 = 1 << 1;
    /// Current OS context is frozen (swap in progress).
    pub const FROZEN: u32 = 1 << 2;
    /// Watchdog is armed for the pending wake.
    pub const WATCHDOG_ARMED: u32 = 1 << 3;
    /// PCIe filtering is active for the current slot.
    pub const PCIE_FILTERED: u32 = 1 << 4;
    /// Fallback mode: hypervisor absent, only BootNext reboot works.
    pub const FALLBACK_REBOOT: u32 = 1 << 5;
}

/// Header at offset 0 of the shared page.
///
/// Layout: 64 bytes (one cache line, 64-byte aligned, no implicit padding).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedHeader {
    /// [`MAGIC`].
    pub magic: u32,
    /// Protocol version (see [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION)).
    pub version: u32,
    /// Bitflags from [`shared_flags`].
    pub flags: u32,
    /// Monotonic sequence number; the agent increments it on every
    /// heartbeat so the hypervisor watchdog can detect a dead agent.
    pub heartbeat_seq: u32,
    /// Slot id of the currently active OS (`SLOT_NONE` if uninitialized).
    pub active_slot: u32,
    /// Slot id of the requested swap target (`SLOT_NONE` = none).
    pub target_slot: u32,
    /// Monotonic milliseconds since boot of the last heartbeat.
    pub last_heartbeat_ms: u64,
    /// Zeroed padding; reserved for future use.
    pub reserved: [u32; 8],
}

impl SharedHeader {
    /// A valid, zeroed header.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            magic: MAGIC,
            version: crate::PROTOCOL_VERSION,
            flags: shared_flags::HV_PRESENT,
            heartbeat_seq: 0,
            active_slot: crate::SLOT_NONE,
            target_slot: crate::SLOT_NONE,
            last_heartbeat_ms: 0,
            reserved: [0; 8],
        }
    }

    /// `true` when magic and version match the current protocol.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.magic == MAGIC && self.version == crate::PROTOCOL_VERSION
    }
}

impl Default for SharedHeader {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = assert!(core::mem::size_of::<SharedHeader>() == crate::FRAME_SIZE);
const _: () = assert!(core::mem::align_of::<SharedHeader>() == crate::FRAME_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_header_is_valid() {
        let header = SharedHeader::new();
        assert!(header.is_valid());
        assert_ne!(header.flags & shared_flags::HV_PRESENT, 0);
    }

    #[test]
    fn flags_are_independent_bits() {
        let mut header = SharedHeader::new();
        header.flags |= shared_flags::SWAP_REQUESTED | shared_flags::FROZEN;
        assert_ne!(header.flags & shared_flags::SWAP_REQUESTED, 0);
        assert_ne!(header.flags & shared_flags::FROZEN, 0);
        assert_eq!(header.flags & shared_flags::WATCHDOG_ARMED, 0);
    }

    #[test]
    fn header_field_offsets_are_stable() {
        assert_eq!(core::mem::offset_of!(SharedHeader, magic), 0);
        assert_eq!(core::mem::offset_of!(SharedHeader, version), 4);
        assert_eq!(core::mem::offset_of!(SharedHeader, flags), 8);
        assert_eq!(core::mem::offset_of!(SharedHeader, heartbeat_seq), 12);
        assert_eq!(core::mem::offset_of!(SharedHeader, active_slot), 16);
        assert_eq!(core::mem::offset_of!(SharedHeader, target_slot), 20);
        assert_eq!(core::mem::offset_of!(SharedHeader, last_heartbeat_ms), 24);
        assert_eq!(core::mem::offset_of!(SharedHeader, reserved), 32);
    }
}
