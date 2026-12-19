// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hypervisor status codes.
//!
//! Codes are stable ABI values (`repr(u32)`); never renumber existing
//! variants, only append.

/// Status returned by the hypervisor in [`HvResponse::status`](crate::abi::HvResponse::status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum HvStatus {
    /// Request completed successfully.
    Ok = 0,
    /// The hypervisor does not support the requested hypercall.
    NotSupported = 1,
    /// A swap is already in progress.
    Busy = 2,
    /// The requested target OS slot does not exist or is not configured.
    BadTarget = 3,
    /// Agent and hypervisor disagree on [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION).
    ProtocolMismatch = 4,
    /// The target OS failed to come back; the hypervisor rolled back.
    WatchdogExpired = 5,
    /// Unclassified internal hypervisor error.
    InternalError = 6,
    /// No swap was requested; the OS is allowed to sleep/shut down.
    NoSwapRequested = 7,
}

impl HvStatus {
    /// Decode a raw status code. Returns `None` for unknown codes.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::NotSupported),
            2 => Some(Self::Busy),
            3 => Some(Self::BadTarget),
            4 => Some(Self::ProtocolMismatch),
            5 => Some(Self::WatchdogExpired),
            6 => Some(Self::InternalError),
            7 => Some(Self::NoSwapRequested),
            _ => None,
        }
    }

    /// Raw ABI code for this status.
    #[must_use]
    pub const fn as_code(self) -> u32 {
        self as u32
    }

    /// `true` for [`HvStatus::Ok`].
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

impl core::fmt::Display for HvStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::Ok => "ok",
            Self::NotSupported => "not-supported",
            Self::Busy => "busy",
            Self::BadTarget => "bad-target",
            Self::ProtocolMismatch => "protocol-mismatch",
            Self::WatchdogExpired => "watchdog-expired",
            Self::InternalError => "internal-error",
            Self::NoSwapRequested => "no-swap-requested",
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_codes_roundtrip() {
        for code in 0..=7u32 {
            let status = HvStatus::from_code(code).expect("known code");
            assert_eq!(status.as_code(), code);
        }
    }

    #[test]
    fn unknown_code_is_none() {
        assert!(HvStatus::from_code(999).is_none());
    }

    #[test]
    fn display_names_are_stable() {
        // These strings are used in agent UI and logs; changing them is a
        // breaking change.
        assert_eq!(HvStatus::Ok.to_string(), "ok");
        assert_eq!(HvStatus::WatchdogExpired.to_string(), "watchdog-expired");
    }
}
