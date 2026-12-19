// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platform-specific operations (spec §3 pre/post-swap hooks, §4 checks).
//!
//! Stage 1: trait + documented stubs. Stage 3 (Windows) / stage 4 (Linux)
//! fill in the real implementations. Stubs return
//! [`PlatformError::NotImplemented`] rather than pretending to work.

/// Errors from platform operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformError {
    /// Operation not implemented yet on this platform/stage.
    NotImplemented,
    /// Permission denied (e.g. reboot requires admin).
    PermissionDenied,
    /// Underlying OS call failed.
    Io,
}

impl core::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotImplemented => f.write_str("not implemented on this platform yet"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::Io => f.write_str("I/O error"),
        }
    }
}

impl core::error::Error for PlatformError {}

/// OS-specific operations the agent performs around a swap.
pub trait PlatformOps {
    /// Windows Fast Startup (hiberboot) state.
    ///
    /// `Some(true/false)` when known, `None` on platforms where the check
    /// does not apply or is not available yet. Fast Startup keeps the NTFS
    /// hibernation file locked and is the classic cause of "both OSes write
    /// the same partition" corruption (spec §1/§4).
    fn fast_startup_enabled(&self) -> Option<bool>;

    /// Enter S3 sleep (used after the hypervisor accepted a swap request).
    fn enter_sleep_s3(&self) -> Result<(), PlatformError>;

    /// Reboot into firmware setup / boot menu. Stage 3 implements this via
    /// `BootNext` + `EfiResetRuntime`-style request so the fallback path
    /// works even without the hypervisor.
    fn reboot_to_firmware(&self) -> Result<(), PlatformError>;

    /// Pre-swap filesystem sync (spec §3: "forced sync of filesystems").
    fn sync_filesystems(&self) -> Result<(), PlatformError>;
}

/// Windows implementation (stage 3).
#[derive(Debug, Default)]
pub struct Windows;

impl PlatformOps for Windows {
    fn fast_startup_enabled(&self) -> Option<bool> {
        // TODO(stage-3): read registry
        // HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled
        None
    }

    fn enter_sleep_s3(&self) -> Result<(), PlatformError> {
        // TODO(stage-3): SetSystemPowerState / SetSuspendState with the
        // hypervisor mailbox armed beforehand.
        Err(PlatformError::NotImplemented)
    }

    fn reboot_to_firmware(&self) -> Result<(), PlatformError> {
        // TODO(stage-3): BootNext variable write + shutdown /r /fw /t 0.
        Err(PlatformError::NotImplemented)
    }

    fn sync_filesystems(&self) -> Result<(), PlatformError> {
        // TODO(stage-3): FlushFileBuffers on volumes + `sync` equivalent.
        Err(PlatformError::NotImplemented)
    }
}

/// Linux implementation (stage 4).
#[derive(Debug, Default)]
pub struct Linux;

impl PlatformOps for Linux {
    fn fast_startup_enabled(&self) -> Option<bool> {
        None // Windows-only concept.
    }

    fn enter_sleep_s3(&self) -> Result<(), PlatformError> {
        // TODO(stage-4): write "mem" to /sys/power/state after arming the
        // hypervisor mailbox (same protocol as Windows S3).
        Err(PlatformError::NotImplemented)
    }

    fn reboot_to_firmware(&self) -> Result<(), PlatformError> {
        // TODO(stage-4): efibootmgr --boot-next + reboot, or WriteVariable
        // through the kernel EFI variable interface.
        Err(PlatformError::NotImplemented)
    }

    fn sync_filesystems(&self) -> Result<(), PlatformError> {
        // TODO(stage-4): sync(2) via libc.
        Err(PlatformError::NotImplemented)
    }
}

/// Explicit fallback platform for unsupported OSes.
#[derive(Debug, Default)]
pub struct UnsupportedPlatform;

impl PlatformOps for UnsupportedPlatform {
    fn fast_startup_enabled(&self) -> Option<bool> {
        None
    }

    fn enter_sleep_s3(&self) -> Result<(), PlatformError> {
        Err(PlatformError::NotImplemented)
    }

    fn reboot_to_firmware(&self) -> Result<(), PlatformError> {
        Err(PlatformError::NotImplemented)
    }

    fn sync_filesystems(&self) -> Result<(), PlatformError> {
        Err(PlatformError::NotImplemented)
    }
}

/// The platform ops for the current OS (compile-time selection).
#[cfg(windows)]
pub type CurrentPlatform = Windows;

/// The platform ops for the current OS (compile-time selection).
#[cfg(target_os = "linux")]
pub type CurrentPlatform = Linux;

/// Explicit unsupported-platform implementation for other OSes.
#[cfg(not(any(windows, target_os = "linux")))]
pub type CurrentPlatform = UnsupportedPlatform;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_stubs_report_not_implemented() {
        let w = Windows;
        assert_eq!(w.enter_sleep_s3(), Err(PlatformError::NotImplemented));
        assert_eq!(w.reboot_to_firmware(), Err(PlatformError::NotImplemented));
        assert_eq!(w.sync_filesystems(), Err(PlatformError::NotImplemented));
        assert_eq!(w.fast_startup_enabled(), None);
    }

    #[test]
    fn linux_stubs_report_not_implemented() {
        let l = Linux;
        assert_eq!(l.enter_sleep_s3(), Err(PlatformError::NotImplemented));
        assert_eq!(l.reboot_to_firmware(), Err(PlatformError::NotImplemented));
        assert_eq!(l.sync_filesystems(), Err(PlatformError::NotImplemented));
        assert_eq!(l.fast_startup_enabled(), None);
    }

    #[test]
    fn unsupported_platform_reports_not_implemented() {
        let u = UnsupportedPlatform;
        assert_eq!(u.enter_sleep_s3(), Err(PlatformError::NotImplemented));
        assert_eq!(u.reboot_to_firmware(), Err(PlatformError::NotImplemented));
        assert_eq!(u.sync_filesystems(), Err(PlatformError::NotImplemented));
        assert_eq!(u.fast_startup_enabled(), None);
    }
}
