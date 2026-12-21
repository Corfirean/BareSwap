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
    seq_synced: bool,
}

impl<T: MailboxTransport> MailboxClient<T> {
    /// Wrap `transport` with a monotonic sequence counter starting at `1`.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            next_seq: 1,
            seq_synced: false,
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

    /// Resynchronize `next_seq` from the hypervisor `SharedHeader::heartbeat_seq`
    /// so an agent restart never replays a stale sequence number (HV-15).
    pub fn sync_seq_from_header(&mut self) -> Result<(), ClientError> {
        let hdr = self.read_header()?;
        if hdr.heartbeat_seq != 0 {
            let next = hdr.heartbeat_seq.wrapping_add(1);
            let candidate = if next == 0 { 1 } else { next };
            if candidate > self.next_seq {
                self.next_seq = candidate;
            }
        }
        self.seq_synced = true;
        Ok(())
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
        // HV-15: sync sequence counter before the first hypercall (not just heartbeat)
        // so calling status() after an agent restart never causes stale-seq rollbacks.
        if !self.seq_synced {
            let _ = self.sync_seq_from_header();
        }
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

/// Windows `IOCTL_BARESWAP_CALL`:
/// `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x801, METHOD_BUFFERED=0, FILE_READ_ACCESS|FILE_WRITE_ACCESS=3)` (DRV-01).
pub const IOCTL_WIN_CALL: u32 = (0x22 << 16) | (3 << 14) | (0x801 << 2);
/// Windows `IOCTL_BARESWAP_STATUS`:
/// `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x802, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)` (DRV-01).
pub const IOCTL_WIN_STATUS: u32 = (0x22 << 16) | (1 << 14) | (0x802 << 2);

/// Linux `BARESWAP_IOC_CALL`: `_IOWR('B', 1, struct bareswap_ioc_call [128B])`.
pub const IOCTL_LINUX_CALL: u64 = (3u64 << 30) | (128u64 << 16) | ((b'B' as u64) << 8) | 1;
/// Linux `BARESWAP_IOC_STATUS`: `_IOR('B', 2, struct bareswap_shared_header [64B])`.
pub const IOCTL_LINUX_STATUS: u64 = (2u64 << 30) | (64u64 << 16) | ((b'B' as u64) << 8) | 2;

/// Combined 128-byte ioctl buffer matching `struct bareswap_ioc_call` in
/// `drivers/linux/bareswap_uapi.h` and `drivers/windows/bareswap_win_uapi.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IocCallBuffer {
    /// Request frame copied to `SharedPage + 0x40`.
    pub req: HvRequest,
    /// Response frame copied from `SharedPage + 0x80`.
    pub resp: HvResponse,
}

const _: () = assert!(core::mem::size_of::<IocCallBuffer>() == 128);

/// Windows `\\.\BareSwap` WDM driver transport.
#[cfg(target_os = "windows")]
#[derive(Debug)]
pub struct WindowsDeviceTransport {
    handle: *mut core::ffi::c_void,
}

// SAFETY: a Win32 file handle to `\\.\BareSwap` can be moved across threads
// while synchronized by the outer `Mutex` in `AppState`.
#[cfg(target_os = "windows")]
unsafe impl Send for WindowsDeviceTransport {}

#[cfg(target_os = "windows")]
mod win_ffi {
    use core::ffi::c_void;

    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const OPEN_EXISTING: u32 = 3;
    pub const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;

        pub fn DeviceIoControl(
            device: *mut c_void,
            io_control_code: u32,
            in_buffer: *const c_void,
            in_buffer_size: u32,
            out_buffer: *mut c_void,
            out_buffer_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;

        pub fn CloseHandle(handle: *mut c_void) -> i32;
    }
}

#[cfg(target_os = "windows")]
impl WindowsDeviceTransport {
    /// Open `\\.\BareSwap`. Returns [`ClientError::NoHypervisor`] if the
    /// BareSwap Windows kernel driver is not loaded.
    pub fn open() -> Result<Self, ClientError> {
        let wide: Vec<u16> = "\\\\.\\BareSwap\0".encode_utf16().collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; standard Win32 `CreateFileW`.
        let handle = unsafe {
            win_ffi::CreateFileW(
                wide.as_ptr(),
                win_ffi::GENERIC_READ | win_ffi::GENERIC_WRITE,
                0,
                core::ptr::null_mut(),
                win_ffi::OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == win_ffi::INVALID_HANDLE_VALUE {
            return Err(ClientError::NoHypervisor);
        }
        Ok(Self { handle })
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsDeviceTransport {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != win_ffi::INVALID_HANDLE_VALUE {
            // SAFETY: `self.handle` was opened by `CreateFileW` and not yet closed.
            unsafe {
                win_ffi::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(target_os = "windows")]
impl MailboxTransport for WindowsDeviceTransport {
    fn call(&mut self, req: &HvRequest) -> Result<HvResponse, ClientError> {
        let mut buf = IocCallBuffer {
            req: *req,
            resp: HvResponse::new(),
        };
        let mut returned = 0u32;
        let buf_ptr: *mut core::ffi::c_void = (&raw mut buf).cast();
        // SAFETY: `buf` is 128 bytes `#[repr(C)]` matching `struct bareswap_ioc_call`;
        // using a single raw `*mut` pointer avoids simultaneous shared/mut aliasing (APP-14).
        let ok = unsafe {
            win_ffi::DeviceIoControl(
                self.handle,
                IOCTL_WIN_CALL,
                buf_ptr.cast_const(),
                core::mem::size_of::<IocCallBuffer>() as u32,
                buf_ptr,
                core::mem::size_of::<IocCallBuffer>() as u32,
                &mut returned,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || (returned as usize) < core::mem::size_of::<IocCallBuffer>() {
            return Err(ClientError::Transport);
        }
        Ok(buf.resp)
    }

    fn read_header(&mut self) -> Result<SharedHeader, ClientError> {
        let mut hdr = SharedHeader::new();
        let mut returned = 0u32;
        // SAFETY: `hdr` is 64 bytes `#[repr(C)]` matching `struct bareswap_shared_header`.
        let ok = unsafe {
            win_ffi::DeviceIoControl(
                self.handle,
                IOCTL_WIN_STATUS,
                core::ptr::null(),
                0,
                core::ptr::from_mut(&mut hdr).cast(),
                core::mem::size_of::<SharedHeader>() as u32,
                &mut returned,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || (returned as usize) < core::mem::size_of::<SharedHeader>() {
            return Err(ClientError::Transport);
        }
        Ok(hdr)
    }
}

/// Linux `/dev/bareswap` kernel module transport.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxDeviceTransport {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
mod linux_ffi {
    use core::ffi::{c_int, c_ulong, c_void};

    unsafe extern "C" {
        pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }
}

#[cfg(target_os = "linux")]
impl LinuxDeviceTransport {
    /// Open `/dev/bareswap`. Returns [`ClientError::NoHypervisor`] when the
    /// `bareswap_drv` kernel module is not loaded.
    pub fn open() -> Result<Self, ClientError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/bareswap")
            .map_err(|_| ClientError::NoHypervisor)?;
        Ok(Self { file })
    }
}

#[cfg(target_os = "linux")]
impl MailboxTransport for LinuxDeviceTransport {
    fn call(&mut self, req: &HvRequest) -> Result<HvResponse, ClientError> {
        use std::os::fd::AsRawFd as _;

        let mut buf = IocCallBuffer {
            req: *req,
            resp: HvResponse::new(),
        };
        // SAFETY: `buf` is 128 bytes `#[repr(C)]` matching `struct bareswap_ioc_call`.
        let rc = unsafe {
            linux_ffi::ioctl(
                self.file.as_raw_fd(),
                IOCTL_LINUX_CALL as core::ffi::c_ulong,
                core::ptr::from_mut(&mut buf).cast::<core::ffi::c_void>(),
            )
        };
        if rc < 0 {
            return Err(ClientError::Transport);
        }
        Ok(buf.resp)
    }

    fn read_header(&mut self) -> Result<SharedHeader, ClientError> {
        use std::os::fd::AsRawFd as _;

        let mut hdr = SharedHeader::new();
        // SAFETY: `hdr` is 64 bytes `#[repr(C)]` matching `struct bareswap_shared_header`.
        let rc = unsafe {
            linux_ffi::ioctl(
                self.file.as_raw_fd(),
                IOCTL_LINUX_STATUS as core::ffi::c_ulong,
                core::ptr::from_mut(&mut hdr).cast::<core::ffi::c_void>(),
            )
        };
        if rc < 0 {
            return Err(ClientError::Transport);
        }
        Ok(hdr)
    }
}

/// Probe the native mailbox driver (`\\.\BareSwap` on Windows, `/dev/bareswap`
/// on Linux) and return a live [`MailboxClient`], or [`FallbackClient`] when
/// no hypervisor driver is installed.
#[must_use]
pub fn auto_client() -> Box<dyn HvClient + Send> {
    #[cfg(target_os = "windows")]
    if let Ok(transport) = WindowsDeviceTransport::open() {
        return Box::new(MailboxClient::new(transport));
    }
    #[cfg(target_os = "linux")]
    if let Ok(transport) = LinuxDeviceTransport::open() {
        return Box::new(MailboxClient::new(transport));
    }
    Box::new(FallbackClient)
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

    #[test]
    fn ioctl_codes_match_kernel_driver_uapi() {
        // DRV-01: FILE_READ_ACCESS|FILE_WRITE_ACCESS (3<<14) for CALL, FILE_READ_ACCESS (1<<14) for STATUS.
        assert_eq!(IOCTL_WIN_CALL, 0x0022_E004);
        assert_eq!(IOCTL_WIN_STATUS, 0x0022_6008);
        assert_eq!(IOCTL_LINUX_CALL, 0xC080_4201);
        assert_eq!(IOCTL_LINUX_STATUS, 0x8040_4202);
        // On a host without the driver installed, auto_client falls back cleanly.
        let mut client = auto_client();
        assert_eq!(client.status(), HvStatus::NotSupported);
    }
}
