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

    /// Whether Windows Hibernation (`hiberfil.sys`) is enabled (`None` on Linux).
    fn hibernation_enabled(&self) -> Option<bool> {
        None
    }

    /// Whether Windows BitLocker is active on the OS volume (`None` if unknown/Linux).
    fn bitlocker_active(&self) -> Option<bool> {
        None
    }

    /// Whether the platform exposes ACPI S3 sleep (`Standby (S3)` / `deep`).
    fn s3_sleep_supported(&self) -> Option<bool> {
        None
    }

    /// Whether Linux currently has `/boot/efi` or `/efi` mounted read-write.
    fn esp_mounted_rw_in_linux(&self) -> bool {
        false
    }

    /// Read current `BareSwapBootState.fail_count` from UEFI NVRAM if installed (NEW-03).
    fn boot_guard_fail_count(&self) -> Option<u8> {
        None
    }

    /// Read an `EFI_GLOBAL_VARIABLE` (e.g. `BootOrder`, `Boot0001`) payload,
    /// without attributes. `None` when absent or unreadable (APP-10).
    fn read_efi_global_var(&self, _name: &str) -> Option<Vec<u8>> {
        None
    }

    /// Whether `path` lives on a GPT EFI System Partition (APP-08 / APP-12).
    /// `None` when it cannot be determined; callers must treat that as "no".
    fn is_on_esp(&self, _path: &std::path::Path) -> Option<bool> {
        None
    }

    /// Confirm a healthy OS boot by resetting `BareSwapBootState` (`fail_count = 0`,
    /// clearing `TRIAL_BOOT`/`LAST_ROLLBACK`/`BYPASS_LOCKED`, NEW-03).
    fn confirm_healthy_boot(&self) -> Result<(), PlatformError> {
        Err(PlatformError::NotImplemented)
    }
}

/// Linux `efivarfs` path for the UEFI `BootNext` variable (EFI_GLOBAL_VARIABLE).
pub const EFIVARFS_BOOT_NEXT_PATH: &str =
    "/sys/firmware/efi/efivars/BootNext-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Linux `efivarfs` path for `BareSwapBootState` (NEW-03).
pub const EFIVARFS_BOOT_GUARD_PATH: &str =
    "/sys/firmware/efi/efivars/BareSwapBootState-8b4a1e20-7c3f-4d9a-9e11-524153574150";

/// Windows UEFI vendor GUID string for `BareSwapBootState` (NEW-03).
pub const BARESWAP_VENDOR_GUID_WIN: &str = "{8B4A1E20-7C3F-4D9A-9E11-524153574150}";

const BOOT_GUARD_MAGIC: u32 = 0x4253_4253;
const BOOT_GUARD_VERSION: u16 = 1;
const BOOT_GUARD_SIZE: usize = 16;

const fn crc32_boot_guard(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Decode `fail_count` from a validated 16-byte `BareSwapBootState` NVRAM blob (NEW-03).
#[must_use]
pub fn decode_boot_guard_fail_count(raw: &[u8]) -> Option<u8> {
    if raw.len() != BOOT_GUARD_SIZE {
        return None;
    }
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    let stored_crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    if magic != BOOT_GUARD_MAGIC
        || ver != BOOT_GUARD_VERSION
        || stored_crc != crc32_boot_guard(&raw[0..12])
    {
        return None;
    }
    Some(raw[6])
}

/// Reset `fail_count = 0` and clear `TRIAL_BOOT | LAST_ROLLBACK | BYPASS_LOCKED`
/// (`0x000D`) on a validated 16-byte `BareSwapBootState` blob, recomputing CRC32 (NEW-03).
#[must_use]
pub fn reset_boot_guard_blob(raw: &[u8]) -> Option<[u8; BOOT_GUARD_SIZE]> {
    decode_boot_guard_fail_count(raw)?;
    let mut out = [0u8; BOOT_GUARD_SIZE];
    out.copy_from_slice(raw);
    out[6] = 0; // fail_count = 0
    let flags = u16::from_le_bytes([out[8], out[9]]) & !0x000D;
    out[8..10].copy_from_slice(&flags.to_le_bytes());
    let sum = crc32_boot_guard(&out[0..12]);
    out[12..16].copy_from_slice(&sum.to_le_bytes());
    Some(out)
}

/// Standard UEFI variable attributes for `BootNext`:
/// `NON_VOLATILE (0x1) | BOOTSERVICE_ACCESS (0x2) | RUNTIME_ACCESS (0x4)`.
pub const EFI_VAR_ATTR_NV_BS_RT: u32 = 0x0000_0007;

/// Encode a 6-byte Linux `efivarfs` payload for `BootNext = boot_id`
/// (`4-byte LE attributes || 2-byte LE boot_id`).
#[must_use]
pub const fn encode_efivarfs_boot_next(boot_id: u16) -> [u8; 6] {
    let a = EFI_VAR_ATTR_NV_BS_RT.to_le_bytes();
    let b = boot_id.to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1]]
}

/// Decode a 6-byte Linux `efivarfs` `BootNext` payload, returning `boot_id`.
#[must_use]
pub const fn decode_efivarfs_boot_next(raw: &[u8]) -> Option<u16> {
    if raw.len() != 6 {
        return None;
    }
    Some(u16::from_le_bytes([raw[4], raw[5]]))
}

/// Parse a `REG_DWORD` value from `reg.exe query` stdout for `value_name`.
#[must_use]
pub fn parse_reg_dword_bool(stdout: &str, value_name: &str) -> Option<bool> {
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        if !name.eq_ignore_ascii_case(value_name) {
            continue;
        }
        let Some(_kind) = parts.next() else { continue };
        let Some(raw_val) = parts.next() else {
            continue;
        };
        let parsed = if let Some(hex) = raw_val
            .strip_prefix("0x")
            .or_else(|| raw_val.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16).ok()
        } else {
            raw_val.parse::<u32>().ok()
        };
        return parsed.map(|v| v != 0);
    }
    None
}

/// Parse the stdout of `reg query ...\Power /v HiberbootEnabled`.
#[must_use]
pub fn parse_hiberboot_reg_output(stdout: &str) -> Option<bool> {
    parse_reg_dword_bool(stdout, "HiberbootEnabled")
}

/// Parse `powercfg /a` output to determine whether ACPI S3 (`Standby (S3)`)
/// is listed in the available sleep states section.
#[must_use]
pub fn parse_powercfg_s3_available(stdout: &str) -> Option<bool> {
    let mut in_available = false;
    let mut saw_any_section = false;
    for line in stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("available on this system") && !lower.contains("not available") {
            in_available = true;
            saw_any_section = true;
            continue;
        }
        if lower.contains("not available on this system") {
            in_available = false;
            saw_any_section = true;
            continue;
        }
        if in_available && lower.contains("(s3)") {
            return Some(true);
        }
    }
    if saw_any_section { Some(false) } else { None }
}

/// Parse `manage-bde -status` output to detect active BitLocker protection.
#[must_use]
pub fn parse_bitlocker_status(stdout: &str) -> Option<bool> {
    for line in stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("protection status") {
            if lower.contains("protection on") {
                return Some(true);
            }
            if lower.contains("protection off") {
                return Some(false);
            }
        }
    }
    None
}

/// Parse Linux `/sys/power/mem_sleep` (e.g. `"s2idle [deep]"`) for S3 support.
#[must_use]
pub fn parse_linux_mem_sleep_s3(contents: &str) -> Option<bool> {
    if contents.trim().is_empty() {
        return None;
    }
    let has_deep = contents
        .split_whitespace()
        .any(|tok| tok.trim_matches(|c| c == '[' || c == ']') == "deep");
    Some(has_deep)
}

/// Parse Linux `/proc/mounts` to detect whether `/boot/efi` or `/efi` is mounted `rw`.
#[must_use]
pub fn parse_linux_esp_rw(proc_mounts: &str) -> bool {
    for line in proc_mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(_dev) = parts.next() else { continue };
        let Some(mountpoint) = parts.next() else {
            continue;
        };
        let Some(_fstype) = parts.next() else {
            continue;
        };
        let Some(opts) = parts.next() else { continue };
        if (mountpoint == "/boot/efi" || mountpoint == "/efi") && opts.split(',').any(|o| o == "rw")
        {
            return true;
        }
    }
    false
}

/// Windows-style `EFI_GLOBAL_VARIABLE` vendor GUID.
pub const EFI_GLOBAL_GUID_WIN: &str = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";

/// `true` for UEFI variable names this agent may read (`BootOrder`,
/// `Boot####`, ...): ASCII alphanumerics only, so a name can never escape
/// the efivarfs directory.
#[must_use]
pub fn is_plain_efi_var_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Decode a `BootOrder` payload (little-endian `u16` list).
#[must_use]
pub fn decode_boot_order(raw: &[u8]) -> Option<Vec<u16>> {
    let (pairs, rest) = raw.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    Some(pairs.iter().map(|&p| u16::from_le_bytes(p)).collect())
}

/// GPT partition type GUID of an EFI System Partition.
pub const ESP_PARTITION_TYPE_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

/// `true` when `raw` (with or without braces, any case) is the ESP type GUID.
#[must_use]
pub fn is_esp_type_guid(raw: &str) -> bool {
    let t = raw.trim();
    let t = t
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .unwrap_or(t);
    t.eq_ignore_ascii_case(ESP_PARTITION_TYPE_GUID)
}

/// From `/proc/self/mountinfo`, the `major:minor` device of the mount that
/// contains the absolute, canonical `path` (longest mount-point prefix).
#[must_use]
pub fn mountinfo_device_for(mountinfo: &str, path: &str) -> Option<String> {
    let mut best: Option<(usize, &str)> = None;
    for line in mountinfo.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let (dev, mp) = (f[2], f[4]);
        let covers = mp == "/"
            || path == mp
            || (path.starts_with(mp) && path.as_bytes().get(mp.len()) == Some(&b'/'));
        if covers && best.is_none_or(|(len, _)| mp.len() >= len) {
            best = Some((mp.len(), dev));
        }
    }
    best.map(|(_, d)| d.to_owned())
}

/// `true` when a udev database record (`/run/udev/data/b<maj>:<min>`) marks
/// the block device as an EFI System Partition.
#[must_use]
pub fn udev_record_is_esp(record: &str) -> bool {
    record
        .lines()
        .filter_map(|l| l.strip_prefix("E:ID_PART_ENTRY_TYPE="))
        .any(is_esp_type_guid)
}

/// Resolve a Windows system executable inside `%SystemRoot%\System32` (APP-09).
#[cfg(windows)]
fn win_system32(exe: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    std::path::PathBuf::from(root).join("System32").join(exe)
}

/// Resolve Windows PowerShell via full `%SystemRoot%\System32` path (APP-09).
#[cfg(windows)]
fn win_powershell() -> std::path::PathBuf {
    win_system32(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Enable a named Windows token privilege (e.g. `SeSystemEnvironmentPrivilege`
/// for UEFI NVRAM APIs or `SeShutdownPrivilege` for `SetSuspendState`, NEW-03 / APP-11).
#[cfg(windows)]
fn enable_win_privilege(priv_name: &str) -> bool {
    use core::ffi::c_void;

    #[repr(C)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }
    #[repr(C)]
    struct LuidAndAttributes {
        luid: Luid,
        attributes: u32,
    }
    #[repr(C)]
    struct TokenPrivileges {
        privilege_count: u32,
        privileges: [LuidAndAttributes; 1],
    }

    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut Luid,
        ) -> i32;
        fn AdjustTokenPrivileges(
            token_handle: *mut c_void,
            disable_all_privileges: i32,
            new_state: *const TokenPrivileges,
            buffer_length: u32,
            previous_state: *mut c_void,
            return_length: *mut u32,
        ) -> i32;
    }

    let mut token: *mut c_void = core::ptr::null_mut();
    // SAFETY: standard Win32 process token query.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 || token.is_null() {
        return false;
    }
    let name_w: Vec<u16> = priv_name
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let mut luid = Luid {
        low_part: 0,
        high_part: 0,
    };
    // SAFETY: `name_w` is NUL-terminated UTF-16 and `luid` is writable.
    let looked_up = unsafe { LookupPrivilegeValueW(core::ptr::null(), name_w.as_ptr(), &mut luid) };
    let ok = if looked_up != 0 {
        let tp = TokenPrivileges {
            privilege_count: 1,
            privileges: [LuidAndAttributes {
                luid,
                attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token` is a valid process token handle and `tp` is initialized.
        // NEW-03: `AdjustTokenPrivileges` returns non-zero even when the privilege is not
        // held (`ERROR_NOT_ALL_ASSIGNED = 1300`), so `GetLastError() == 0` MUST be checked.
        unsafe {
            AdjustTokenPrivileges(
                token,
                0,
                &tp,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ) != 0
                && GetLastError() == 0
        }
    } else {
        false
    };
    // SAFETY: `token` was opened by `OpenProcessToken`.
    unsafe { CloseHandle(token) };
    ok
}

/// Query language-independent Windows `SYSTEM_POWER_CAPABILITIES` via
/// `CallNtPowerInformation(SystemPowerCapabilities = 4)` (APP-02).
///
/// Returns `(system_s3, hiber_file_present)`.
#[cfg(windows)]
fn query_win_power_capabilities() -> Option<(bool, bool)> {
    #[link(name = "powrprof")]
    unsafe extern "system" {
        fn CallNtPowerInformation(
            information_level: i32,
            input_buffer: *const core::ffi::c_void,
            input_buffer_length: u32,
            output_buffer: *mut core::ffi::c_void,
            output_buffer_length: u32,
        ) -> i32;
    }
    // `SYSTEM_POWER_CAPABILITIES` is 76 bytes on x86_64 Windows:
    // offset 5 = SystemS3 (BOOLEAN), offset 8 = HiberFilePresent (BOOLEAN).
    let mut buf = [0u8; 76];
    // SAFETY: `buf` is a 76-byte writable output buffer matching `SYSTEM_POWER_CAPABILITIES`.
    let status = unsafe {
        CallNtPowerInformation(
            4, // SystemPowerCapabilities
            core::ptr::null(),
            0,
            buf.as_mut_ptr().cast::<core::ffi::c_void>(),
            buf.len() as u32,
        )
    };
    if status == 0 {
        Some((buf[5] != 0, buf[8] != 0))
    } else {
        None
    }
}

/// Longest time any external system tool may run before it is killed, so a
/// hung `reg`/`powershell`/`sync` can never freeze the UI thread (APP-09).
pub const EXTERNAL_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Run external commands with [`EXTERNAL_COMMAND_TIMEOUT`] (APP-09).
pub(crate) trait CommandTimeoutExt {
    /// Like [`std::process::Command::output`], but kills the child and returns
    /// `ErrorKind::TimedOut` after [`EXTERNAL_COMMAND_TIMEOUT`]. Stdin is null.
    fn output_timeout(&mut self) -> std::io::Result<std::process::Output>;
    /// [`Self::output_timeout`] returning only the exit status.
    fn status_timeout(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.output_timeout().map(|o| o.status)
    }
}

impl CommandTimeoutExt for std::process::Command {
    fn output_timeout(&mut self) -> std::io::Result<std::process::Output> {
        use std::io::Read as _;
        use std::process::Stdio;
        let mut child = self
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Drain both pipes on helper threads so a chatty child cannot block on a
        // full pipe while we wait for it.
        let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(p) = pipe {
                    let _ = p.take(1 << 20).read_to_end(&mut buf);
                }
                buf
            })
        };
        let out_t = drain(
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        );
        let err_t = drain(
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        );
        let deadline = std::time::Instant::now() + EXTERNAL_COMMAND_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "external command timed out",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        Ok(std::process::Output {
            status,
            stdout: out_t.join().unwrap_or_default(),
            stderr: err_t.join().unwrap_or_default(),
        })
    }
}

/// Pure command specification for Windows S3 sleep entry (`SetSuspendState`).
#[must_use]
pub const fn windows_s3_sleep_command() -> (&'static str, &'static [&'static str]) {
    ("rundll32.exe", &["powrprof.dll,SetSuspendState", "0,1,0"])
}

/// Pure command specification for Windows UEFI firmware reboot.
#[must_use]
pub const fn windows_reboot_fw_command() -> (&'static str, &'static [&'static str]) {
    ("shutdown.exe", &["/r", "/fw", "/t", "0"])
}

/// Linux sysfs power state path used to trigger ACPI S3 (`"mem"`).
pub const LINUX_SYS_POWER_STATE: &str = "/sys/power/state";

/// Windows implementation (stage 3).
#[derive(Debug, Default)]
pub struct Windows;

impl PlatformOps for Windows {
    fn fast_startup_enabled(&self) -> Option<bool> {
        #[cfg(windows)]
        {
            let output = std::process::Command::new(win_system32("reg.exe"))
                .args([
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                    "/v",
                    "HiberbootEnabled",
                ])
                .output_timeout()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_hiberboot_reg_output(&stdout)
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn enter_sleep_s3(&self) -> Result<(), PlatformError> {
        #[cfg(windows)]
        {
            // APP-11: enable `SeShutdownPrivilege` and call Win32 `SetSuspendState`
            // directly via `powrprof.dll` FFI instead of spawning `rundll32.exe`.
            let _ = enable_win_privilege("SeShutdownPrivilege");
            #[link(name = "powrprof")]
            unsafe extern "system" {
                fn SetSuspendState(
                    b_hibernate: u8,
                    b_force: u8,
                    b_wakeup_events_disabled: u8,
                ) -> u8;
            }
            // SAFETY: Win32 FFI call with plain boolean arguments.
            let ok = unsafe { SetSuspendState(0, 1, 0) };
            if ok != 0 {
                Ok(())
            } else {
                Err(PlatformError::PermissionDenied)
            }
        }
        #[cfg(not(windows))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn reboot_to_firmware(&self) -> Result<(), PlatformError> {
        #[cfg(windows)]
        {
            let (bin, args) = windows_reboot_fw_command();
            let status = std::process::Command::new(win_system32(bin))
                .args(args)
                .status_timeout()
                .map_err(|_| PlatformError::Io)?;
            if status.success() {
                Ok(())
            } else {
                Err(PlatformError::PermissionDenied)
            }
        }
        #[cfg(not(windows))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn sync_filesystems(&self) -> Result<(), PlatformError> {
        #[cfg(windows)]
        {
            // APP-05 & APP-09: full System32 PowerShell path + `-ErrorAction Stop`
            // so any volume flush failure surfaces instead of being silently ignored.
            let status = std::process::Command::new(win_powershell())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$ErrorActionPreference='Stop'; Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | ForEach-Object { Write-VolumeCache -DriveLetter $_.DriveLetter -ErrorAction Stop }",
                ])
                .status_timeout()
                .map_err(|_| PlatformError::Io)?;
            if status.success() {
                Ok(())
            } else {
                Err(PlatformError::PermissionDenied)
            }
        }
        #[cfg(not(windows))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn hibernation_enabled(&self) -> Option<bool> {
        #[cfg(windows)]
        {
            // APP-02: query registry first, fall back to CallNtPowerInformation
            // `HiberFilePresent` if the key is absent (works on all Windows locales).
            if let Ok(output) = std::process::Command::new(win_system32("reg.exe"))
                .args([
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\Power",
                    "/v",
                    "HibernateEnabled",
                ])
                .output_timeout()
                && output.status.success()
                && let Some(val) = parse_reg_dword_bool(
                    &String::from_utf8_lossy(&output.stdout),
                    "HibernateEnabled",
                )
            {
                return Some(val);
            }
            query_win_power_capabilities().map(|(_, hiber_file)| hiber_file)
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn bitlocker_active(&self) -> Option<bool> {
        #[cfg(windows)]
        {
            // APP-02: language-independent CIM/WMI numeric ProtectionStatus
            // (0 = Off, 1 = On, 2 = Unknown); works on Russian and all Windows locales.
            if let Ok(output) = std::process::Command::new(win_powershell())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance -Namespace 'Root\\CIMV2\\Security\\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter \"DriveLetter='C:'\" -ErrorAction Stop).ProtectionStatus",
                ])
                .output_timeout()
                && output.status.success()
            {
                match String::from_utf8_lossy(&output.stdout).trim() {
                    "0" => return Some(false),
                    "1" => return Some(true),
                    _ => {}
                }
            }
            let output = std::process::Command::new(win_system32("manage-bde.exe"))
                .args(["-status", "C:"])
                .output_timeout()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            parse_bitlocker_status(&String::from_utf8_lossy(&output.stdout))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn s3_sleep_supported(&self) -> Option<bool> {
        #[cfg(windows)]
        {
            // APP-02: language-independent Win32 CallNtPowerInformation first.
            if let Some((s3, _)) = query_win_power_capabilities() {
                return Some(s3);
            }
            let output = std::process::Command::new(win_system32("powercfg.exe"))
                .arg("/a")
                .output_timeout()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            parse_powercfg_s3_available(&String::from_utf8_lossy(&output.stdout))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn boot_guard_fail_count(&self) -> Option<u8> {
        #[cfg(windows)]
        {
            let _ = enable_win_privilege("SeSystemEnvironmentPrivilege");
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetFirmwareEnvironmentVariableW(
                    lp_name: *const u16,
                    lp_guid: *const u16,
                    p_buffer: *mut core::ffi::c_void,
                    n_size: u32,
                ) -> u32;
            }
            let name: Vec<u16> = "BareSwapBootState\0".encode_utf16().collect();
            let guid: Vec<u16> = format!("{BARESWAP_VENDOR_GUID_WIN}\0")
                .encode_utf16()
                .collect();
            let mut buf = [0u8; BOOT_GUARD_SIZE];
            // SAFETY: valid NUL-terminated UTF-16 strings and 16-byte output buffer.
            let n = unsafe {
                GetFirmwareEnvironmentVariableW(
                    name.as_ptr(),
                    guid.as_ptr(),
                    buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                    buf.len() as u32,
                )
            };
            if n as usize == BOOT_GUARD_SIZE {
                decode_boot_guard_fail_count(&buf)
            } else {
                None
            }
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn confirm_healthy_boot(&self) -> Result<(), PlatformError> {
        #[cfg(windows)]
        {
            if !enable_win_privilege("SeSystemEnvironmentPrivilege") {
                return Err(PlatformError::PermissionDenied);
            }
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetFirmwareEnvironmentVariableW(
                    lp_name: *const u16,
                    lp_guid: *const u16,
                    p_buffer: *mut core::ffi::c_void,
                    n_size: u32,
                ) -> u32;
                fn SetFirmwareEnvironmentVariableW(
                    lp_name: *const u16,
                    lp_guid: *const u16,
                    p_value: *const core::ffi::c_void,
                    n_size: u32,
                ) -> i32;
            }
            let name: Vec<u16> = "BareSwapBootState\0".encode_utf16().collect();
            let guid: Vec<u16> = format!("{BARESWAP_VENDOR_GUID_WIN}\0")
                .encode_utf16()
                .collect();
            let mut buf = [0u8; BOOT_GUARD_SIZE];
            // SAFETY: valid NUL-terminated UTF-16 strings and 16-byte buffer.
            let n = unsafe {
                GetFirmwareEnvironmentVariableW(
                    name.as_ptr(),
                    guid.as_ptr(),
                    buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                    buf.len() as u32,
                )
            };
            if n as usize != BOOT_GUARD_SIZE {
                return Err(PlatformError::Io);
            }
            let updated = reset_boot_guard_blob(&buf).ok_or(PlatformError::Io)?;
            // SAFETY: valid NUL-terminated UTF-16 strings and 16-byte input buffer.
            let ok = unsafe {
                SetFirmwareEnvironmentVariableW(
                    name.as_ptr(),
                    guid.as_ptr(),
                    updated.as_ptr().cast::<core::ffi::c_void>(),
                    updated.len() as u32,
                )
            };
            if ok != 0 {
                Ok(())
            } else {
                Err(PlatformError::PermissionDenied)
            }
        }
        #[cfg(not(windows))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn is_on_esp(&self, path: &std::path::Path) -> Option<bool> {
        #[cfg(windows)]
        {
            let canonical = std::fs::canonicalize(path).ok()?;
            let text = canonical.to_str()?;
            let text = text.strip_prefix(r"\\?\").unwrap_or(text);
            let b = text.as_bytes();
            if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
                return None;
            }
            let letter = b[0] as char;
            let output = std::process::Command::new(win_powershell())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("(Get-Partition -DriveLetter {letter} -ErrorAction Stop).GptType"),
                ])
                .output_timeout()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            Some(is_esp_type_guid(&String::from_utf8_lossy(&output.stdout)))
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            None
        }
    }

    fn read_efi_global_var(&self, name: &str) -> Option<Vec<u8>> {
        #[cfg(windows)]
        {
            if !is_plain_efi_var_name(name) {
                return None;
            }
            let _ = enable_win_privilege("SeSystemEnvironmentPrivilege");
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetFirmwareEnvironmentVariableW(
                    lp_name: *const u16,
                    lp_guid: *const u16,
                    p_buffer: *mut core::ffi::c_void,
                    n_size: u32,
                ) -> u32;
            }
            let wname: Vec<u16> = format!("{name}\0").encode_utf16().collect();
            let guid: Vec<u16> = format!("{EFI_GLOBAL_GUID_WIN}\0").encode_utf16().collect();
            let mut buf = vec![0u8; 4096];
            // SAFETY: NUL-terminated UTF-16 strings and a 4 KiB output buffer.
            let n = unsafe {
                GetFirmwareEnvironmentVariableW(
                    wname.as_ptr(),
                    guid.as_ptr(),
                    buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                    buf.len() as u32,
                )
            };
            if n == 0 {
                return None;
            }
            buf.truncate(n as usize);
            Some(buf)
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            None
        }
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
        #[cfg(target_os = "linux")]
        {
            std::fs::write(LINUX_SYS_POWER_STATE, b"mem").map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    PlatformError::PermissionDenied
                } else {
                    PlatformError::Io
                }
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn reboot_to_firmware(&self) -> Result<(), PlatformError> {
        #[cfg(target_os = "linux")]
        {
            let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
                .into_iter()
                .find(|p| std::path::Path::new(p).is_file())
                .ok_or(PlatformError::Io)?;
            let status = std::process::Command::new(systemctl)
                .args(["reboot", "--firmware-setup"])
                .status_timeout()
                .map_err(|_| PlatformError::Io)?;
            if status.success() {
                Ok(())
            } else {
                Err(PlatformError::PermissionDenied)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn sync_filesystems(&self) -> Result<(), PlatformError> {
        #[cfg(target_os = "linux")]
        {
            // APP-09: absolute path, never a PATH lookup.
            let sync_bin = ["/usr/bin/sync", "/bin/sync"]
                .into_iter()
                .find(|p| std::path::Path::new(p).is_file())
                .ok_or(PlatformError::Io)?;
            let status = std::process::Command::new(sync_bin)
                .status_timeout()
                .map_err(|_| PlatformError::Io)?;
            if status.success() {
                Ok(())
            } else {
                Err(PlatformError::Io)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn s3_sleep_supported(&self) -> Option<bool> {
        #[cfg(target_os = "linux")]
        {
            let raw = std::fs::read_to_string("/sys/power/mem_sleep").ok()?;
            parse_linux_mem_sleep_s3(&raw)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn esp_mounted_rw_in_linux(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/mounts")
                .map(|m| parse_linux_esp_rw(&m))
                .unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn boot_guard_fail_count(&self) -> Option<u8> {
        #[cfg(target_os = "linux")]
        {
            let raw = std::fs::read(EFIVARFS_BOOT_GUARD_PATH).ok()?;
            if raw.len() == 4 + BOOT_GUARD_SIZE {
                decode_boot_guard_fail_count(&raw[4..])
            } else {
                None
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn confirm_healthy_boot(&self) -> Result<(), PlatformError> {
        #[cfg(target_os = "linux")]
        {
            let raw = std::fs::read(EFIVARFS_BOOT_GUARD_PATH).map_err(|_| PlatformError::Io)?;
            if raw.len() != 4 + BOOT_GUARD_SIZE {
                return Err(PlatformError::Io);
            }
            let updated = reset_boot_guard_blob(&raw[4..]).ok_or(PlatformError::Io)?;
            let mut payload = [0u8; 4 + BOOT_GUARD_SIZE];
            payload[0..4].copy_from_slice(&EFI_VAR_ATTR_NV_BS_RT.to_le_bytes());
            payload[4..].copy_from_slice(&updated);
            let map_err = |e: std::io::Error| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    PlatformError::PermissionDenied
                } else {
                    PlatformError::Io
                }
            };
            match std::fs::write(EFIVARFS_BOOT_GUARD_PATH, payload) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    // NEW-03: efivarfs marks non-standard variables immutable;
                    // clear the flag (root only), write, then restore it.
                    let chattr = ["/usr/bin/chattr", "/bin/chattr"]
                        .into_iter()
                        .find(|p| std::path::Path::new(p).is_file())
                        .ok_or(PlatformError::PermissionDenied)?;
                    let cleared = std::process::Command::new(chattr)
                        .args(["-i", EFIVARFS_BOOT_GUARD_PATH])
                        .status_timeout()
                        .map_err(|_| PlatformError::Io)?;
                    if !cleared.success() {
                        return Err(PlatformError::PermissionDenied);
                    }
                    let result = std::fs::write(EFIVARFS_BOOT_GUARD_PATH, payload).map_err(map_err);
                    let _ = std::process::Command::new(chattr)
                        .args(["+i", EFIVARFS_BOOT_GUARD_PATH])
                        .status_timeout();
                    result
                }
                Err(e) => Err(map_err(e)),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(PlatformError::NotImplemented)
        }
    }

    fn is_on_esp(&self, path: &std::path::Path) -> Option<bool> {
        #[cfg(target_os = "linux")]
        {
            let canonical = std::fs::canonicalize(path).ok()?;
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
            let dev = mountinfo_device_for(&mountinfo, canonical.to_str()?)?;
            let record = std::fs::read_to_string(format!("/run/udev/data/b{dev}")).ok()?;
            Some(udev_record_is_esp(&record))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            None
        }
    }

    fn read_efi_global_var(&self, name: &str) -> Option<Vec<u8>> {
        #[cfg(target_os = "linux")]
        {
            if !is_plain_efi_var_name(name) {
                return None;
            }
            let raw = std::fs::read(format!(
                "/sys/firmware/efi/efivars/{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c"
            ))
            .ok()?;
            // efivarfs prefixes the payload with a 4-byte attribute word.
            (raw.len() >= 4).then(|| raw[4..].to_vec())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            None
        }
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
    fn boot_order_decoding_and_var_names() {
        assert_eq!(decode_boot_order(&[1, 0, 0x10, 0]), Some(vec![1, 0x10]));
        assert_eq!(decode_boot_order(&[1]), None);
        assert!(is_plain_efi_var_name("Boot000A"));
        assert!(!is_plain_efi_var_name("../BootOrder"));
        assert!(!is_plain_efi_var_name(""));
    }

    #[test]
    fn esp_detection_parsers() {
        assert!(is_esp_type_guid(
            "{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}\r\n"
        ));
        assert!(!is_esp_type_guid("{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"));
        let mi = "22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n\
                  30 22 259:1 / /boot/efi rw - vfat /dev/nvme0n1p1 rw\n\
                  31 22 259:3 / /boot/efi2 rw - vfat /dev/nvme0n1p3 rw\n";
        assert_eq!(
            mountinfo_device_for(mi, "/boot/efi/EFI/BARESWAP/config.json").as_deref(),
            Some("259:1")
        );
        assert_eq!(
            mountinfo_device_for(mi, "/boot/efi2/x").as_deref(),
            Some("259:3")
        );
        assert_eq!(
            mountinfo_device_for(mi, "/home/u/EFI/x").as_deref(),
            Some("259:2")
        );
        assert!(udev_record_is_esp(
            "S:disk/by-uuid/1\nE:ID_PART_ENTRY_TYPE=c12a7328-f81f-11d2-ba4b-00a0c93ec93b\n"
        ));
        assert!(!udev_record_is_esp(
            "E:ID_PART_ENTRY_TYPE=0fc63daf-8483-4772-8e79-3d69d8477de4\n"
        ));
    }

    #[test]
    fn external_commands_capture_output_and_exit_status() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = std::process::Command::new(win_system32("cmd.exe"));
            c.args(["/C", "echo bareswap"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = std::process::Command::new("/bin/sh");
            c.args(["-c", "echo bareswap"]);
            c
        };
        let out = cmd.output_timeout().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("bareswap"));
    }

    #[test]
    fn windows_command_builders_are_well_formed() {
        let (sleep_bin, sleep_args) = windows_s3_sleep_command();
        assert_eq!(sleep_bin, "rundll32.exe");
        assert!(sleep_args.iter().any(|a| a.contains("SetSuspendState")));

        let (fw_bin, fw_args) = windows_reboot_fw_command();
        assert_eq!(fw_bin, "shutdown.exe");
        assert!(fw_args.contains(&"/fw"));
    }

    #[test]
    fn parse_hiberboot_reg_output_handles_hex_and_missing() {
        let enabled = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\r\n    HiberbootEnabled    REG_DWORD    0x1\r\n";
        assert_eq!(parse_hiberboot_reg_output(enabled), Some(true));

        let disabled = "    HiberbootEnabled    REG_DWORD    0x0\n";
        assert_eq!(parse_hiberboot_reg_output(disabled), Some(false));

        assert_eq!(parse_hiberboot_reg_output("ERROR: not found"), None);
    }

    #[test]
    fn parses_powercfg_bitlocker_and_linux_probes() {
        let s3_ok = "The following sleep states are available on this system:\n    Standby (S3)\n    Hibernate\nThe following sleep states are not available on this system:\n    Standby (S0 Low Power Idle)\n";
        assert_eq!(parse_powercfg_s3_available(s3_ok), Some(true));

        let s0ix_only = "The following sleep states are available on this system:\n    Standby (S0 Low Power Idle) Network Connected\nThe following sleep states are not available on this system:\n    Standby (S3)\n";
        assert_eq!(parse_powercfg_s3_available(s0ix_only), Some(false));

        assert_eq!(
            parse_bitlocker_status("    Protection Status:    Protection On\n"),
            Some(true)
        );
        assert_eq!(
            parse_bitlocker_status("    Protection Status:    Protection Off\n"),
            Some(false)
        );

        assert_eq!(parse_linux_mem_sleep_s3("s2idle [deep]\n"), Some(true));
        assert_eq!(parse_linux_mem_sleep_s3("[s2idle]\n"), Some(false));

        assert!(parse_linux_esp_rw(
            "/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0\n"
        ));
        assert!(!parse_linux_esp_rw(
            "/dev/nvme0n1p1 /boot/efi vfat ro,relatime 0 0\n"
        ));
    }

    // APP-01: never invoke real Linux sleep/reboot commands during `cargo test` on Linux.
    #[cfg(not(target_os = "linux"))]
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

    #[test]
    fn efivarfs_boot_next_roundtrips() {
        let encoded = encode_efivarfs_boot_next(0x0003);
        assert_eq!(encoded, [0x07, 0x00, 0x00, 0x00, 0x03, 0x00]);
        assert_eq!(decode_efivarfs_boot_next(&encoded), Some(0x0003));
        assert_eq!(decode_efivarfs_boot_next(&[0u8; 4]), None);
    }

    #[test]
    fn boot_guard_blob_decode_and_reset_roundtrip() {
        let mut blob = [0u8; 16];
        blob[0..4].copy_from_slice(&0x4253_4253u32.to_le_bytes());
        blob[4..6].copy_from_slice(&1u16.to_le_bytes());
        blob[6] = 2; // fail_count
        blob[7] = 2; // max_failures
        blob[8..10].copy_from_slice(&0x000Du16.to_le_bytes()); // TRIAL|ROLLBACK|LOCKED
        let sum = crc32_boot_guard(&blob[0..12]);
        blob[12..16].copy_from_slice(&sum.to_le_bytes());

        assert_eq!(decode_boot_guard_fail_count(&blob), Some(2));
        let reset = reset_boot_guard_blob(&blob).expect("valid reset");
        assert_eq!(decode_boot_guard_fail_count(&reset), Some(0));
        assert_eq!(u16::from_le_bytes([reset[8], reset[9]]), 0);

        let mut corrupt = blob;
        corrupt[15] ^= 0xFF;
        assert_eq!(decode_boot_guard_fail_count(&corrupt), None);
        assert_eq!(reset_boot_guard_blob(&corrupt), None);
    }

    #[cfg(windows)]
    #[test]
    fn enable_win_privilege_rejects_unknown_privilege() {
        assert!(!enable_win_privilege("SeBareSwapNonExistentPrivilege"));
    }
}
