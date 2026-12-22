// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure `no_std` anti-brick Boot Guard state machine and pre-`ExitBootServices`
//! boot log accumulator.
//!
//! Persisted as a 16-byte CRC32-protected UEFI NVRAM variable
//! (`BareSwapBootState`) so two consecutive crashes/hangs or holding `Esc`
//! automatically bypass the hypervisor and chainload the original OS.

use core::fmt;

/// Magic `"BSBS"` (`0x4253_4253`) identifying a valid `BareSwapBootState`.
pub const BOOT_GUARD_MAGIC: u32 = 0x4253_4253;
/// Current binary layout version of `BareSwapBootState`.
pub const BOOT_GUARD_VERSION: u16 = 1;
/// Exact serialized byte length of `BareSwapBootState`.
pub const BOOT_GUARD_SIZE: usize = 16;
/// Default consecutive unconfirmed boots before automatic HV bypass.
pub const DEFAULT_MAX_FAILURES: u8 = 2;
/// Minimum free ESP space (4 MiB) required before writing `boot-0.log`.
pub const MIN_ESP_FREE_BYTES_FOR_LOG: u64 = 4 * 1024 * 1024;
/// Maximum size of one pre-`ExitBootServices` UEFI boot log buffer (8 KiB).
pub const BOOT_LOG_CAPACITY: usize = 8192;

/// Bitflags stored in [`BootGuardState::flags`].
pub mod boot_guard_flags {
    /// Set during one-shot `BootNext` installation trial.
    pub const TRIAL_BOOT: u32 = 1 << 0;
    /// Bypass the hypervisor once on the next boot, then clear.
    pub const BYPASS_ONCE: u32 = 1 << 1;
    /// Last boot triggered automatic fail-limit bypass.
    pub const LAST_ROLLBACK: u32 = 1 << 2;
    /// Latched bypass after reaching `max_failures`; stays bypassed until
    /// explicitly cleared by a confirmed healthy boot or user reset (BOOT-03).
    pub const BYPASS_LOCKED: u32 = 1 << 3;
}

/// Persistent anti-brick guard state stored in UEFI NVRAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootGuardState {
    /// Consecutive boots that entered SVM without guest-agent confirmation.
    pub fail_count: u8,
    /// Threshold at which BareSwap automatically bypasses the hypervisor.
    pub max_failures: u8,
    /// Status and control bitflags ([`boot_guard_flags`]).
    pub flags: u32,
    /// Original UEFI `Boot####` id to fall back to on bypass.
    pub fallback_boot_id: u16,
}

impl Default for BootGuardState {
    fn default() -> Self {
        Self {
            fail_count: 0,
            max_failures: DEFAULT_MAX_FAILURES,
            flags: 0,
            fallback_boot_id: 0,
        }
    }
}

/// Decision made by [`evaluate_boot`] before `ExitBootServices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootDecision {
    /// Normal path: enter SVM hypervisor (`fail_count` has been incremented).
    LaunchHv,
    /// User held `Esc`/`Shift` safe-key: bypass HV without counting a failure.
    BypassSafeKey,
    /// `BYPASS_ONCE` flag was set: bypass HV once and clear the flag.
    BypassOnceFlag,
    /// Consecutive unconfirmed boots reached `max_failures`: bypass HV.
    BypassFailLimit {
        /// Observed consecutive failure count.
        fail_count: u8,
        /// Configured threshold.
        max_failures: u8,
    },
}

/// Standard IEEE 802.3 CRC32 (pure `no_std`, no lookup table needed for 12 bytes).
#[must_use]
pub const fn crc32(bytes: &[u8]) -> u32 {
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

impl BootGuardState {
    /// Serialize into a 16-byte little-endian NVRAM blob with trailing CRC32.
    #[must_use]
    pub fn encode(&self) -> [u8; BOOT_GUARD_SIZE] {
        let mut out = [0u8; BOOT_GUARD_SIZE];
        out[0..4].copy_from_slice(&BOOT_GUARD_MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&BOOT_GUARD_VERSION.to_le_bytes());
        out[6] = self.fail_count;
        out[7] = self.max_failures;
        // Pack low 16 bits of flags + fallback_boot_id into bytes 8..12.
        out[8..10].copy_from_slice(&(self.flags as u16).to_le_bytes());
        out[10..12].copy_from_slice(&self.fallback_boot_id.to_le_bytes());
        let sum = crc32(&out[0..12]);
        out[12..16].copy_from_slice(&sum.to_le_bytes());
        out
    }

    /// Decode and validate a 16-byte NVRAM blob (returns `None` on bad magic,
    /// unsupported version, wrong length, or CRC32 mismatch).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != BOOT_GUARD_SIZE {
            return None;
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        let stored_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if magic != BOOT_GUARD_MAGIC
            || version != BOOT_GUARD_VERSION
            || stored_crc != crc32(&bytes[0..12])
        {
            return None;
        }
        Some(Self {
            fail_count: bytes[6],
            max_failures: bytes[7].max(1),
            flags: u32::from(u16::from_le_bytes([bytes[8], bytes[9]])),
            fallback_boot_id: u16::from_le_bytes([bytes[10], bytes[11]]),
        })
    }

    /// Confirm a healthy OS boot (called by the guest agent after reaching desktop).
    pub fn confirm_healthy_boot(&mut self) {
        self.fail_count = 0;
        self.flags &= !(boot_guard_flags::TRIAL_BOOT
            | boot_guard_flags::LAST_ROLLBACK
            | boot_guard_flags::BYPASS_LOCKED);
    }
}

/// Evaluate whether `bareswap-uefi.efi` should launch the hypervisor or bypass
/// to the fallback OS, updating `state` in place for NVRAM writeback.
pub fn evaluate_boot(state: &mut BootGuardState, safe_key_held: bool) -> BootDecision {
    if safe_key_held {
        return BootDecision::BypassSafeKey;
    }
    if state.flags & boot_guard_flags::BYPASS_ONCE != 0 {
        state.flags &= !boot_guard_flags::BYPASS_ONCE;
        return BootDecision::BypassOnceFlag;
    }
    let limit = state.max_failures.max(1);
    if state.flags & boot_guard_flags::BYPASS_LOCKED != 0 {
        return BootDecision::BypassFailLimit {
            fail_count: limit,
            max_failures: limit,
        };
    }
    if state.fail_count >= limit {
        let observed = state.fail_count;
        state.flags |= boot_guard_flags::LAST_ROLLBACK | boot_guard_flags::BYPASS_LOCKED;
        return BootDecision::BypassFailLimit {
            fail_count: observed,
            max_failures: limit,
        };
    }
    state.fail_count = state.fail_count.saturating_add(1);
    BootDecision::LaunchHv
}

/// Fixed-capacity `no_std` buffer that captures pre-`ExitBootServices` UEFI
/// log lines for flushing to `\EFI\BARESWAP\logs\boot-0.log`.
pub struct BootLogBuffer {
    buf: [u8; BOOT_LOG_CAPACITY],
    len: usize,
}

impl Default for BootLogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl BootLogBuffer {
    /// Create an empty boot log buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; BOOT_LOG_CAPACITY],
            len: 0,
        }
    }

    /// Append bytes, truncating cleanly at [`BOOT_LOG_CAPACITY`].
    pub fn push_bytes(&mut self, data: &[u8]) {
        let avail = BOOT_LOG_CAPACITY.saturating_sub(self.len);
        let n = data.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
        self.len += n;
    }

    /// Borrow the accumulated log bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for BootLogBuffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

/// Protection settings parsed from an optional `\EFI\BARESWAP\config.json`
/// mirror (zero-dependency `no_std` scanner, safe against malformed JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspConfigOverrides {
    /// Hardware PM Timer watchdog timeout in seconds (`5..=60`).
    pub watchdog_timeout_secs: Option<u32>,
    /// Consecutive unconfirmed boots before Boot Guard bypasses HV (`1..=5`).
    pub boot_guard_max_failures: Option<u8>,
    /// Whether `\EFI\BARESWAP\BOOT.LOG` writing is enabled.
    pub esp_boot_logging: Option<bool>,
    /// When `true`, hook `ExitBootServices` and chainload `fallback_efi_path`
    /// directly inside AMD-V Slot 1 (real OS Blue-Pill boot).
    pub chainload_under_hv: bool,
    /// Optional fallback/primary `.efi` loader path (e.g. `EFI\Microsoft\Boot\bootmgfw.efi`).
    pub fallback_efi_len: usize,
    /// UTF-8 bytes of `fallback_efi_path` (`0..fallback_efi_len`).
    pub fallback_efi_buf: [u8; 128],
    /// GPU and NVMe controller owned by each slot, from `profiles[0]` and
    /// `profiles[1]` (HV-07 / NEW-09). Each slot is denied the other slot's
    /// devices.
    pub slot_devices: [SlotDevices; 2],
    /// A `gpu_pcie` / `nvme_pcie` value was present but malformed; the
    /// two-slot hypervisor must refuse to start instead of guessing (NEW-09).
    pub devices_invalid: bool,
    /// Explicit opt-in for the built-in self-test demo (BOOT-02). Without it
    /// an installed BareSwap never runs the demo and returns to firmware.
    pub demo_mode: bool,
    /// Explicit opt-in for the two-Linux demo from `\EFI\BARESWAP\VMLINUZ`
    /// (BOOT-08). Without it a kernel on the ESP is ignored.
    pub linux_demo: bool,
}

/// PCIe function address `(bus, device, function)` in segment 0.
pub type BdfTuple = (u8, u8, u8);

/// Devices one slot owns (HV-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlotDevices {
    /// GPU (all 8 functions are assigned with it).
    pub gpu: Option<BdfTuple>,
    /// NVMe controller holding this slot's OS.
    pub nvme: Option<BdfTuple>,
}

impl SlotDevices {
    /// `(bus, device)` pairs owned by this slot.
    pub fn bus_devs(&self) -> impl Iterator<Item = (u8, u8)> + '_ {
        self.gpu
            .iter()
            .chain(self.nvme.iter())
            .map(|&(b, d, _)| (b, d))
    }
}

impl EspConfigOverrides {
    /// Empty overrides (all defaults).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            watchdog_timeout_secs: None,
            boot_guard_max_failures: None,
            esp_boot_logging: None,
            chainload_under_hv: false,
            fallback_efi_len: 0,
            fallback_efi_buf: [0; 128],
            slot_devices: [SlotDevices {
                gpu: None,
                nvme: None,
            }; 2],
            devices_invalid: false,
            demo_mode: false,
            linux_demo: false,
        }
    }

    /// Borrow the parsed fallback `.efi` path, if present and non-empty.
    #[must_use]
    pub fn fallback_efi_path(&self) -> Option<&str> {
        if self.fallback_efi_len == 0 {
            return None;
        }
        core::str::from_utf8(&self.fallback_efi_buf[..self.fallback_efi_len]).ok()
    }

    /// `true` when no slot has any device configured (demo default applies).
    #[must_use]
    pub fn no_devices_configured(&self) -> bool {
        self.slot_devices
            .iter()
            .all(|d| d.gpu.is_none() && d.nvme.is_none())
    }
}

/// Parse a PCIe address `"BB:DD.F"` or `"0000:BB:DD.F"` (segment 0 only).
#[must_use]
pub fn parse_bdf_str(s: &str) -> Option<BdfTuple> {
    let s = s.trim();
    let rest = match s.split_once(':') {
        Some((dom, rest)) if rest.contains(':') => {
            if dom.len() != 4 || u16::from_str_radix(dom, 16).ok()? != 0 {
                return None;
            }
            rest
        }
        _ => s,
    };
    let (bus, devfn) = rest.split_once(':')?;
    let (dev, func) = devfn.split_once('.')?;
    let hex = |t: &str, max: usize| {
        if t.is_empty() || t.len() > max || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            None
        } else {
            u8::from_str_radix(t, 16).ok()
        }
    };
    let (bus, dev, func) = (hex(bus, 2)?, hex(dev, 2)?, hex(func, 1)?);
    if dev > 0x1F || func > 7 {
        return None;
    }
    Some((bus, dev, func))
}

/// Byte spans of the first two objects of the top-level `"profiles"` array.
fn profile_object_spans(json: &str) -> [Option<(usize, usize)>; 2] {
    let mut spans = [None, None];
    let Some(rest) = find_json_value(json, "\"profiles\"") else {
        return spans;
    };
    let base = json.len() - rest.len();
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'[') {
        return spans;
    }
    let (mut depth, mut in_str, mut esc, mut start, mut n) = (0usize, false, false, 0usize, 0usize);
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                if b == b'{' && depth == 1 {
                    start = i;
                }
                depth += 1;
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if b == b'}' && depth == 1 {
                    if n < 2 {
                        spans[n] = Some((base + start, base + i + 1));
                    }
                    n += 1;
                }
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    spans
}

/// Parse an optional device address value: `null`/absent -> `Ok(None)`,
/// valid string -> `Ok(Some)`, anything else -> `Err(())`.
fn parse_device_value(obj: &str, key: &str) -> Result<Option<BdfTuple>, ()> {
    let Some(v) = find_json_value(obj, key) else {
        return Ok(None);
    };
    if v.starts_with("null") {
        return Ok(None);
    }
    let mut buf = [0u8; 128];
    let n = parse_json_string_into(v, &mut buf);
    let text = core::str::from_utf8(&buf[..n]).map_err(|_| ())?;
    if n == 0 {
        return Err(());
    }
    parse_bdf_str(text).map(Some).ok_or(())
}

fn parse_json_string_into(s: &str, out: &mut [u8; 128]) -> usize {
    let Some(rest) = s.strip_prefix('"') else {
        return 0;
    };
    let mut len = 0usize;
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && len < out.len() {
        let b = bytes[i];
        if b == b'"' {
            break;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            // Unescape `\\` into single `\`.
            let next = bytes[i + 1];
            out[len] = if next == b'/' { b'\\' } else { next };
            len += 1;
            i += 2;
            continue;
        }
        out[len] = if b == b'/' { b'\\' } else { b };
        len += 1;
        i += 1;
    }
    len
}

fn find_json_value<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let mut pos = 0;
    while let Some(idx) = src[pos..].find(key) {
        let abs = pos + idx;
        let after = &src[abs + key.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix(':') {
            return Some(rest.trim_start());
        }
        pos = abs + key.len();
    }
    None
}

fn parse_u32_prefix(s: &str) -> Option<u32> {
    let digits_len = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    s[..digits_len].parse::<u32>().ok()
}

fn parse_bool_prefix(s: &str) -> Option<bool> {
    if s.starts_with("true") {
        Some(true)
    } else if s.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Extract supported protection overrides from an optional ESP `config.json`.
#[must_use]
pub fn parse_esp_config_json(json: &str) -> EspConfigOverrides {
    let watchdog_timeout_secs = find_json_value(json, "\"watchdog_timeout_secs\"")
        .and_then(parse_u32_prefix)
        .map(|v| v.clamp(5, 60));
    let boot_guard_max_failures = find_json_value(json, "\"boot_guard_max_failures\"")
        .and_then(parse_u32_prefix)
        .map(|v| v.clamp(1, 5) as u8);
    let esp_boot_logging =
        find_json_value(json, "\"esp_boot_logging\"").and_then(parse_bool_prefix);
    let chainload_under_hv = find_json_value(json, "\"chainload_under_hv\"")
        .and_then(parse_bool_prefix)
        .unwrap_or(false);
    let mut fallback_efi_buf = [0u8; 128];
    let fallback_efi_len = find_json_value(json, "\"efi_path\"")
        .map_or(0, |v| parse_json_string_into(v, &mut fallback_efi_buf));
    // HV-07 / NEW-09: devices per slot from profiles[0] / profiles[1].
    let mut slot_devices = [SlotDevices::default(); 2];
    let mut devices_invalid = false;
    for (i, span) in profile_object_spans(json).iter().enumerate() {
        let Some((a, b)) = *span else { continue };
        let obj = &json[a..b];
        match (
            parse_device_value(obj, "\"gpu_pcie\""),
            parse_device_value(obj, "\"nvme_pcie\""),
        ) {
            (Ok(gpu), Ok(nvme)) => slot_devices[i] = SlotDevices { gpu, nvme },
            _ => devices_invalid = true,
        }
    }
    // A device assigned to both slots cannot be isolated.
    let (d0, d1) = (slot_devices[0], slot_devices[1]);
    if d0.bus_devs().any(|x| d1.bus_devs().any(|y| x == y)) {
        devices_invalid = true;
    }
    let demo_mode = find_json_value(json, "\"demo_mode\"")
        .and_then(parse_bool_prefix)
        .unwrap_or(false);
    let linux_demo = find_json_value(json, "\"linux_demo\"")
        .and_then(parse_bool_prefix)
        .unwrap_or(false);
    EspConfigOverrides {
        watchdog_timeout_secs,
        boot_guard_max_failures,
        esp_boot_logging,
        chainload_under_hv,
        fallback_efi_len,
        fallback_efi_buf,
        slot_devices,
        devices_invalid,
        demo_mode,
        linux_demo,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write as _;

    #[test]
    fn encode_decode_roundtrip_and_crc_validation() {
        let st = BootGuardState {
            fail_count: 1,
            max_failures: 2,
            flags: boot_guard_flags::TRIAL_BOOT,
            fallback_boot_id: 0x0003,
        };
        let mut raw = st.encode();
        assert_eq!(BootGuardState::decode(&raw), Some(st));

        // Flip one bit -> CRC32 must reject.
        raw[6] ^= 0x01;
        assert_eq!(BootGuardState::decode(&raw), None);
    }

    #[test]
    fn evaluate_boot_triggers_bypass_after_two_unconfirmed_boots() {
        let mut st = BootGuardState::default();
        assert_eq!(evaluate_boot(&mut st, false), BootDecision::LaunchHv);
        assert_eq!(st.fail_count, 1);

        assert_eq!(evaluate_boot(&mut st, false), BootDecision::LaunchHv);
        assert_eq!(st.fail_count, 2);

        // 3rd attempt hits max_failures=2 -> automatic recovery bypass & latch (BOOT-03)!
        assert_eq!(
            evaluate_boot(&mut st, false),
            BootDecision::BypassFailLimit {
                fail_count: 2,
                max_failures: 2,
            }
        );
        assert_ne!(st.flags & boot_guard_flags::LAST_ROLLBACK, 0);
        assert_ne!(st.flags & boot_guard_flags::BYPASS_LOCKED, 0);

        // 4th attempt MUST stay bypassed until explicitly cleared.
        assert_eq!(
            evaluate_boot(&mut st, false),
            BootDecision::BypassFailLimit {
                fail_count: 2,
                max_failures: 2,
            }
        );

        st.confirm_healthy_boot();
        assert_eq!(evaluate_boot(&mut st, false), BootDecision::LaunchHv);
    }

    #[test]
    fn safe_key_and_bypass_once_skip_hv_without_counting_failure() {
        let mut st = BootGuardState::default();
        assert_eq!(evaluate_boot(&mut st, true), BootDecision::BypassSafeKey);
        assert_eq!(st.fail_count, 0);

        st.flags |= boot_guard_flags::BYPASS_ONCE;
        assert_eq!(evaluate_boot(&mut st, false), BootDecision::BypassOnceFlag);
        assert_eq!(st.flags & boot_guard_flags::BYPASS_ONCE, 0);
        assert_eq!(st.fail_count, 0);
    }

    #[test]
    fn healthy_boot_resets_counter_and_trial_flag() {
        let mut st = BootGuardState {
            fail_count: 1,
            max_failures: 2,
            flags: boot_guard_flags::TRIAL_BOOT | boot_guard_flags::LAST_ROLLBACK,
            fallback_boot_id: 1,
        };
        st.confirm_healthy_boot();
        assert_eq!(st.fail_count, 0);
        assert_eq!(st.flags, 0);

        // NEW-03: 10 consecutive boot -> confirm cycles must never trigger bypass.
        for _ in 0..10 {
            assert_eq!(evaluate_boot(&mut st, false), BootDecision::LaunchHv);
            assert_eq!(st.fail_count, 1);
            st.confirm_healthy_boot();
            assert_eq!(st.fail_count, 0);
            assert_eq!(st.flags & boot_guard_flags::BYPASS_LOCKED, 0);
        }
    }

    #[test]
    fn boot_log_buffer_accumulates_and_truncates_safely() {
        let mut log = BootLogBuffer::new();
        writeln!(log, "[HV] boot test").unwrap();
        assert_eq!(log.as_bytes(), b"[HV] boot test\n");
    }

    #[test]
    fn parses_esp_config_json_overrides_and_clamps_bounds() {
        let json = r#"{
            "version": 1,
            "profiles": [
                { "id": 1, "efi_path": "EFI/Microsoft/Boot/bootmgfw.efi" }
            ],
            "protection": {
                "watchdog_timeout_secs": 30,
                "boot_guard_max_failures": 3,
                "esp_boot_logging": false,
                "chainload_under_hv": true
            }
        }"#;
        let ov = parse_esp_config_json(json);
        assert_eq!(ov.watchdog_timeout_secs, Some(30));
        assert_eq!(ov.boot_guard_max_failures, Some(3));
        assert_eq!(ov.esp_boot_logging, Some(false));
        assert!(ov.chainload_under_hv);
        assert_eq!(
            ov.fallback_efi_path(),
            Some(r"EFI\Microsoft\Boot\bootmgfw.efi")
        );

        let extreme = r#"{"watchdog_timeout_secs": 999, "boot_guard_max_failures": 0}"#;
        let clamped = parse_esp_config_json(extreme);
        assert_eq!(clamped.watchdog_timeout_secs, Some(60));
        assert_eq!(clamped.boot_guard_max_failures, Some(1));
        assert_eq!(clamped.esp_boot_logging, None);
        assert!(!clamped.demo_mode && !clamped.linux_demo);
        assert!(clamped.no_devices_configured());
    }

    #[test]
    fn parses_per_slot_devices_and_rejects_bad_or_shared_ones() {
        let json = r#"{
            "profiles": [
                { "id": 1, "gpu_pcie": "0000:03:00.0", "nvme_pcie": "01:00.0",
                  "partitions": ["{a}"] },
                { "id": 2, "gpu_pcie": null, "nvme_pcie": "02:00.0" }
            ],
            "protection": { "demo_mode": true, "linux_demo": true }
        }"#;
        let ov = parse_esp_config_json(json);
        assert!(!ov.devices_invalid);
        assert_eq!(ov.slot_devices[0].gpu, Some((3, 0, 0)));
        assert_eq!(ov.slot_devices[0].nvme, Some((1, 0, 0)));
        assert_eq!(ov.slot_devices[1].gpu, None);
        assert_eq!(ov.slot_devices[1].nvme, Some((2, 0, 0)));
        assert!(ov.demo_mode && ov.linux_demo);

        // NEW-09: the second profile's gpu_pcie no longer leaks into slot 1, and a
        // malformed value is an error instead of a silent 01:00.0 default.
        let bad = r#"{"profiles":[{"gpu_pcie":"01:20.0"},{"gpu_pcie":"05:00.0"}]}"#;
        assert!(parse_esp_config_json(bad).devices_invalid);
        let too_long = r#"{"profiles":[{"gpu_pcie":"0000:01:00.0-and-garbage"}]}"#;
        assert!(parse_esp_config_json(too_long).devices_invalid);
        let shared = r#"{"profiles":[{"gpu_pcie":"01:00.0"},{"nvme_pcie":"01:00.1"}]}"#;
        assert!(parse_esp_config_json(shared).devices_invalid);

        assert_eq!(parse_bdf_str("0a:1f.7"), Some((0x0a, 0x1f, 7)));
        assert_eq!(parse_bdf_str("0001:00:00.0"), None, "segment 0 only");
        assert_eq!(parse_bdf_str("1:2"), None);
    }
}
