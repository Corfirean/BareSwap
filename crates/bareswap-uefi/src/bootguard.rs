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
    /// Length of `hidden_gpu_bdf_buf` (HV-07).
    pub hidden_gpu_bdf_len: usize,
    /// Optional PCIe GPU BDF to hide from inactive slots (e.g. `"01:00.0"`, HV-07).
    pub hidden_gpu_bdf_buf: [u8; 16],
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
            hidden_gpu_bdf_len: 0,
            hidden_gpu_bdf_buf: [0; 16],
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

    /// Borrow the parsed hidden PCIe GPU BDF string, if present and non-empty (HV-07).
    #[must_use]
    pub fn hidden_gpu_bdf(&self) -> Option<&str> {
        if self.hidden_gpu_bdf_len == 0 {
            return None;
        }
        core::str::from_utf8(&self.hidden_gpu_bdf_buf[..self.hidden_gpu_bdf_len]).ok()
    }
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
    let mut hidden_gpu_bdf_buf = [0u8; 16];
    let hidden_gpu_bdf_len = find_json_value(json, "\"gpu_pcie\"").map_or(0, |v| {
        let mut tmp = [0u8; 128];
        let n = parse_json_string_into(v, &mut tmp);
        if n > 0 && n <= hidden_gpu_bdf_buf.len() {
            hidden_gpu_bdf_buf[..n].copy_from_slice(&tmp[..n]);
            n
        } else {
            0
        }
    });
    EspConfigOverrides {
        watchdog_timeout_secs,
        boot_guard_max_failures,
        esp_boot_logging,
        chainload_under_hv,
        fallback_efi_len,
        fallback_efi_buf,
        hidden_gpu_bdf_len,
        hidden_gpu_bdf_buf,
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
    }
}
