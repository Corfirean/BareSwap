// SPDX-License-Identifier: MIT OR Apache-2.0

//! ACPI power-button / S3 interception, table parsing, and PM Timer clock.
//!
//! How the switch works (spec §2):
//!
//! 1. The agent writes a swap request into the shared page, then calls the
//!    OS sleep path (S3).
//! 2. The OS writes `SLP_EN` with the DSDT-defined `\_S3` `SLP_TYP` value to
//!    `PM1a_CNT_BLK`.
//! 3. The hypervisor intercepts that I/O write: instead of cutting power it
//!    freezes the current context and hands off to the target slot.
//!
//! All parsers (`RSDP`, `XSDT`/`RSDT`, `FADT`, `MCFG`, DSDT `\_S3`) and the
//! wrap-safe [`PmTimerClock`] are pure `no_std` logic without heap allocation.

/// Frequency of the standard ACPI PM Timer (3.579545 MHz).
pub const PM_TIMER_FREQ_HZ: u64 = 3_579_545;

/// ACPI Generic Address Structure (GAS) address space ID for System I/O.
const GAS_SPACE_SYSTEM_IO: u8 = 1;

/// Standard ACPI SDT header size in bytes.
pub const SDT_HEADER_LEN: usize = 36;

/// FADT offsets (ACPI 6.x, Table 5.9).
pub mod fadt {
    /// Offset of legacy 32-bit `DSDT` physical address.
    pub const DSDT: u64 = 0x0028;
    /// Offset of `PM1a_CNT_BLK` (32-bit I/O port address).
    pub const PM1A_CNT_BLK: u64 = 0x0040;
    /// Offset of `PM1b_CNT_BLK` (32-bit I/O port address).
    pub const PM1B_CNT_BLK: u64 = 0x0044;
    /// Offset of `PM2_CNT_BLK` (32-bit I/O port address).
    pub const PM2_CNT_BLK: u64 = 0x0048;
    /// Offset of `PM_TMR_BLK` (32-bit I/O port address).
    pub const PM_TMR_BLK: u64 = 0x004C;
    /// Offset of FADT `Flags` (`u32`).
    pub const FLAGS: u64 = 0x0070;
    /// `Flags` bit 8: `TMR_VAL_EXT` (1 = 32-bit PM timer, 0 = 24-bit).
    pub const FLAG_TMR_VAL_EXT: u32 = 1 << 8;
    /// `Flags` bit 10: `RESET_REG_SUP`.
    pub const FLAG_RESET_REG_SUP: u32 = 1 << 10;
    /// Offset of `RESET_REG` (12-byte GAS).
    pub const RESET_REG: u64 = 0x0074;
    /// Offset of 64-bit `X_DSDT` physical address (ACPI 2.0+).
    pub const X_DSDT: u64 = 0x008C;
    /// Offset of `X_PM1a_CNT_BLK` (12-byte GAS, ACPI 2.0+).
    pub const X_PM1A_CNT_BLK: u64 = 0x00AC;
    /// Offset of `X_PM1b_CNT_BLK` (12-byte GAS, ACPI 2.0+).
    pub const X_PM1B_CNT_BLK: u64 = 0x00B8;
    /// Offset of `X_PM_TMR_BLK` (12-byte GAS, ACPI 2.0+).
    pub const X_PM_TMR_BLK: u64 = 0x00D0;
}

/// PM1 control block bit layout (ACPI 6.x, §4.8.3.2).
pub mod pm1_cnt {
    /// Selects SCI vs SMI interrupt routing for power-management events.
    pub const SCI_EN: u16 = 1 << 0;
    /// Bus master reload enable.
    pub const BM_RLD: u16 = 1 << 1;
    /// Global lock release notification (write-only 1).
    pub const GBL_RLS: u16 = 1 << 2;
    /// Bit shift of the 3-bit `SLP_TYP` field (bits 12:10).
    pub const SLP_TYP_SHIFT: u16 = 10;
    /// Bit mask of the 3-bit `SLP_TYP` field (bits 12:10).
    pub const SLP_TYP_MASK: u16 = 0x7 << SLP_TYP_SHIFT;
    /// `SLP_EN`: writing 1 with `SLP_TYP` set enters the sleep state.
    pub const SLP_EN: u16 = 1 << 13;

    /// Extract the 3-bit `SLP_TYP` value from a `PM1a_CNT_BLK` write.
    #[must_use]
    pub const fn slp_typ(value: u16) -> u8 {
        ((value & SLP_TYP_MASK) >> SLP_TYP_SHIFT) as u8
    }

    /// Encode a `PM1a_CNT_BLK` sleep write for the given 3-bit `SLP_TYP`.
    #[must_use]
    pub const fn encode_sleep(typ: u8) -> u16 {
        (((typ as u16) & 0x7) << SLP_TYP_SHIFT) | SLP_EN
    }
}

/// What the hypervisor should do when it sees a `PM1a_CNT_BLK` write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmAction {
    /// Pass the write through to hardware (normal ACPI ops, real sleep/shutdown).
    Passthrough,
    /// A swap was requested and `SLP_TYP` matches `\_S3`: freeze and hand off.
    InterceptSwap,
}

/// Decide the action for a `PM1a_CNT_BLK` write.
///
/// Every non-sleep write (`SCI_EN`, `BM_RLD`, `GBL_RLS`) and every sleep state
/// other than the exact `s3_slp_typ` passes through untouched so ACPI and
/// real sleep/shutdown keep working.
#[must_use]
pub const fn decide_pm_action(value: u16, s3_slp_typ: u8, swap_pending: bool) -> PmAction {
    let sleep_en = value & pm1_cnt::SLP_EN != 0;
    if sleep_en && swap_pending && pm1_cnt::slp_typ(value) == (s3_slp_typ & 0x7) {
        PmAction::InterceptSwap
    } else {
        PmAction::Passthrough
    }
}

/// Verify an ACPI table checksum (sum of all bytes mod 256 must be 0).
#[must_use]
pub fn verify_checksum(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parsed common ACPI SDT header (36 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdtHeader {
    /// 4-byte ASCII signature (e.g. `b"XSDT"`, `b"FACP"`, `b"MCFG"`, `b"DSDT"`).
    pub signature: [u8; 4],
    /// Total table length in bytes including this header.
    pub length: u32,
    /// Table revision number.
    pub revision: u8,
}

/// Parse an ACPI SDT header. Verifies the full-table checksum when `bytes`
/// contains all `header.length` bytes.
#[must_use]
pub fn parse_sdt_header(bytes: &[u8]) -> Option<SdtHeader> {
    if bytes.len() < SDT_HEADER_LEN {
        return None;
    }
    let length = read_u32_le(bytes, 4)?;
    if (length as usize) < SDT_HEADER_LEN {
        return None;
    }
    if bytes.len() >= length as usize && !verify_checksum(&bytes[..length as usize]) {
        return None;
    }
    let signature = [bytes[0], bytes[1], bytes[2], bytes[3]];
    Some(SdtHeader {
        signature,
        length,
        revision: bytes[8],
    })
}

/// Parsed ACPI Root System Description Pointer (`RSDP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsdpInfo {
    /// `0` for ACPI 1.0, `2`+ for ACPI 2.0+.
    pub revision: u8,
    /// 32-bit physical address of `RSDT`.
    pub rsdt_pa: u32,
    /// 64-bit physical address of `XSDT` (present on valid ACPI 2.0+ RSDP).
    pub xsdt_pa: Option<u64>,
}

/// Parse and checksum-validate an ACPI `RSDP` structure.
#[must_use]
pub fn parse_rsdp(bytes: &[u8]) -> Option<RsdpInfo> {
    if bytes.len() < 20 || &bytes[0..8] != b"RSD PTR " {
        return None;
    }
    if !verify_checksum(&bytes[0..20]) {
        return None;
    }
    let revision = bytes[15];
    let rsdt_pa = read_u32_le(bytes, 16)?;
    let xsdt_pa = if revision >= 2 {
        let len = read_u32_le(bytes, 20)? as usize;
        if len < 36 || bytes.len() < len || !verify_checksum(&bytes[..len]) {
            return None;
        }
        let addr = read_u64_le(bytes, 24)?;
        if addr != 0 { Some(addr) } else { None }
    } else {
        None
    };
    Some(RsdpInfo {
        revision,
        rsdt_pa,
        xsdt_pa,
    })
}

/// Iterate physical table addresses stored in a validated `XSDT`.
pub fn xsdt_table_addrs(xsdt: &[u8]) -> impl Iterator<Item = u64> + '_ {
    let valid_end = parse_sdt_header(xsdt)
        .filter(|h| &h.signature == b"XSDT" && xsdt.len() >= h.length as usize)
        .map_or(SDT_HEADER_LEN, |h| h.length as usize);
    let payload = xsdt.get(SDT_HEADER_LEN..valid_end).unwrap_or(&[]);
    let (chunks, _) = payload.as_chunks::<8>();
    chunks.iter().map(|c| u64::from_le_bytes(*c))
}

/// Iterate physical table addresses stored in a validated `RSDT` (widened to `u64`).
pub fn rsdt_table_addrs(rsdt: &[u8]) -> impl Iterator<Item = u64> + '_ {
    let valid_end = parse_sdt_header(rsdt)
        .filter(|h| &h.signature == b"RSDT" && rsdt.len() >= h.length as usize)
        .map_or(SDT_HEADER_LEN, |h| h.length as usize);
    let payload = rsdt.get(SDT_HEADER_LEN..valid_end).unwrap_or(&[]);
    let (chunks, _) = payload.as_chunks::<4>();
    chunks.iter().map(|c| u64::from(u32::from_le_bytes(*c)))
}

/// Read an I/O port from a 12-byte ACPI Generic Address Structure (GAS).
fn read_gas_io_port(bytes: &[u8], off: usize) -> Option<u16> {
    let space_id = *bytes.get(off)?;
    if space_id != GAS_SPACE_SYSTEM_IO {
        return None;
    }
    let addr = read_u64_le(bytes, off + 4)?;
    if addr == 0 {
        return None;
    }
    u16::try_from(addr).ok()
}

/// Relevant fields extracted from the ACPI Fixed Description Table (`FADT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FadtInfo {
    /// I/O port for `PM1a_CNT_BLK`.
    pub pm1a_cnt_port: u16,
    /// Optional I/O port for `PM1b_CNT_BLK`.
    pub pm1b_cnt_port: Option<u16>,
    /// Optional I/O port for the ACPI PM Timer (`PM_TMR_BLK`).
    pub pm_tmr_port: Option<u16>,
    /// `true` when the PM Timer is 32-bit (`TMR_VAL_EXT`), `false` for 24-bit.
    pub pm_tmr_32bit: bool,
    /// Physical address of the `DSDT` table (prefers `X_DSDT`).
    pub dsdt_pa: u64,
    /// I/O port of the ACPI `RESET_REG` when supported and in system I/O
    /// space (HV-19: intercepted so a guest cannot reset the platform).
    pub reset_reg_port: Option<u16>,
}

/// Parse and checksum-validate an ACPI `FADT` (`"FACP"`).
#[must_use]
pub fn parse_fadt(bytes: &[u8]) -> Option<FadtInfo> {
    let hdr = parse_sdt_header(bytes)?;
    if &hdr.signature != b"FACP" || bytes.len() < hdr.length as usize {
        return None;
    }
    let table = &bytes[..hdr.length as usize];

    let pm1a_legacy = read_u32_le(table, fadt::PM1A_CNT_BLK as usize)
        .filter(|&v| v != 0)
        .and_then(|v| u16::try_from(v).ok());
    let pm1a_cnt_port = read_gas_io_port(table, fadt::X_PM1A_CNT_BLK as usize).or(pm1a_legacy)?;

    let pm1b_legacy = read_u32_le(table, fadt::PM1B_CNT_BLK as usize)
        .filter(|&v| v != 0)
        .and_then(|v| u16::try_from(v).ok());
    let pm1b_cnt_port = read_gas_io_port(table, fadt::X_PM1B_CNT_BLK as usize).or(pm1b_legacy);

    let pm_tmr_legacy = read_u32_le(table, fadt::PM_TMR_BLK as usize)
        .filter(|&v| v != 0)
        .and_then(|v| u16::try_from(v).ok());
    let pm_tmr_port = read_gas_io_port(table, fadt::X_PM_TMR_BLK as usize).or(pm_tmr_legacy);

    let flags = read_u32_le(table, fadt::FLAGS as usize).unwrap_or(0);
    let pm_tmr_32bit = flags & fadt::FLAG_TMR_VAL_EXT != 0;
    let reset_reg_port = if flags & fadt::FLAG_RESET_REG_SUP != 0 {
        read_gas_io_port(table, fadt::RESET_REG as usize)
    } else {
        None
    };

    let x_dsdt = read_u64_le(table, fadt::X_DSDT as usize).unwrap_or(0);
    let dsdt_pa = if x_dsdt != 0 {
        x_dsdt
    } else {
        u64::from(read_u32_le(table, fadt::DSDT as usize)?)
    };

    Some(FadtInfo {
        pm1a_cnt_port,
        pm1b_cnt_port,
        pm_tmr_port,
        pm_tmr_32bit,
        dsdt_pa,
        reset_reg_port,
    })
}

/// First PCIe ECAM allocation entry from an ACPI `MCFG` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McfgAllocation {
    /// Base physical address of Enhanced Configuration Access Mechanism MMIO.
    pub base_address: u64,
    /// PCI segment group number (usually `0`).
    pub segment_group: u16,
    /// First PCI bus covered by this ECAM segment.
    pub start_bus: u8,
    /// Last PCI bus covered by this ECAM segment.
    pub end_bus: u8,
}

/// Parse the first PCIe ECAM allocation entry from a validated `MCFG` table.
#[must_use]
pub fn parse_mcfg_first(bytes: &[u8]) -> Option<McfgAllocation> {
    let hdr = parse_sdt_header(bytes)?;
    if &hdr.signature != b"MCFG" || bytes.len() < hdr.length as usize || hdr.length < 60 {
        return None;
    }
    let table = &bytes[..hdr.length as usize];
    Some(McfgAllocation {
        base_address: read_u64_le(table, 44)?,
        segment_group: read_u16_le(table, 52)?,
        start_bus: table[54],
        end_bus: table[55],
    })
}

/// Decode the first element of an AML `Package` representing `\_S3`.
///
/// Looks for `NameOp (0x08)`, optional `RootChar (0x5C)`, `b"_S3_"`,
/// `PackageOp (0x12)`, skips `PkgLength` (1..=4 bytes) and `NumElements`,
/// and decodes `ZeroOp` / `OneOp` / `BytePrefix` / `WordPrefix` / `DWordPrefix`.
#[must_use]
pub fn parse_dsdt_s3_slp_typ(dsdt: &[u8]) -> Option<u8> {
    let hdr = parse_sdt_header(dsdt)?;
    if &hdr.signature != b"DSDT" || dsdt.len() < hdr.length as usize {
        return None;
    }
    let aml = &dsdt[SDT_HEADER_LEN..hdr.length as usize];
    let mut i = 0usize;
    while i + 6 < aml.len() {
        if aml[i] == 0x08 {
            let name_pos = if aml[i + 1] == 0x5C { i + 2 } else { i + 1 };
            if aml.get(name_pos..name_pos + 4) == Some(b"_S3_") {
                let pkg_op = name_pos + 4;
                if aml.get(pkg_op) == Some(&0x12) {
                    let len_lead = *aml.get(pkg_op + 1)?;
                    let pkg_len_bytes = ((len_lead >> 6) as usize) + 1;
                    // Skip PkgLength + NumElements (1 byte).
                    let val_pos = pkg_op + 1 + pkg_len_bytes + 1;
                    let op = *aml.get(val_pos)?;
                    let raw = match op {
                        0x00 => 0u32,                                      // ZeroOp
                        0x01 => 1u32,                                      // OneOp
                        0x0A => u32::from(*aml.get(val_pos + 1)?),         // BytePrefix
                        0x0B => u32::from(read_u16_le(aml, val_pos + 1)?), // WordPrefix
                        0x0C => read_u32_le(aml, val_pos + 1)?,            // DWordPrefix
                        _ => {
                            i += 1;
                            continue;
                        }
                    };
                    return Some((raw & 0x7) as u8);
                }
            }
        }
        i += 1;
    }
    None
}

/// Wrap-safe monotonic millisecond clock driven by the ACPI PM Timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmTimerClock {
    mask: u32,
    last_raw: u32,
    accum_ticks: u64,
}

impl PmTimerClock {
    /// Create a clock seeded with `initial_raw` from `PM_TMR_BLK`.
    #[must_use]
    pub const fn new(initial_raw: u32, is_32bit: bool) -> Self {
        let mask = if is_32bit { u32::MAX } else { 0x00FF_FFFF };
        Self {
            mask,
            last_raw: initial_raw & mask,
            accum_ticks: 0,
        }
    }

    /// Record a new raw timer reading and return elapsed monotonic milliseconds.
    pub fn advance(&mut self, raw: u32) -> u64 {
        let masked = raw & self.mask;
        let delta = masked.wrapping_sub(self.last_raw) & self.mask;
        self.accum_ticks = self.accum_ticks.saturating_add(u64::from(delta));
        self.last_raw = masked;
        ((u128::from(self.accum_ticks) * 1000) / u128::from(PM_TIMER_FREQ_HZ)) as u64
    }
}

/// Read the 32-bit ACPI PM Timer register at I/O port `port`.
///
/// # Safety
/// Ring 0 only; `port` must be the valid `PM_TMR_BLK` I/O port from FADT.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub unsafe fn read_pm_timer(port: u16) -> u32 {
    let val: u32;
    // SAFETY: caller guarantees ring 0 and valid PM timer I/O port.
    unsafe {
        core::arch::asm!(
            "in eax, dx",
            lateout("eax") val,
            in("dx") port,
            options(nomem, nostack, preserves_flags),
        );
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    const QEMU_S3: u8 = 1;
    const QEMU_S5: u8 = 5; // 0b101 shares bit 0 with 0b001

    fn fix_checksum(buf: &mut [u8], csum_off: usize) {
        buf[csum_off] = 0;
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[csum_off] = sum.wrapping_neg();
    }

    fn build_sdt(sig: &[u8; 4], revision: u8, payload: &[u8]) -> Vec<u8> {
        let len = SDT_HEADER_LEN + payload.len();
        let mut buf = vec![0u8; len];
        buf[0..4].copy_from_slice(sig);
        buf[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        buf[8] = revision;
        buf[SDT_HEADER_LEN..].copy_from_slice(payload);
        fix_checksum(&mut buf, 9);
        buf
    }

    #[test]
    fn slp_en_with_exact_s3_and_swap_intercepts() {
        let value = pm1_cnt::encode_sleep(QEMU_S3);
        assert_eq!(
            decide_pm_action(value, QEMU_S3, true),
            PmAction::InterceptSwap
        );
    }

    #[test]
    fn slp_en_without_swap_passes_through() {
        let value = pm1_cnt::encode_sleep(QEMU_S3);
        assert_eq!(
            decide_pm_action(value, QEMU_S3, false),
            PmAction::Passthrough
        );
    }

    #[test]
    fn s5_overlapping_bits_still_passes_through() {
        let value = pm1_cnt::encode_sleep(QEMU_S5);
        assert_eq!(
            decide_pm_action(value, QEMU_S3, true),
            PmAction::Passthrough
        );
    }

    #[test]
    fn non_sleep_writes_pass_through() {
        assert_eq!(
            decide_pm_action(0x0000, QEMU_S3, true),
            PmAction::Passthrough
        );
        assert_eq!(
            decide_pm_action(pm1_cnt::SCI_EN | pm1_cnt::GBL_RLS, QEMU_S3, true),
            PmAction::Passthrough
        );
    }

    #[test]
    fn fadt_and_pm1_constants_match_acpi_spec() {
        assert_eq!(fadt::PM1A_CNT_BLK, 0x0040);
        assert_eq!(fadt::PM1B_CNT_BLK, 0x0044);
        assert_eq!(fadt::PM2_CNT_BLK, 0x0048);
        assert_eq!(fadt::PM_TMR_BLK, 0x004C);
        assert_eq!(fadt::X_PM1A_CNT_BLK, 0x00AC);
        assert_eq!(pm1_cnt::SLP_TYP_MASK, 0x1C00);
        assert_eq!(pm1_cnt::SLP_EN, 0x2000);
        assert_eq!(pm1_cnt::slp_typ(pm1_cnt::encode_sleep(3)), 3);
    }

    #[test]
    fn parse_rsdp_v1_v2_and_bad_checksum() {
        let mut v1 = vec![0u8; 20];
        v1[0..8].copy_from_slice(b"RSD PTR ");
        v1[15] = 0;
        v1[16..20].copy_from_slice(&0x1234_0000u32.to_le_bytes());
        fix_checksum(&mut v1, 8);
        let parsed = parse_rsdp(&v1).unwrap();
        assert_eq!(parsed.rsdt_pa, 0x1234_0000);
        assert_eq!(parsed.xsdt_pa, None);

        let mut v2 = vec![0u8; 36];
        v2[0..8].copy_from_slice(b"RSD PTR ");
        v2[15] = 2;
        v2[16..20].copy_from_slice(&0x1234_0000u32.to_le_bytes());
        v2[20..24].copy_from_slice(&36u32.to_le_bytes());
        v2[24..32].copy_from_slice(&0x0000_0000_0F00_0000u64.to_le_bytes());
        fix_checksum(&mut v2[..20], 8);
        fix_checksum(&mut v2, 32);
        let parsed_v2 = parse_rsdp(&v2).unwrap();
        assert_eq!(parsed_v2.xsdt_pa, Some(0x0F00_0000));

        v2[25] ^= 0xFF;
        assert_eq!(parse_rsdp(&v2), None);
    }

    #[test]
    fn xsdt_and_rsdt_iterators_yield_addresses() {
        let mut xsdt_payload = Vec::new();
        xsdt_payload.extend_from_slice(&0xAAA0_0000u64.to_le_bytes());
        xsdt_payload.extend_from_slice(&0xBBB0_0000u64.to_le_bytes());
        let xsdt = build_sdt(b"XSDT", 1, &xsdt_payload);
        let addrs: Vec<u64> = xsdt_table_addrs(&xsdt).collect();
        assert_eq!(addrs, vec![0xAAA0_0000, 0xBBB0_0000]);

        let mut rsdt_payload = Vec::new();
        rsdt_payload.extend_from_slice(&0x1110_0000u32.to_le_bytes());
        rsdt_payload.extend_from_slice(&0x2220_0000u32.to_le_bytes());
        let rsdt = build_sdt(b"RSDT", 1, &rsdt_payload);
        let raddrs: Vec<u64> = rsdt_table_addrs(&rsdt).collect();
        assert_eq!(raddrs, vec![0x1110_0000, 0x2220_0000]);
    }

    #[test]
    fn parse_fadt_legacy_and_gas_and_timer_width() {
        let mut payload = vec![0u8; 244 - SDT_HEADER_LEN];
        let base = SDT_HEADER_LEN;
        payload[fadt::DSDT as usize - base..fadt::DSDT as usize - base + 4]
            .copy_from_slice(&0x0010_0000u32.to_le_bytes());
        payload[fadt::PM1A_CNT_BLK as usize - base..fadt::PM1A_CNT_BLK as usize - base + 4]
            .copy_from_slice(&0x0604u32.to_le_bytes());
        payload[fadt::PM_TMR_BLK as usize - base..fadt::PM_TMR_BLK as usize - base + 4]
            .copy_from_slice(&0x0608u32.to_le_bytes());
        payload[fadt::FLAGS as usize - base..fadt::FLAGS as usize - base + 4]
            .copy_from_slice(&fadt::FLAG_TMR_VAL_EXT.to_le_bytes());
        payload[fadt::X_DSDT as usize - base..fadt::X_DSDT as usize - base + 8]
            .copy_from_slice(&0x0E00_0000u64.to_le_bytes());
        // Override PM1a via GAS (System I/O = 1, addr = 0x1804).
        let xpm = fadt::X_PM1A_CNT_BLK as usize - base;
        payload[xpm] = GAS_SPACE_SYSTEM_IO;
        payload[xpm + 4..xpm + 12].copy_from_slice(&0x1804u64.to_le_bytes());

        let fadt = build_sdt(b"FACP", 6, &payload);
        let info = parse_fadt(&fadt).unwrap();
        assert_eq!(info.pm1a_cnt_port, 0x1804);
        assert_eq!(info.pm1b_cnt_port, None);
        assert_eq!(info.pm_tmr_port, Some(0x0608));
        assert!(info.pm_tmr_32bit);
        assert_eq!(info.dsdt_pa, 0x0E00_0000);
        assert_eq!(info.reset_reg_port, None, "RESET_REG_SUP clear");

        // HV-19: RESET_REG in system I/O space with RESET_REG_SUP set.
        let flags = fadt::FLAG_TMR_VAL_EXT | fadt::FLAG_RESET_REG_SUP;
        payload[fadt::FLAGS as usize - base..fadt::FLAGS as usize - base + 4]
            .copy_from_slice(&flags.to_le_bytes());
        let rr = fadt::RESET_REG as usize - base;
        payload[rr] = GAS_SPACE_SYSTEM_IO;
        payload[rr + 4..rr + 12].copy_from_slice(&0x0CF9u64.to_le_bytes());
        let fadt2 = build_sdt(b"FACP", 6, &payload);
        assert_eq!(parse_fadt(&fadt2).unwrap().reset_reg_port, Some(0x0CF9));
    }

    #[test]
    fn parse_mcfg_first_entry() {
        let mut payload = vec![0u8; 24]; // 8 reserved + 16 entry
        payload[8..16].copy_from_slice(&0xB000_0000u64.to_le_bytes());
        payload[16..18].copy_from_slice(&0u16.to_le_bytes());
        payload[18] = 0;
        payload[19] = 255;
        let mcfg = build_sdt(b"MCFG", 1, &payload);
        let alloc = parse_mcfg_first(&mcfg).unwrap();
        assert_eq!(alloc.base_address, 0xB000_0000);
        assert_eq!(alloc.segment_group, 0);
        assert_eq!(alloc.start_bus, 0);
        assert_eq!(alloc.end_bus, 255);
    }

    #[test]
    fn parse_dsdt_s3_slp_typ_handles_common_aml_encodings() {
        // Name(\_S3_, Package(4) { OneOp, OneOp, ZeroOp, ZeroOp })
        let dsdt_one = build_sdt(
            b"DSDT",
            2,
            &[0x08, 0x5C, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x01],
        );
        assert_eq!(parse_dsdt_s3_slp_typ(&dsdt_one), Some(1));

        // Name(_S3_, Package(4) { BytePrefix(5), ... })
        let dsdt_byte = build_sdt(
            b"DSDT",
            2,
            &[0x08, b'_', b'S', b'3', b'_', 0x12, 0x07, 0x04, 0x0A, 0x05],
        );
        assert_eq!(parse_dsdt_s3_slp_typ(&dsdt_byte), Some(5));

        // Name(_S3_, Package(4) { ZeroOp, ... })
        let dsdt_zero = build_sdt(
            b"DSDT",
            2,
            &[0x08, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x00],
        );
        assert_eq!(parse_dsdt_s3_slp_typ(&dsdt_zero), Some(0));

        // Name(_S3_, Package(4) { WordPrefix(3), ... })
        let dsdt_word = build_sdt(
            b"DSDT",
            2,
            &[
                0x08, b'_', b'S', b'3', b'_', 0x12, 0x08, 0x04, 0x0B, 0x03, 0x00,
            ],
        );
        assert_eq!(parse_dsdt_s3_slp_typ(&dsdt_word), Some(3));

        // Earlier false-positive _S3_ with non-integer opcode is skipped cleanly.
        let dsdt_skip = build_sdt(
            b"DSDT",
            2,
            &[
                0x08, b'_', b'S', b'3', b'_', 0x12, 0x04, 0x01, 0xFF, // invalid opcode
                0x08, 0x5C, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x0A, 0x05,
            ],
        );
        assert_eq!(parse_dsdt_s3_slp_typ(&dsdt_skip), Some(5));
    }

    #[test]
    fn pm_timer_clock_handles_24bit_wraparound() {
        let start = 0x00FF_0000;
        let mut clock = PmTimerClock::new(start, false);
        // Advance across the 24-bit wrap by exactly PM_TIMER_FREQ_HZ ticks (1 second).
        let wrapped = start.wrapping_add(PM_TIMER_FREQ_HZ as u32) & 0x00FF_FFFF;
        let ms = clock.advance(wrapped);
        assert_eq!(ms, 1000);
    }
}
