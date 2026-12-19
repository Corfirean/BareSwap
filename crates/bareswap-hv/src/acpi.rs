// SPDX-License-Identifier: MIT OR Apache-2.0

//! ACPI power-button / S3 interception.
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
//! Stage 1: constants + the intercept decision function (pure, tested).
//! Stage 2/4: real ACPI table parsing (RSDP -> XSDT -> FADT -> DSDT `\_S3`)
//! and the intercept wiring.

/// FADT offsets (ACPI 6.x, §5.2.9) read in stage 4.
pub mod fadt {
    /// Offset of `PM1a_CNT_BLK` (32-bit I/O port address).
    pub const PM1A_CNT_BLK: u64 = 0x0040;
    /// Offset of `PM1b_CNT_BLK` (32-bit I/O port address).
    pub const PM1B_CNT_BLK: u64 = 0x0044;
    /// Offset of `PM2_CNT_BLK` (32-bit I/O port address).
    pub const PM2_CNT_BLK: u64 = 0x0048;
    /// Offset of `PM_TMR_BLK` (32-bit I/O port address).
    pub const PM_TMR_BLK: u64 = 0x004C;
    /// Offset of `X_PM1a_CNT_BLK` (12-byte Generic Address Structure, ACPI 2.0+).
    pub const X_PM1A_CNT_BLK: u64 = 0x00AC;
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
/// `value` — the 16-bit value the OS wrote to `PM1a_CNT_BLK`.
/// `s3_slp_typ` — the exact 3-bit `SLP_TYP` value parsed from the DSDT `\_S3`
/// package (platform-specific; e.g. 1 on QEMU, often 3 or 5 on real BIOSes).
/// `swap_pending` — whether the agent set the swap request before sleeping.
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

// TODO(stage-4): parse RSDP/XSDT/FADT/DSDT to locate `PM1a_CNT_BLK` and the
// platform's exact `\_S3` `SLP_TYP`, then wire the IOIO intercept.

#[cfg(test)]
mod tests {
    use super::*;

    const QEMU_S3: u8 = 1;
    const QEMU_S5: u8 = 5; // 0b101 shares bit 0 with 0b001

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
        // S5 (0b101) shares bit 0 with S3 (0b001): exact equality must reject it.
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
}
