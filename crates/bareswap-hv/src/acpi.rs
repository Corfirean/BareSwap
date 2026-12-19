// SPDX-License-Identifier: MIT OR Apache-2.0

//! ACPI power-button / S3 interception.
//!
//! How the switch works (spec §2):
//!
//! 1. The agent writes a swap request into the shared page, then calls the
//!    OS sleep path (S3).
//! 2. The OS writes `SLP_EN` to `PM1a_CNT_BLK`.
//! 3. The hypervisor has intercepted that write (via the ACPI PM timer
//!    region mapping or a PM1a event intercept): instead of cutting power
//!    it freezes the current context and hands off to the target slot.
//!
//! Stage 1: constants + the intercept decision function (pure, tested).
//! Stage 2/4: real ACPI table parsing (RSDP -> XSDT -> FADT -> PM registers)
//! and the intercept wiring.

/// FADT offsets (ACPI 6.x, §5.2.9) we read in stage 4.
pub mod fadt {
    /// Offset of the PM1a_CNT_BLK block handle/address.
    pub const PM1A_CNT_BLK: u64 = 0x0040;
    /// Offset of PM1 timer block (legacy).
    pub const PM1_TMR: u64 = 0x0048;
}

/// PM1 control block bit layout (ACPI spec §7.2.4).
pub mod pm1_cnt {
    /// Power button override.
    pub const PWR_BUTTON: u16 = 1 << 0;
    /// Sleep button.
    pub const SLEEP_BUTTON: u16 = 1 << 1;
    /// Real-time clock alarm enable.
    pub const RTC_EN: u16 = 1 << 2;
    /// SLP_TYPE bit 0 (S3 sleep).
    pub const SLP_TYPE_S3: u16 = 1 << 8;
    /// SLP_TYPE bit 1 (S4/S5).
    pub const SLP_TYPE_S4: u16 = 1 << 10;
    /// SLP_EN: writing 1 with SLP_TYPE set triggers sleep.
    pub const SLP_EN: u16 = 1 << 15;
}

/// What the hypervisor should do when it sees a PM1 write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmAction {
    /// Pass the write through to hardware: real sleep/shutdown.
    Passthrough,
    /// A swap was requested: freeze the current OS and hand off.
    InterceptSwap,
    /// Ignore (button spam, etc.).
    Ignore,
}

/// Decide the action for a PM1a control write.
///
/// `value` — the 16-bit value the OS wrote to `PM1a_CNT_BLK`.
/// `swap_pending` — whether the agent set the swap request before sleeping.
///
/// Rule (spec §2): `SLP_EN` + `SLP_TYPE(S3)` + swap pending -> intercept;
/// otherwise passthrough so real sleep/shutdown still works.
#[must_use]
pub const fn decide_pm_action(value: u16, swap_pending: bool) -> PmAction {
    let sleep_en = value & pm1_cnt::SLP_EN != 0;
    let s3 = value & pm1_cnt::SLP_TYPE_S3 != 0;
    if sleep_en && s3 && swap_pending {
        PmAction::InterceptSwap
    } else if sleep_en {
        PmAction::Passthrough
    } else {
        PmAction::Ignore
    }
}

// TODO(stage-4): parse RSDP/XSDT/FADT to locate PM1a_CNT_BLK in RAM and
// map it into the hypervisor with the intercept enabled.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slp_en_with_swap_intercepts() {
        let value = pm1_cnt::SLP_TYPE_S3 | pm1_cnt::SLP_EN;
        assert_eq!(decide_pm_action(value, true), PmAction::InterceptSwap);
    }

    #[test]
    fn slp_en_without_swap_passes_through() {
        let value = pm1_cnt::SLP_TYPE_S3 | pm1_cnt::SLP_EN;
        assert_eq!(decide_pm_action(value, false), PmAction::Passthrough);
    }

    #[test]
    fn s4_goes_through_even_with_swap() {
        // S4/S5 is hibernate/shutdown: never intercept.
        let value = pm1_cnt::SLP_TYPE_S4 | pm1_cnt::SLP_EN;
        assert_eq!(decide_pm_action(value, true), PmAction::Passthrough);
    }

    #[test]
    fn plain_writes_are_ignored() {
        assert_eq!(decide_pm_action(0x0000, true), PmAction::Ignore);
        assert_eq!(
            decide_pm_action(pm1_cnt::SLEEP_BUTTON, true),
            PmAction::Ignore
        );
    }
}
