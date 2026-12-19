// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wake watchdog state machine.
//!
//! After a swap handoff, the target OS agent must send heartbeats with a
//! strictly advancing sequence number. If no fresh heartbeat arrives within
//! `timeout_ms`, the hypervisor must roll back to the previous OS (or reboot
//! into the plain UEFI menu as a last resort).
//!
//! Pure logic with an injected clock so it is fully testable on the host.
//! The hypervisor glue (reading TSC/ACPI timer) calls `tick` with real
//! milliseconds.

/// Errors returned when arming the watchdog with invalid parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogError {
    /// Either the target slot or the rollback slot was `0` (reserved).
    InvalidSlot,
    /// Target slot and rollback slot were identical.
    SameRollbackSlot,
    /// Configured timeout was `0` ms.
    ZeroTimeout,
}

/// What the watchdog decided on a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogEvent {
    /// Nothing to report.
    None,
    /// The armed deadline passed: roll back to `rollback_to`.
    Expired {
        /// Slot that failed to come back.
        failed_slot: u32,
        /// Slot to roll back to.
        rollback_to: u32,
    },
}

/// Watchdog states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogState {
    /// No swap pending; nothing to watch.
    Disarmed,
    /// Waiting for the target OS to boot and send its first heartbeat.
    AwaitingBoot {
        /// Slot being watched.
        slot: u32,
        /// Monotonic ms at which the deadline hits.
        deadline_ms: u64,
        /// Slot to return to if the deadline hits.
        rollback_to: u32,
    },
    /// Target OS is up; watching for advancing heartbeats.
    Watching {
        /// Slot being watched.
        slot: u32,
        /// Last heartbeat sequence number seen.
        last_seq: u32,
        /// Monotonic ms at which the deadline hits.
        deadline_ms: u64,
        /// Slot to return to if the deadline hits.
        rollback_to: u32,
    },
}

/// Default wake timeout: 30 seconds (spec: "no agent response for N sec").
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Watchdog state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watchdog {
    state: WatchdogState,
    timeout_ms: u64,
}

impl Watchdog {
    /// Create a disarmed watchdog with the given timeout.
    #[must_use]
    pub const fn new(timeout_ms: u64) -> Self {
        Self {
            state: WatchdogState::Disarmed,
            timeout_ms,
        }
    }

    /// Arm the watchdog for a swap handoff.
    ///
    /// # Errors
    /// Returns [`WatchdogError`] if `slot` or `rollback_to` is `0`, if they
    /// are equal, or if `timeout_ms` is `0`.
    pub fn arm(&mut self, slot: u32, rollback_to: u32, now_ms: u64) -> Result<(), WatchdogError> {
        if slot == 0 || rollback_to == 0 {
            return Err(WatchdogError::InvalidSlot);
        }
        if slot == rollback_to {
            return Err(WatchdogError::SameRollbackSlot);
        }
        if self.timeout_ms == 0 {
            return Err(WatchdogError::ZeroTimeout);
        }
        self.state = WatchdogState::AwaitingBoot {
            slot,
            deadline_ms: now_ms.saturating_add(self.timeout_ms),
            rollback_to,
        };
        Ok(())
    }

    /// Disarm (swap completed normally, or rollback in progress).
    pub fn disarm(&mut self) {
        self.state = WatchdogState::Disarmed;
    }

    /// Current state (for logging / agent status).
    #[must_use]
    pub const fn state(&self) -> &WatchdogState {
        &self.state
    }

    /// Report a heartbeat from `slot`.
    ///
    /// Returns `false` (without extending the deadline) if the watchdog is
    /// disarmed, the slot does not match, the deadline has already passed, or
    /// `seq` did not advance monotonically past `last_seq` (handling `u32`
    /// wraparound).
    pub fn heartbeat(&mut self, slot: u32, seq: u32, now_ms: u64) -> bool {
        match self.state {
            WatchdogState::AwaitingBoot {
                slot: s,
                deadline_ms,
                rollback_to,
            } => {
                if slot != s || now_ms >= deadline_ms {
                    return false;
                }
                self.state = WatchdogState::Watching {
                    slot,
                    last_seq: seq,
                    deadline_ms: now_ms.saturating_add(self.timeout_ms),
                    rollback_to,
                };
                true
            }
            WatchdogState::Watching {
                slot: s,
                last_seq,
                deadline_ms,
                rollback_to,
            } => {
                if slot != s || now_ms >= deadline_ms {
                    return false;
                }
                let delta = seq.wrapping_sub(last_seq);
                if delta == 0 || delta >= 0x8000_0000 {
                    return false;
                }
                self.state = WatchdogState::Watching {
                    slot,
                    last_seq: seq,
                    deadline_ms: now_ms.saturating_add(self.timeout_ms),
                    rollback_to,
                };
                true
            }
            WatchdogState::Disarmed => false,
        }
    }

    /// Advance time. Call periodically from the hypervisor main loop.
    pub fn tick(&mut self, now_ms: u64) -> WatchdogEvent {
        let (slot, deadline_ms, rollback_to) = match self.state {
            WatchdogState::Disarmed => return WatchdogEvent::None,
            WatchdogState::AwaitingBoot {
                slot,
                deadline_ms,
                rollback_to,
            } => (slot, deadline_ms, rollback_to),
            WatchdogState::Watching {
                slot,
                deadline_ms,
                rollback_to,
                ..
            } => (slot, deadline_ms, rollback_to),
        };
        if now_ms >= deadline_ms {
            self.state = WatchdogState::Disarmed;
            return WatchdogEvent::Expired {
                failed_slot: slot,
                rollback_to,
            };
        }
        WatchdogEvent::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disarmed_watchdog_is_silent() {
        let mut wd = Watchdog::new(100);
        assert_eq!(wd.tick(999_999), WatchdogEvent::None);
        assert!(!wd.heartbeat(1, 1, 0));
    }

    #[test]
    fn arm_validates_arguments() {
        let mut wd = Watchdog::new(100);
        assert_eq!(wd.arm(0, 1, 0), Err(WatchdogError::InvalidSlot));
        assert_eq!(wd.arm(1, 0, 0), Err(WatchdogError::InvalidSlot));
        assert_eq!(wd.arm(1, 1, 0), Err(WatchdogError::SameRollbackSlot));

        let mut zero_wd = Watchdog::new(0);
        assert_eq!(zero_wd.arm(2, 1, 0), Err(WatchdogError::ZeroTimeout));
    }

    #[test]
    fn armed_watchdog_expires_without_heartbeat() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 1000).unwrap();
        assert_eq!(wd.tick(1099), WatchdogEvent::None);
        assert_eq!(
            wd.tick(1100),
            WatchdogEvent::Expired {
                failed_slot: 2,
                rollback_to: 1
            }
        );
        // After expiry it is disarmed.
        assert_eq!(wd.tick(5000), WatchdogEvent::None);
    }

    #[test]
    fn first_heartbeat_moves_to_watching() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        assert!(wd.heartbeat(2, 1, 10));
        assert!(matches!(
            wd.state(),
            WatchdogState::Watching {
                slot: 2,
                last_seq: 1,
                ..
            }
        ));
    }

    #[test]
    fn heartbeats_keep_watchdog_alive() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        assert!(wd.heartbeat(2, 1, 10));
        for t in (20..=90).step_by(10) {
            assert!(wd.heartbeat(2, t as u32, t as u64));
            assert_eq!(wd.tick(t as u64), WatchdogEvent::None);
        }
        // Last heartbeat was at t=90, so the deadline is 190.
        assert_eq!(wd.tick(189), WatchdogEvent::None);
        assert_eq!(
            wd.tick(190),
            WatchdogEvent::Expired {
                failed_slot: 2,
                rollback_to: 1
            }
        );
    }

    #[test]
    fn stale_or_replayed_seq_is_rejected() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        assert!(wd.heartbeat(2, 5, 10)); // deadline -> 110
        // Frozen seq from hung agent must NOT extend the deadline.
        assert!(!wd.heartbeat(2, 5, 50));
        assert!(!wd.heartbeat(2, 4, 60));
        assert_eq!(
            wd.tick(110),
            WatchdogEvent::Expired {
                failed_slot: 2,
                rollback_to: 1
            }
        );
    }

    #[test]
    fn seq_wraparound_is_accepted() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        assert!(wd.heartbeat(2, u32::MAX, 10));
        assert!(wd.heartbeat(2, 0, 20));
        assert_eq!(wd.tick(119), WatchdogEvent::None);
        assert_eq!(
            wd.tick(120),
            WatchdogEvent::Expired {
                failed_slot: 2,
                rollback_to: 1
            }
        );
    }

    #[test]
    fn late_heartbeat_at_deadline_is_rejected() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        assert!(!wd.heartbeat(2, 1, 100));
        assert_eq!(
            wd.tick(100),
            WatchdogEvent::Expired {
                failed_slot: 2,
                rollback_to: 1
            }
        );
    }

    #[test]
    fn heartbeat_from_wrong_slot_is_ignored() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        assert!(!wd.heartbeat(3, 1, 10));
        assert_eq!(
            wd.tick(100),
            WatchdogEvent::Expired {
                failed_slot: 2,
                rollback_to: 1
            }
        );
    }

    #[test]
    fn disarm_cancels_watchdog() {
        let mut wd = Watchdog::new(100);
        wd.arm(2, 1, 0).unwrap();
        wd.disarm();
        assert_eq!(wd.tick(999_999), WatchdogEvent::None);
        assert!(matches!(wd.state(), WatchdogState::Disarmed));
    }

    #[test]
    fn default_timeout_matches_spec() {
        assert_eq!(DEFAULT_TIMEOUT_MS, 30_000);
    }
}
