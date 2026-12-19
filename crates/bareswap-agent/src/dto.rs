// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serde DTOs shared between the OS agent and the tray UI (`bareswap-app`).
//!
//! Keeping these types in `bareswap-agent` preserves the zero-dependency rule
//! on `bareswap-protocol` while avoiding duplicate definitions in UI crates.

use serde::{Deserialize, Serialize};

use crate::store::{ConflictReport, ProfileConfig};

/// Status snapshot presented to the tray popover UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    /// Per-OS cards.
    pub oses: Vec<OsStatus>,
    /// `true` = hypervisor active (green dot), `false` = fallback mode
    /// (yellow dot, only BootNext reboot available).
    pub hv_ready: bool,
    /// Windows Fast Startup (`HiberbootEnabled`) state, if applicable/known.
    /// When `Some(true)`, the UI warns about shared-partition corruption risk.
    pub fast_startup_enabled: Option<bool>,
}

/// One OS card in the popover (spec §4: name, status, RAM/GPU bar only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsStatus {
    /// Slot id.
    pub id: u32,
    /// Display name.
    pub name: String,
    /// `"active"` | `"sleeping in RAM"` | `"cold"`.
    pub state: String,
    /// Allocated RAM in GiB.
    pub ram_gib: u64,
    /// Bound GPU PCIe address, if any.
    pub gpu: Option<String>,
}

/// Validated profile configuration paired with its current [`ConflictReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    /// Current OS slot profiles.
    pub config: ProfileConfig,
    /// Shared-partition and shared-GPU conflict report.
    pub conflicts: ConflictReport,
}

/// Exportable JSON diagnostics report for troubleshooting and bug reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    /// Agent crate version.
    pub agent_version: String,
    /// Protocol version expected by the agent.
    pub protocol_version: u32,
    /// Current runtime status (including Fast Startup check).
    pub status: AgentStatus,
    /// Active profile configuration.
    pub config: ProfileConfig,
    /// Detected resource conflicts across slots.
    pub conflicts: ConflictReport,
}

impl DiagnosticsBundle {
    /// Serialize the diagnostics bundle as pretty JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}
