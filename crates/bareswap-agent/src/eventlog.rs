// SPDX-License-Identifier: MIT OR Apache-2.0

//! Durable, rotating JSONL event log for boot confirmation, swap attempts,
//! pre-swap safety blocks, and watchdog rollbacks (`docs/safety-and-logging.md`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Rotate `swap-events.jsonl` once it reaches 5 MiB.
pub const MAX_EVENT_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Category of an agent/hypervisor lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapEventKind {
    /// Guest agent confirmed a healthy OS boot and reset Boot Guard.
    BootConfirmed,
    /// User or hotkey initiated a hot-swap.
    SwapRequested,
    /// Pre-swap safety audit blocked a swap before touching hardware.
    PreSwapBlocked,
    /// Swap completed and the target slot resumed cleanly.
    SwapCompleted,
    /// Hypervisor watchdog rolled back to the previous slot.
    WatchdogRollback,
    /// Hypervisor ring log tail was pulled via `HYPERCALL_READ_LOG`.
    HvLogPulled,
    /// Dry-run install/uninstall plan generated or executed.
    InstallAction,
}

/// One structured JSONL record persisted in `swap-events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapEvent {
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Event category.
    pub kind: SwapEventKind,
    /// Originating slot id (`0` if N/A).
    pub slot_from: u32,
    /// Target slot id (`0` if N/A).
    pub slot_to: u32,
    /// Short human-readable summary.
    pub summary: String,
    /// Optional structured/raw detail (e.g. blocker codes or HV log tail).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// File-backed rotating JSONL swap event logger.
#[derive(Debug, Clone)]
pub struct SwapEventLog {
    path: PathBuf,
    max_bytes: u64,
}

impl SwapEventLog {
    /// Open/create a log at `path` with the default 5 MiB rotation limit.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_EVENT_LOG_BYTES,
        }
    }

    /// Override the rotation threshold (useful in unit tests).
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Path to the active JSONL file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one [`SwapEvent`] as a single JSON line, rotating to `.1` if
    /// the file exceeds `max_bytes`.
    pub fn append(&self, event: &SwapEvent) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::metadata(&self.path)
            && meta.len() >= self.max_bytes
        {
            let rotated = self.path.with_extension("jsonl.1");
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&self.path, &rotated);
        }
        let line = serde_json::to_string(event)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.flush()
    }

    /// Read up to the newest `limit` valid events from the active log file.
    pub fn read_recent(&self, limit: usize) -> std::io::Result<Vec<SwapEvent>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        let mut events: Vec<SwapEvent> = raw
            .lines()
            .filter_map(|line| serde_json::from_str::<SwapEvent>(line).ok())
            .collect();
        if events.len() > limit {
            events.drain(0..events.len() - limit);
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_read_recent_and_rotates_cleanly() {
        let dir = std::env::temp_dir().join("bareswap_eventlog_test");
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("swap-events.jsonl");
        let log = SwapEventLog::new(&log_path).with_max_bytes(220);

        for i in 0..4u32 {
            log.append(&SwapEvent {
                timestamp_ms: 1_700_000_000_000 + u64::from(i),
                kind: SwapEventKind::SwapRequested,
                slot_from: 1,
                slot_to: 2,
                summary: format!("swap attempt #{i}"),
                details: None,
            })
            .unwrap();
        }

        let recent = log.read_recent(10).unwrap();
        assert!(!recent.is_empty());
        assert!(recent.last().unwrap().summary.contains("#3"));
        assert!(log_path.with_extension("jsonl.1").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
