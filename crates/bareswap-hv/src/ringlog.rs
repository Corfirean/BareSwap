// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixed-size `no_std` hypervisor log ring buffer.
//!
//! Used alongside COM1 serial logging so post-`ExitBootServices` events can be
//! captured in RAM and exported to the guest tray agent on hardware without a
//! physical RS-232 cable (see `docs/roadmap.md`, Stage 3/4).

use core::fmt;

/// Default ring buffer capacity (4 KiB — fits inside one physical page).
pub const DEFAULT_RING_CAPACITY: usize = 4096;

/// Overwriting circular byte log buffer with zero heap allocations.
pub struct RingLog<const N: usize = DEFAULT_RING_CAPACITY> {
    buf: [u8; N],
    /// Monotonic count of all bytes ever written (used to derive head/tail).
    total_written: u64,
}

impl<const N: usize> RingLog<N> {
    /// Create an empty ring log.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            total_written: 0,
        }
    }

    /// Capacity in bytes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Total bytes written since boot (including overwritten bytes).
    #[must_use]
    pub const fn total_written(&self) -> u64 {
        self.total_written
    }

    /// Number of oldest bytes overwritten because the buffer wrapped.
    #[must_use]
    pub const fn dropped_bytes(&self) -> u64 {
        self.total_written.saturating_sub(N as u64)
    }

    /// Number of valid bytes currently retained (`<= N`).
    #[must_use]
    pub const fn len(&self) -> usize {
        if self.total_written < N as u64 {
            self.total_written as usize
        } else {
            N
        }
    }

    /// Whether no bytes have been written yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_written == 0
    }

    /// Append raw bytes, overwriting the oldest bytes when full.
    pub fn push_bytes(&mut self, data: &[u8]) {
        if N == 0 || data.is_empty() {
            return;
        }
        // If `data` itself is larger than `N`, only the tail `N` bytes survive.
        let tail = if data.len() > N {
            &data[data.len() - N..]
        } else {
            data
        };
        let start = ((self.total_written + (data.len() - tail.len()) as u64) % N as u64) as usize;
        let first = (N - start).min(tail.len());
        self.buf[start..start + first].copy_from_slice(&tail[..first]);
        let rem = tail.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&tail[first..]);
        }
        self.total_written = self.total_written.saturating_add(data.len() as u64);
    }

    /// Copy the retained log contents in chronological order into `out`.
    ///
    /// If `out` is smaller than [`Self::len`], copies the most recent
    /// `out.len()` bytes. Returns the number of bytes copied.
    pub fn copy_out(&self, out: &mut [u8]) -> usize {
        let avail = self.len();
        let to_copy = avail.min(out.len());
        if to_copy == 0 || N == 0 {
            return 0;
        }
        let end = (self.total_written % N as u64) as usize;
        let start = (end + N - to_copy) % N;
        let first = (N - start).min(to_copy);
        out[..first].copy_from_slice(&self.buf[start..start + first]);
        let rem = to_copy - first;
        if rem > 0 {
            out[first..to_copy].copy_from_slice(&self.buf[..rem]);
        }
        to_copy
    }

    /// Reset the ring buffer to empty.
    pub fn clear(&mut self) {
        self.total_written = 0;
    }
}

impl<const N: usize> Default for RingLog<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Write for RingLog<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write as _;

    #[test]
    fn linear_write_and_copy_out() {
        let mut log = RingLog::<16>::new();
        assert!(log.is_empty());
        write!(log, "hello").unwrap();
        assert_eq!(log.len(), 5);
        assert_eq!(log.dropped_bytes(), 0);

        let mut out = [0u8; 16];
        let n = log.copy_out(&mut out);
        assert_eq!(&out[..n], b"hello");
    }

    #[test]
    fn wraparound_keeps_newest_bytes_in_order() {
        let mut log = RingLog::<8>::new();
        log.push_bytes(b"123456");
        log.push_bytes(b"abcdef");
        assert_eq!(log.len(), 8);
        assert_eq!(log.total_written(), 12);
        assert_eq!(log.dropped_bytes(), 4);

        let mut out = [0u8; 8];
        let n = log.copy_out(&mut out);
        assert_eq!(n, 8);
        assert_eq!(&out[..n], b"56abcdef");

        // Smaller destination receives the newest suffix.
        let mut tail = [0u8; 4];
        let m = log.copy_out(&mut tail);
        assert_eq!(&tail[..m], b"cdef");
    }

    #[test]
    fn oversized_single_write_keeps_tail() {
        let mut log = RingLog::<4>::new();
        log.push_bytes(b"abcdefghij");
        assert_eq!(log.len(), 4);
        assert_eq!(log.total_written(), 10);
        assert_eq!(log.dropped_bytes(), 6);

        let mut out = [0u8; 4];
        let n = log.copy_out(&mut out);
        assert_eq!(&out[..n], b"ghij");
    }
}
