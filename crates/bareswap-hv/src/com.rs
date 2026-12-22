// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial (16550 UART) console for the hypervisor.
//!
//! Stage 1 requirement: early boot output on COM1 so the QEMU prototype can
//! be observed on the serial console. This is a classic polled 16550 driver:
//! init (interrupts disabled, 115200 8N1, FIFO enabled), TX-holding-register
//! wait, byte/string output.
//!
//! Port I/O goes through inline `in`/`out` instructions on `x86_64`. Constructing
//! a [`Uart`] is `unsafe` because holding one grants access to those I/O ports
//! via `core::fmt::Write`.

use core::fmt;

/// Standard 16550 COM1 base (ISA).
pub const COM1: u16 = 0x3F8;
/// Standard 16550 COM2 base (ISA).
pub const COM2: u16 = 0x2F8;

/// 16550 register offsets from the base.
mod reg {
    /// Receive buffer (read) / transmit holding (write) / divisor low (DLAB=1).
    pub const DATA: u16 = 0;
    /// Interrupt enable (DLAB=0) / divisor high (DLAB=1).
    pub const IER: u16 = 1;
    /// Interrupt identification (read) / FIFO control (write).
    pub const IIR_FCR: u16 = 2;
    /// Line control.
    pub const LCR: u16 = 3;
    /// Modem control.
    pub const MCR: u16 = 4;
    /// Line status (read).
    pub const LSR: u16 = 5;
    /// Scratch register.
    #[allow(dead_code)] // reserved for stage-2 UART probing
    pub const SCR: u16 = 7;
}

/// LSR bit: transmit holding register empty.
const LSR_THRE: u8 = 1 << 5;
/// LSR bit: transmitter empty.
const LSR_TEMT: u8 = 1 << 6;

/// FCR bits: enable FIFO + clear RX/TX + 14-byte trigger level.
const FCR_ENABLE: u8 = 0x01;
const FCR_CLEAR_RX: u8 = 0x02;
const FCR_CLEAR_TX: u8 = 0x04;
const FCR_TRIGGER_14: u8 = 0xC0;

/// LCR bit: divisor latch access bit (DLAB).
const LCR_DLAB: u8 = 0x80;

/// MCR bits: DTR and RTS asserted (OUT2 left 0 to keep IRQ4 gated off).
const MCR_DTR_RTS: u8 = 0x03;

/// Baud rate divisor for 115200 baud at the standard 1.8432 MHz clock:
/// 1843200 / (16 * 115200) = 1.
const BAUD_DIVISOR: (u8, u8) = (0x01, 0x00);

/// A polled 16550 serial port.
///
/// # Safety invariant
/// A `Uart` instance may only exist when running in ring 0 with exclusive,
/// valid ownership of the 16550 I/O port range `base..=base + 7`.
pub struct Uart {
    base: u16,
}

impl Uart {
    /// Bind to a 16550 port base address (e.g. [`COM1`]).
    ///
    /// # Safety
    /// Caller guarantees ring-0 execution and exclusive, valid access to the
    /// 16550 I/O ports `base..=base + 7`.
    #[must_use]
    pub const unsafe fn new(base: u16) -> Self {
        Self { base }
    }

    /// Initialize the port: interrupts off, 115200 8N1, FIFO on (14-byte
    /// trigger), DTR+RTS asserted (OUT2 off so polled TX does not fire IRQ4).
    pub fn init(&self) {
        // SAFETY: `Uart::new` guarantees ring-0 and valid 16550 port ownership.
        unsafe {
            // Disable all UART interrupts first.
            outb(self.base + reg::IER, 0x00);
            // Put the UART in DLAB mode to program the baud divisor.
            outb(self.base + reg::LCR, LCR_DLAB);
            outb(self.base + reg::DATA, BAUD_DIVISOR.0);
            outb(self.base + reg::IER, BAUD_DIVISOR.1);
            // Leave DLAB mode: 8 data bits, no parity, 1 stop bit (8N1).
            outb(self.base + reg::LCR, 0x03);
            // Enable and clear FIFOs with 14-byte RX trigger at offset +2 (FCR).
            outb(
                self.base + reg::IIR_FCR,
                FCR_ENABLE | FCR_CLEAR_RX | FCR_CLEAR_TX | FCR_TRIGGER_14,
            );
            // Assert DTR | RTS while keeping OUT2 clear.
            outb(self.base + reg::MCR, MCR_DTR_RTS);
        }
    }

    /// Write one byte, blocking until the UART accepts it (bounded poll).
    pub fn write_byte(&self, byte: u8) {
        // SAFETY: `Uart::new` guarantees ring-0 and valid 16550 port ownership.
        unsafe {
            // Wait for TX holding register empty (with a generous bound so a
            // dead UART cannot hang the boot path forever).
            for _ in 0..1_000_000 {
                if inb(self.base + reg::LSR) & LSR_THRE != 0 {
                    break;
                }
            }
            outb(self.base + reg::DATA, byte);
        }
    }

    /// Write a string. Bare LF bytes are expanded to CR+LF without doubling
    /// existing CR+LF sequences.
    pub fn write_str(&self, s: &str) {
        HV_LOG_WRITES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut prev = 0u8;
        for b in s.bytes() {
            if b == b'\n' && prev != b'\r' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
            prev = b;
        }
    }

    /// `true` if the transmitter appears idle (all bytes pushed out).
    #[must_use]
    pub fn is_transmitter_idle(&self) -> bool {
        // SAFETY: `Uart::new` guarantees ring-0 and valid 16550 port ownership.
        unsafe { inb(self.base + reg::LSR) & (LSR_THRE | LSR_TEMT) == (LSR_THRE | LSR_TEMT) }
    }
}

/// Count of hypervisor log writes ([`Uart::write_str`] / `fmt::Write`; raw
/// [`Uart::write_byte`] is reserved for relaying guest bytes), so a relay of guest serial
/// output can tell that the hypervisor printed in between and restart its line
/// prefix (HV-21).
static HV_LOG_WRITES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Current value of the hypervisor log-write counter (see [`HV_LOG_WRITES`]).
#[must_use]
pub fn hv_log_writes() -> u32 {
    HV_LOG_WRITES.load(core::sync::atomic::Ordering::Relaxed)
}

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Uart::write_str(self, s);
        Ok(())
    }
}

// Raw port I/O helpers via inline asm. `in`/`out` are only valid in ring 0;
// host unit tests never execute them (logic under test is split into pure
// helpers).
#[cfg(target_arch = "x86_64")]
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: ring-0 port write; callers guarantee ring 0 and valid port.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, preserves_flags),
        );
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: ring-0 port read; callers guarantee ring 0 and valid port.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            lateout("al") value,
            in("dx") port,
            options(nomem, preserves_flags),
        );
    }
    value
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn outb(_port: u16, _value: u8) {}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn inb(_port: u16) -> u8 {
    0
}

/// Write the early-boot banner to any `core::fmt::Write` sink without
/// requiring heap allocation.
///
/// # Errors
/// Propagates any error returned by the underlying writer.
pub fn write_boot_banner(w: &mut impl fmt::Write, version: &str) -> fmt::Result {
    writeln!(w, "\nBareSwap hypervisor {version}")?;
    writeln!(w, "stage-1 prototype")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_version() {
        let mut out = String::new();
        write_boot_banner(&mut out, "0.1.0").unwrap();
        assert!(out.contains("BareSwap hypervisor 0.1.0"));
        assert!(out.contains("stage-1 prototype"));
        assert!(!out.contains("\r\r"));
    }

    #[test]
    fn register_offsets_and_fcr_match_16550() {
        assert_eq!(reg::DATA, 0);
        assert_eq!(reg::IER, 1);
        assert_eq!(reg::IIR_FCR, 2);
        assert_eq!(reg::LCR, 3);
        assert_eq!(reg::MCR, 4);
        assert_eq!(reg::LSR, 5);
        assert_eq!(reg::SCR, 7);
        assert_eq!(FCR_TRIGGER_14, 0xC0);
    }
}
