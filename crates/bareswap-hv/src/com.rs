// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial (16550 UART) console for the hypervisor.
//!
//! Stage 1 requirement: early boot output on COM1 so the QEMU prototype can
//! be observed with `-serial mon:stdio`. This is a classic 16550 driver:
//! init, TX-holding-register wait, byte/string output.
//!
//! Port I/O goes through `core::arch::x86_64::{_inb, _outb}`. Those are only
//! safe to call in ring 0 on real hardware/QEMU; they are never executed in
//! host unit tests (logic under test is split into pure helpers).

use alloc::string::String;
use core::fmt;

/// Standard 16550 COM1 base (ISA).
pub const COM1: u16 = 0x3F8;
/// Standard 16550 COM2 base (ISA).
pub const COM2: u16 = 0x2F8;

/// 16550 register offsets from the base.
mod reg {
    /// Receive buffer (read) / transmit holding (write).
    pub const DATA: u16 = 0;
    /// Interrupt enable (read) / FIFO control (write).
    pub const IER_FCR: u16 = 1;
    /// Interrupt identification (read).
    #[allow(dead_code)] // reserved for stage-2 interrupt handling
    pub const IIR: u16 = 2;
    /// Line control.
    pub const LCR: u16 = 3;
    /// Modem control.
    pub const MCR: u16 = 4;
    /// Line status (read).
    pub const LSR: u16 = 5;
}

/// LSR bit: transmit holding register empty.
const LSR_THRE: u8 = 1 << 5;
/// LSR bit: transmitter empty.
const LSR_TEMT: u8 = 1 << 6;

/// FCR bits: enable FIFO + clear + 14-byte trigger.
const FCR_ENABLE: u8 = 0x01;
const FCR_CLEAR_RX: u8 = 0x02;
const FCR_CLEAR_TX: u8 = 0x04;
const FCR_TRIGGER_14: u8 = 0x40;

/// LCR bits: DLAB (set baud divisor), 8N1 access.
const LCR_DLAB: u8 = 0x80;

/// Baud rate divisor for 115200 baud at the standard 1.8432 MHz clock:
/// 1843200 / (16 * 115200) = 1.
const BAUD_DIVISOR: (u8, u8) = (0x01, 0x00);

/// A 16550 serial port.
pub struct Uart {
    base: u16,
}

impl Uart {
    /// Bind to a port base address (e.g. [`COM1`]).
    #[must_use]
    pub const fn new(base: u16) -> Self {
        Self { base }
    }

    /// Initialize the port: 115200 8N1, FIFO on, DTR+RTS+OUT2 asserted.
    ///
    /// # Safety
    /// Performs raw port I/O; ring 0 only.
    pub unsafe fn init(&self) {
        // SAFETY: caller guarantees ring 0.
        unsafe {
            // Put the UART in DLAB mode to program the baud divisor.
            outb(self.base + reg::LCR, LCR_DLAB);
            outb(self.base + reg::DATA, BAUD_DIVISOR.0);
            outb(self.base + reg::IER_FCR, BAUD_DIVISOR.1);
            // Leave DLAB mode.
            outb(self.base + reg::LCR, 0x03); // 8N1, no DLAB
            // FIFO on, clear, 14-byte trigger.
            outb(
                self.base + reg::IER_FCR,
                FCR_ENABLE | FCR_CLEAR_RX | FCR_CLEAR_TX | FCR_TRIGGER_14,
            );
            // DTR | RTS | OUT2.
            outb(self.base + reg::MCR, 0x0B);
        }
    }

    /// Write one byte, blocking until the UART accepts it.
    ///
    /// # Safety
    /// Performs raw port I/O; ring 0 only.
    pub unsafe fn write_byte(&self, byte: u8) {
        // SAFETY: caller guarantees ring 0.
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

    /// Write a string. Newlines are expanded to CR+LF.
    ///
    /// # Safety
    /// Performs raw port I/O; ring 0 only.
    pub unsafe fn write_str(&self, s: &str) {
        // SAFETY: caller guarantees ring 0.
        unsafe {
            for b in s.bytes() {
                if b == b'\n' {
                    self.write_byte(b'\r');
                }
                self.write_byte(b);
            }
        }
    }

    /// `true` if the transmitter appears idle (all bytes pushed out).
    ///
    /// # Safety
    /// Performs raw port I/O; ring 0 only.
    pub unsafe fn is_transmitter_idle(&self) -> bool {
        // SAFETY: caller guarantees ring 0.
        unsafe { inb(self.base + reg::LSR) & (LSR_THRE | LSR_TEMT) == (LSR_THRE | LSR_TEMT) }
    }
}

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // SAFETY: this module is only instantiated by the hypervisor in
        // ring 0; host tests never construct a `Uart` and write to it.
        // Fully qualified to avoid recursing into this trait impl.
        unsafe { Uart::write_str(self, s) };
        Ok(())
    }
}

// Raw port I/O helpers via inline asm. `in`/`out` are only valid in ring 0;
// host unit tests never execute them (logic under test is split into pure
// helpers). rbx/rcx are saved around `cpuid`-style clobbers where needed.
#[cfg(target_arch = "x86_64")]
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: ring-0 port write; callers guarantee ring 0.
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
    // SAFETY: ring-0 port read; callers guarantee ring 0.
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

/// Compose the banner printed at early boot (pure, testable).
///
/// Uses `alloc::format`; linking this crate therefore requires a global
/// allocator in the final binary (the UEFI app gets one from the `uefi`
/// crate's `global_allocator` feature; host tests get `std`'s).
#[must_use]
pub fn boot_banner(version: &str) -> String {
    alloc::format!("\r\nBareSwap hypervisor {version}\r\nstage-1 prototype\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_version() {
        let banner = boot_banner("0.1.0");
        assert!(banner.contains("BareSwap hypervisor 0.1.0"));
        assert!(banner.contains("stage-1 prototype"));
    }

    #[test]
    fn register_offsets_are_standard_16550() {
        assert_eq!(reg::DATA, 0);
        assert_eq!(reg::LCR, 3);
        assert_eq!(reg::LSR, 5);
    }
}
