// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure PCIe ECAM filtering logic for exclusive per-slot GPU assignment.
//!
//! When a guest slot reads PCIe configuration space via ECAM MMIO (base
//! address discovered from ACPI `MCFG`), accesses to hidden devices belonging
//! to the other OS return `0xFFFF_FFFF` (standard "no device present") and
//! writes are dropped.

/// Maximum number of hidden PCIe functions tracked per slot filter.
pub const MAX_HIDDEN_DEVICES: usize = 16;

/// PCIe Bus/Device/Function address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bdf {
    /// PCI bus number (`0..=255`).
    pub bus: u8,
    /// PCI device number (`0..=31`).
    pub device: u8,
    /// PCI function number (`0..=7`).
    pub function: u8,
}

impl Bdf {
    /// Construct a validated `Bdf`, returning `None` if `device >= 32` or
    /// `function >= 8`.
    #[must_use]
    pub const fn new(bus: u8, device: u8, function: u8) -> Option<Self> {
        if device < 32 && function < 8 {
            Some(Self {
                bus,
                device,
                function,
            })
        } else {
            None
        }
    }

    /// Parse `"BB:DD.F"` or `"DDDD:BB:DD.F"` (hexadecimal fields).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        let (bus_str, dev_fn) = match trimmed.split_once(':') {
            Some((first, rest)) => {
                // Handle optional 4-digit domain prefix "0000:BB:DD.F".
                if let Some((bus, df)) = rest.split_once(':') {
                    let _domain = u16::from_str_radix(first, 16).ok()?;
                    (bus, df)
                } else {
                    (first, rest)
                }
            }
            None => return None,
        };
        let (dev_str, fn_str) = dev_fn.split_once('.')?;
        let bus = u8::from_str_radix(bus_str, 16).ok()?;
        let device = u8::from_str_radix(dev_str, 16).ok()?;
        let function = u8::from_str_radix(fn_str, 16).ok()?;
        Self::new(bus, device, function)
    }

    /// Compute the byte offset within an ECAM region for config register `reg`.
    #[must_use]
    pub const fn ecam_offset(self, reg: u16) -> u64 {
        ((self.bus as u64) << 20)
            | ((self.device as u64) << 15)
            | ((self.function as u64) << 12)
            | ((reg as u64) & 0x0FFF)
    }

    /// Decode an ECAM byte offset into `(Bdf, config_reg)`.
    #[must_use]
    pub const fn from_ecam_offset(offset: u64) -> (Self, u16) {
        let bus = ((offset >> 20) & 0xFF) as u8;
        let device = ((offset >> 15) & 0x1F) as u8;
        let function = ((offset >> 12) & 0x07) as u8;
        let reg = (offset & 0x0FFF) as u16;
        (
            Self {
                bus,
                device,
                function,
            },
            reg,
        )
    }
}

/// Decision for a trapped guest ECAM MMIO access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcamAction {
    /// Forward the access to real hardware config space.
    Passthrough,
    /// Return a spoofed value (typically `0xFFFF_FFFF` for absent device).
    SpoofRead(u32),
    /// Silently drop writes to a hidden device.
    DropWrite,
}

/// Per-slot PCIe device filter listing functions hidden from the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcieFilter {
    hidden: [Option<Bdf>; MAX_HIDDEN_DEVICES],
    len: usize,
}

/// Error returned when a PCIe BDF cannot be added to [`PcieFilter`] (HV-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcieFilterError {
    /// String is not a valid `"BB:DD.F"` or `"DDDD:BB:DD.F"` address.
    InvalidBdf,
    /// Filter reached [`MAX_HIDDEN_DEVICES`] capacity.
    FilterFull,
}

impl Default for PcieFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PcieFilter {
    /// Standard PCI value returned when reading a non-existent device.
    pub const HIDDEN_READ_VALUE: u32 = 0xFFFF_FFFF;

    /// Create an empty filter (all devices visible).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hidden: [None; MAX_HIDDEN_DEVICES],
            len: 0,
        }
    }

    /// Hide a single PCIe function. Returns `false` if the filter is full.
    pub fn hide_device(&mut self, bdf: Bdf) -> bool {
        if self.is_hidden(bdf) {
            return true;
        }
        if self.len >= MAX_HIDDEN_DEVICES {
            return false;
        }
        self.hidden[self.len] = Some(bdf);
        self.len += 1;
        true
    }

    /// Hide all 8 functions of `bus:device` (e.g. discrete GPU `.0` + HDMI audio `.1`).
    pub fn hide_all_functions(&mut self, bus: u8, device: u8) -> bool {
        if device >= 32 {
            return false;
        }
        for func in 0..8u8 {
            if let Some(bdf) = Bdf::new(bus, device, func)
                && !self.hide_device(bdf)
            {
                return false;
            }
        }
        true
    }

    /// Parse and hide every valid `"BB:DD.F"` (or `"DDDD:BB:DD.F"`) address
    /// in `bdfs` (used for both GPU and dedicated NVMe controller isolation).
    ///
    /// Fails closed on any invalid BDF or filter overflow (HV-07).
    pub fn hide_bdf_strings(&mut self, bdfs: &[&str]) -> Result<usize, PcieFilterError> {
        let mut count = 0;
        for raw in bdfs {
            let bdf = Bdf::parse(raw).ok_or(PcieFilterError::InvalidBdf)?;
            if !self.hide_device(bdf) {
                return Err(PcieFilterError::FilterFull);
            }
            count += 1;
        }
        Ok(count)
    }

    /// `true` if `fault_pa` lies within the 256 MiB ECAM window `[ecam_base, ecam_base + 256 MiB)`.
    #[must_use]
    pub const fn is_in_ecam(ecam_base: u64, fault_pa: u64) -> bool {
        fault_pa >= ecam_base && fault_pa < ecam_base.saturating_add(256 * 1024 * 1024)
    }

    /// `true` if `bdf` is hidden from the guest.
    #[must_use]
    pub fn is_hidden(&self, bdf: Bdf) -> bool {
        self.hidden[..self.len].contains(&Some(bdf))
    }

    /// Returns `true` if `fault_pa` falls inside the ACPI `MCFG` allocation
    /// `[ecam_base + start_bus * 1 MiB, ecam_base + (end_bus + 1) * 1 MiB)` (HV-06).
    #[must_use]
    pub const fn is_in_mcfg_bounds(
        ecam_base: u64,
        start_bus: u8,
        end_bus: u8,
        fault_pa: u64,
    ) -> bool {
        if end_bus < start_bus {
            return false;
        }
        let start_pa = ecam_base.saturating_add((start_bus as u64) << 20);
        let end_pa = ecam_base.saturating_add(((end_bus as u64) + 1) << 20);
        fault_pa >= start_pa && fault_pa < end_pa
    }

    /// Decide how to handle a guest ECAM access at `fault_pa` bounded by ACPI
    /// `MCFG` `start_bus..=end_bus` (HV-06).
    #[must_use]
    pub fn decide_ecam_access_bounded(
        &self,
        ecam_base: u64,
        start_bus: u8,
        end_bus: u8,
        fault_pa: u64,
        is_write: bool,
    ) -> EcamAction {
        if !Self::is_in_mcfg_bounds(ecam_base, start_bus, end_bus, fault_pa) {
            return EcamAction::Passthrough;
        }
        self.decide_ecam_access(ecam_base, fault_pa, is_write)
    }

    /// Decode a 64-bit x86 ECAM write instruction (`mov [mem], r32/r64` opcode
    /// `0x89`, `mov [mem], r8` opcode `0x88`, or `mov dword ptr [mem], imm32`
    /// opcode `0xC7 /0`, optional `0x66` operand-size or REX prefix) into its
    /// exact byte length so hidden-device ECAM writes can be cleanly dropped
    /// without injecting `#GP(0)` (NEW-12).
    #[must_use]
    pub const fn decode_ecam_mov_write(bytes: &[u8]) -> Option<u8> {
        if bytes.is_empty() {
            return None;
        }
        let mut pos = 0usize;
        let mut op_size_16 = false;
        if bytes[pos] == 0x66 {
            op_size_16 = true;
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos] >= 0x40 && bytes[pos] <= 0x4F {
            pos += 1;
        }
        if pos + 2 > bytes.len() {
            return None;
        }
        let opcode = bytes[pos];
        if opcode != 0x88 && opcode != 0x89 && opcode != 0xC6 && opcode != 0xC7 {
            return None;
        }
        pos += 1;
        let modrm = bytes[pos];
        pos += 1;
        // NEW-12: `0xC6 /0` and `0xC7 /0` require ModRM.reg == 0; reject invalid encodings.
        if (opcode == 0xC6 || opcode == 0xC7) && ((modrm >> 3) & 0x7) != 0 {
            return None;
        }
        let mod_bits = modrm >> 6;
        let rm = modrm & 0x7;
        if mod_bits == 0b11 {
            return None;
        }
        let mut sib_base = rm;
        if rm == 4 {
            if pos >= bytes.len() {
                return None;
            }
            sib_base = bytes[pos] & 0x7;
            pos += 1;
        }
        let disp_len = match mod_bits {
            0b00 if rm == 5 || (rm == 4 && sib_base == 5) => 4,
            0b00 => 0,
            0b01 => 1,
            0b10 => 4,
            _ => return None,
        };
        let imm_len = match opcode {
            0xC6 => 1,
            0xC7 => {
                if op_size_16 {
                    2
                } else {
                    4
                }
            }
            _ => 0,
        };
        pos += disp_len + imm_len;
        if pos > 15 {
            return None;
        }
        Some(pos as u8)
    }

    /// Decode a 64-bit x86 `mov r8/r16/r32/r64, [mem]` ECAM read instruction
    /// (`0x8A` byte read or `0x8B` word/dword/qword read, optional `0x66`
    /// operand-size prefix and REX prefix `0x40..=0x4F`) into
    /// `(dest_gpr_idx, instr_len)` (HV-18 / NEW-12).
    ///
    /// `dest_gpr_idx` uses standard x86-64 register numbering (`0=RAX, 1=RCX, 2=RDX,
    /// 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8..=15=R8..=R15`). For the legacy
    /// high-byte registers (`AH/CH/DH/BH`) it returns the containing register
    /// (`RAX..RBX`); use [`Self::decode_ecam_read`] to learn the width.
    #[must_use]
    pub const fn decode_ecam_mov_read(bytes: &[u8]) -> Option<(u8, u8)> {
        match Self::decode_ecam_read(bytes) {
            Some(r) => Some((r.gpr, r.len)),
            None => None,
        }
    }

    /// Full decode of an ECAM `mov reg, [mem]` read: destination register,
    /// instruction length, operand width and the legacy high-byte form
    /// (NEW-12). Combine with [`merge_all_ones_read`] to update the register
    /// exactly as the CPU would for an all-ones read of a hidden device.
    #[must_use]
    pub const fn decode_ecam_read(bytes: &[u8]) -> Option<EcamRead> {
        if bytes.is_empty() {
            return None;
        }
        let mut pos = 0usize;
        let mut opsize16 = false;
        if bytes[pos] == 0x66 {
            opsize16 = true;
            pos += 1;
        }
        let mut rex = 0u8;
        let mut has_rex = false;
        if pos < bytes.len() && bytes[pos] >= 0x40 && bytes[pos] <= 0x4F {
            rex = bytes[pos];
            has_rex = true;
            pos += 1;
        }
        if pos + 2 > bytes.len() || (bytes[pos] != 0x8A && bytes[pos] != 0x8B) {
            return None;
        }
        let byte_op = bytes[pos] == 0x8A;
        pos += 1;
        let modrm = bytes[pos];
        pos += 1;
        let mod_bits = modrm >> 6;
        let reg_lo = (modrm >> 3) & 0x7;
        let reg = reg_lo | if (rex & 0x04) != 0 { 8 } else { 0 };
        let rm = modrm & 0x7;

        if mod_bits == 0b11 {
            return None; // register-to-register, not a memory read
        }
        // Optional SIB byte when rm == 4.
        let mut sib_base = rm;
        if rm == 4 {
            if pos >= bytes.len() {
                return None;
            }
            sib_base = bytes[pos] & 0x7;
            pos += 1;
        }
        let disp_len = match mod_bits {
            0b00 if rm == 5 || (rm == 4 && sib_base == 5) => 4,
            0b00 => 0,
            0b01 => 1,
            0b10 => 4,
            _ => return None,
        };
        pos += disp_len;
        if pos > 15 {
            return None;
        }
        // Without any REX prefix, byte registers 4..7 are AH, CH, DH, BH.
        let high_byte = byte_op && !has_rex && reg_lo >= 4;
        let gpr = if high_byte { reg - 4 } else { reg };
        let width = if byte_op {
            1
        } else if (rex & 0x08) != 0 {
            8
        } else if opsize16 {
            2
        } else {
            4
        };
        Some(EcamRead {
            gpr,
            len: pos as u8,
            width,
            high_byte,
        })
    }

    /// Decide how to handle a guest ECAM access at `fault_pa`.
    #[must_use]
    pub fn decide_ecam_access(&self, ecam_base: u64, fault_pa: u64, is_write: bool) -> EcamAction {
        if fault_pa < ecam_base {
            return EcamAction::Passthrough;
        }
        let offset = fault_pa - ecam_base;
        // Standard single-segment ECAM covers 256 buses = 256 MiB.
        if offset >= (256 * 1024 * 1024) {
            return EcamAction::Passthrough;
        }
        let (bdf, _reg) = Bdf::from_ecam_offset(offset);
        if self.is_hidden(bdf) {
            if is_write {
                EcamAction::DropWrite
            } else {
                EcamAction::SpoofRead(Self::HIDDEN_READ_VALUE)
            }
        } else {
            EcamAction::Passthrough
        }
    }
}

/// Decoded ECAM read instruction (NEW-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcamRead {
    /// Destination GPR index (`0=RAX .. 15=R15`; containing register for `AH..BH`).
    pub gpr: u8,
    /// Instruction length in bytes.
    pub len: u8,
    /// Operand width in bytes (`1`, `2`, `4` or `8`).
    pub width: u8,
    /// `true` for the legacy high-byte registers `AH`, `CH`, `DH`, `BH`.
    pub high_byte: bool,
}

/// New value of the destination register after reading all-ones from a
/// hidden device, following x86 rules: 8- and 16-bit loads only replace
/// their byte/word (bits 15:8 for `AH..BH`), 32-bit loads zero-extend,
/// 64-bit loads replace everything (NEW-12).
#[must_use]
pub const fn merge_all_ones_read(old: u64, read: EcamRead) -> u64 {
    match (read.width, read.high_byte) {
        (1, true) => old | 0xFF00,
        (1, false) => old | 0xFF,
        (2, _) => old | 0xFFFF,
        (8, _) => u64::MAX,
        _ => 0xFFFF_FFFF,
    }
}

/// Fixed-capacity `no_std` table of hidden PCIe device BAR MMIO apertures
/// trapped on `#NPF` alongside ECAM config space (HV-06).
#[derive(Debug, Clone, Copy)]
pub struct BarTrapTable {
    entries: [(u64, u64); BAR_TRAP_CAPACITY],
    count: usize,
}

/// Capacity of [`BarTrapTable`]: 8 functions x (6 BARs + ROM) for each of the
/// two devices (GPU + NVMe) a slot can be denied (HV-07).
pub const BAR_TRAP_CAPACITY: usize = 112;

impl Default for BarTrapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl BarTrapTable {
    /// Create an empty BAR MMIO trap table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [(0, 0); BAR_TRAP_CAPACITY],
            count: 0,
        }
    }

    /// Remove every registered aperture.
    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Registered `(base, size)` apertures.
    #[must_use]
    pub fn entries(&self) -> &[(u64, u64)] {
        &self.entries[..self.count]
    }

    /// Register a hidden PCIe BAR MMIO aperture `[base, base + size)`.
    ///
    /// Returns `false` if `size == 0`, overflows `u64`, or the table is full.
    pub fn add(&mut self, base: u64, size: u64) -> bool {
        if size == 0 || base.checked_add(size).is_none() || self.count >= self.entries.len() {
            return false;
        }
        self.entries[self.count] = (base, size);
        self.count += 1;
        true
    }

    /// Returns `true` if `pa` falls inside any registered hidden BAR aperture.
    #[must_use]
    pub fn contains(&self, pa: u64) -> bool {
        self.entries[..self.count]
            .iter()
            .any(|&(b, s)| pa >= b && pa < b.saturating_add(s))
    }

    /// Returns `true` if `[start, start + size)` overlaps any hidden BAR aperture.
    #[must_use]
    pub fn overlaps(&self, start: u64, size: u64) -> bool {
        let end = start.saturating_add(size);
        self.entries[..self.count]
            .iter()
            .any(|&(b, s)| start < b.saturating_add(s) && end > b)
    }

    /// Number of registered hidden BAR apertures.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no BAR apertures are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Decode a PCIe memory BAR physical base address from raw `BAR[n]` (and
/// optional upper 32-bit `BAR[n+1]` when bits `2:1 == 0b10` indicate a 64-bit
/// memory BAR). Returns `None` for I/O BARs (`bit 0 == 1`) or zeroed BARs.
#[must_use]
pub const fn decode_pci_mem_bar_base(bar_low: u32, bar_high: Option<u32>) -> Option<u64> {
    if (bar_low & 1) != 0 {
        return None; // I/O space BAR
    }
    let bar_type = (bar_low >> 1) & 0x3;
    let low_base = (bar_low & !0xF) as u64;
    let base = match bar_type {
        0b00 => low_base,
        0b10 => {
            let Some(hi) = bar_high else {
                return None;
            };
            ((hi as u64) << 32) | low_base
        }
        _ => return None,
    };
    if base == 0 { None } else { Some(base) }
}

/// Size in bytes of a PCI memory BAR from the value read back after writing
/// all-ones (`probe_lo`, plus `probe_hi` for the upper half of a 64-bit
/// BAR). Returns `None` for I/O BARs, unimplemented BARs (probe reads 0) or
/// malformed probes (HV-06).
#[must_use]
pub const fn pci_bar_size(probe_lo: u32, probe_hi: Option<u32>) -> Option<u64> {
    if (probe_lo & 1) != 0 {
        return None; // I/O space BAR
    }
    let is_64 = ((probe_lo >> 1) & 0x3) == 0b10;
    let mask = match (is_64, probe_hi) {
        (true, Some(hi)) => ((hi as u64) << 32) | (probe_lo & !0xF) as u64,
        (true, None) => return None,
        (false, _) => 0xFFFF_FFFF_0000_0000 | (probe_lo & !0xF) as u64,
    };
    if mask == 0xFFFF_FFFF_0000_0000 || mask == 0 {
        return None; // BAR not implemented
    }
    let size = (!mask).wrapping_add(1);
    if size.is_power_of_two() {
        Some(size)
    } else {
        None
    }
}

/// Base and size of an expansion ROM BAR from its current value `raw` and
/// the value read back after writing `0xFFFF_F800` (HV-06).
#[must_use]
pub const fn pci_rom_bar(raw: u32, probe: u32) -> Option<(u64, u64)> {
    let mask = probe & 0xFFFF_F800;
    let base = (raw & 0xFFFF_F800) as u64;
    if mask == 0 || base == 0 {
        return None;
    }
    let size = ((!mask).wrapping_add(1)) as u64;
    if size.is_power_of_two() {
        Some((base, size))
    } else {
        None
    }
}

/// Legacy PCI configuration mechanism #1 address port (`CONFIG_ADDRESS`).
pub const CONF1_ADDR_PORT: u16 = 0x0CF8;
/// Legacy PCI configuration mechanism #1 data ports (`CONFIG_DATA`).
pub const CONF1_DATA_PORTS: core::ops::RangeInclusive<u16> = 0x0CFC..=0x0CFF;

/// Decode a latched `CONFIG_ADDRESS` value into the target function and
/// register (AMD extended register bits 27:24 included). `None` when the
/// enable bit (31) is clear (HV-19).
#[must_use]
pub const fn conf1_target(latch: u32) -> Option<(Bdf, u16)> {
    if latch & (1 << 31) == 0 {
        return None;
    }
    let bus = ((latch >> 16) & 0xFF) as u8;
    let dev = ((latch >> 11) & 0x1F) as u8;
    let func = ((latch >> 8) & 0x7) as u8;
    let reg = (((latch >> 16) & 0xF00) | (latch & 0xFC)) as u16;
    match Bdf::new(bus, dev, func) {
        Some(bdf) => Some((bdf, reg)),
        None => None,
    }
}

/// What the hypervisor does with a guest access to a `CONFIG_DATA` port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conf1Decision {
    /// Reads return all-ones, writes are dropped (hidden device or disabled
    /// address).
    Hide,
    /// Replay the access on hardware with the guest's latched address.
    Forward,
}

impl PcieFilter {
    /// Apply the same per-slot device filter to legacy port `0xCF8/0xCFC`
    /// configuration accesses as to ECAM, so a slot cannot bypass the ECAM
    /// filter through the legacy mechanism (HV-19).
    #[must_use]
    pub fn decide_conf1(&self, latch: u32) -> Conf1Decision {
        match conf1_target(latch) {
            Some((bdf, _)) if !self.is_hidden(bdf) => Conf1Decision::Forward,
            _ => Conf1Decision::Hide,
        }
    }
}

/// Merge an `IN` result of `width` bytes into `rax` like the CPU does
/// (`IN AL`/`IN AX` keep the upper bits, `IN EAX` zero-extends) (HV-19).
#[must_use]
pub const fn merge_port_read(rax: u64, width: u8, value: u32) -> u64 {
    match width {
        1 => (rax & !0xFF) | (value as u64 & 0xFF),
        2 => (rax & !0xFFFF) | (value as u64 & 0xFFFF),
        _ => value as u64,
    }
}

/// Replay a guest `CONFIG_DATA` read on hardware: write `latch` to `0xCF8`,
/// then read `width` bytes from `port` (HV-19).
///
/// # Safety
/// Ring 0, single CPU owns legacy configuration ports.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn conf1_hw_read(latch: u32, port: u16, width: u8) -> u32 {
    // SAFETY: caller guarantees ring 0 and exclusive access.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") CONF1_ADDR_PORT, in("eax") latch, options(nomem, nostack, preserves_flags));
        let v: u32;
        match width {
            1 => {
                let b: u8;
                core::arch::asm!("in al, dx", out("al") b, in("dx") port, options(nomem, nostack, preserves_flags));
                v = u32::from(b);
            }
            2 => {
                let w: u16;
                core::arch::asm!("in ax, dx", out("ax") w, in("dx") port, options(nomem, nostack, preserves_flags));
                v = u32::from(w);
            }
            _ => {
                core::arch::asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack, preserves_flags));
            }
        }
        v
    }
}

/// Replay a guest `CONFIG_DATA` write on hardware (HV-19).
///
/// # Safety
/// Ring 0, single CPU owns legacy configuration ports.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn conf1_hw_write(latch: u32, port: u16, width: u8, value: u32) {
    // SAFETY: caller guarantees ring 0 and exclusive access.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") CONF1_ADDR_PORT, in("eax") latch, options(nomem, nostack, preserves_flags));
        match width {
            1 => {
                core::arch::asm!("out dx, al", in("dx") port, in("al") value as u8, options(nomem, nostack, preserves_flags))
            }
            2 => {
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") value as u16, options(nomem, nostack, preserves_flags))
            }
            _ => {
                core::arch::asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf1_filter_matches_ecam_filter() {
        let mut f = PcieFilter::new();
        assert!(f.hide_all_functions(0x01, 0x00));
        // 0x8001_0000 = enable | bus 1 dev 0 fn 0 reg 0.
        assert_eq!(
            conf1_target(0x8001_0000),
            Some((Bdf::new(1, 0, 0).unwrap(), 0))
        );
        assert_eq!(f.decide_conf1(0x8001_0000), Conf1Decision::Hide);
        assert_eq!(
            f.decide_conf1(0x8001_0110),
            Conf1Decision::Hide,
            "fn 1 hidden too"
        );
        assert_eq!(
            f.decide_conf1(0x8000_F800),
            Conf1Decision::Forward,
            "00:1f.0 visible"
        );
        assert_eq!(
            f.decide_conf1(0x0001_0000),
            Conf1Decision::Hide,
            "enable bit clear"
        );
        // AMD extended register number bits 27:24.
        assert_eq!(conf1_target(0x8F00_0004).map(|(_, r)| r), Some(0xF04));
        assert_eq!(merge_port_read(0x1234_5678, 1, 0xFF), 0x1234_56FF);
        assert_eq!(merge_port_read(0x1234_5678, 2, 0xFFFF), 0x1234_FFFF);
        assert_eq!(merge_port_read(u64::MAX, 4, 0xFFFF_FFFF), 0xFFFF_FFFF);
    }

    #[test]
    fn bar_sizing_from_all_ones_probe() {
        // 32-bit 16 MiB non-prefetchable BAR.
        assert_eq!(pci_bar_size(0xFF00_0000, None), Some(16 << 20));
        // 64-bit prefetchable 8 GiB BAR (type 10b, prefetch bit 3).
        assert_eq!(pci_bar_size(0x0000_000C, Some(0xFFFF_FFFE)), Some(8 << 30));
        // 64-bit 256 MiB.
        assert_eq!(
            pci_bar_size(0xF000_000C, Some(0xFFFF_FFFF)),
            Some(256 << 20)
        );
        // I/O BAR, unimplemented BAR, missing upper half.
        assert_eq!(pci_bar_size(0xFFFF_FF01, None), None);
        assert_eq!(pci_bar_size(0, None), None);
        assert_eq!(pci_bar_size(0xF000_000C, None), None);
        // ROM BAR: 128 KiB at 0xFE00_0000 (enable bit ignored for the base).
        assert_eq!(
            pci_rom_bar(0xFE00_0001, 0xFFFE_0001),
            Some((0xFE00_0000, 128 << 10))
        );
        assert_eq!(pci_rom_bar(0, 0xFFFE_0000), None);
        assert_eq!(pci_rom_bar(0xFE00_0000, 0), None);
    }

    #[test]
    fn parse_bdf_short_and_domain_forms() {
        assert_eq!(Bdf::parse("01:00.0"), Bdf::new(0x01, 0x00, 0));
        assert_eq!(Bdf::parse("0000:0a:1f.7"), Bdf::new(0x0A, 0x1F, 7));
        assert_eq!(Bdf::parse("01:20.0"), None); // device 32 out of range
        assert_eq!(Bdf::parse("01:00.8"), None); // function 8 out of range
        assert_eq!(Bdf::parse("invalid"), None);
    }

    #[test]
    fn ecam_offset_roundtrips() {
        let bdf = Bdf::new(0x03, 0x00, 0x01).unwrap();
        let off = bdf.ecam_offset(0x003C);
        assert_eq!(Bdf::from_ecam_offset(off), (bdf, 0x003C));
    }

    #[test]
    fn filter_hides_gpu_and_companion_functions() {
        let ecam = 0xE000_0000;
        let mut filter = PcieFilter::new();
        assert!(filter.hide_all_functions(0x01, 0x00));

        let gpu = Bdf::new(0x01, 0x00, 0).unwrap();
        let audio = Bdf::new(0x01, 0x00, 1).unwrap();
        let nvme = Bdf::new(0x02, 0x00, 0).unwrap();

        assert_eq!(
            filter.decide_ecam_access(ecam, ecam + gpu.ecam_offset(0), false),
            EcamAction::SpoofRead(0xFFFF_FFFF)
        );
        assert_eq!(
            filter.decide_ecam_access(ecam, ecam + audio.ecam_offset(4), true),
            EcamAction::DropWrite
        );
        assert_eq!(
            filter.decide_ecam_access(ecam, ecam + nvme.ecam_offset(0), false),
            EcamAction::Passthrough
        );
        assert_eq!(
            filter.decide_ecam_access(ecam, ecam + (300 * 1024 * 1024), false),
            EcamAction::Passthrough
        );
    }

    #[test]
    fn hides_dedicated_nvme_and_gpu_bdfs_from_strings() {
        let mut filter = PcieFilter::new();
        assert_eq!(filter.hide_bdf_strings(&["01:00.0", "0000:02:00.0"]), Ok(2));
        assert_eq!(
            filter.hide_bdf_strings(&["invalid"]),
            Err(PcieFilterError::InvalidBdf)
        );
        let ecam = 0xE000_0000;
        let nvme_pa = ecam + Bdf::new(2, 0, 0).unwrap().ecam_offset(0);
        assert_eq!(
            filter.decide_ecam_access(ecam, nvme_pa, false),
            EcamAction::SpoofRead(PcieFilter::HIDDEN_READ_VALUE)
        );
        assert_eq!(
            filter.decide_ecam_access(ecam, nvme_pa, true),
            EcamAction::DropWrite
        );
        assert!(PcieFilter::is_in_ecam(ecam, nvme_pa));
        assert!(!PcieFilter::is_in_ecam(ecam, 0x1000_0000));
    }

    #[test]
    fn decodes_ecam_mov_read_dest_register_and_length() {
        // `41 8B 3B` = `mov edi, dword ptr [r11]` -> dest RDI (7), len 3.
        assert_eq!(
            PcieFilter::decode_ecam_mov_read(&[0x41, 0x8B, 0x3B]),
            Some((7, 3))
        );
        // `8B 43 04` = `mov eax, dword ptr [rbx + 4]` -> dest RAX (0), len 3.
        assert_eq!(
            PcieFilter::decode_ecam_mov_read(&[0x8B, 0x43, 0x04]),
            Some((0, 3))
        );
        // `4C 8B 44 24 08` = `mov r8, [rsp + 8]` -> dest R8 (8), len 5.
        assert_eq!(
            PcieFilter::decode_ecam_mov_read(&[0x4C, 0x8B, 0x44, 0x24, 0x08]),
            Some((8, 5))
        );
        // NEW-12: byte (0x8A) and 16-bit word (0x66 0x8B) ECAM reads
        assert_eq!(
            PcieFilter::decode_ecam_mov_read(&[0x8A, 0x07]),
            Some((0, 2))
        );
        assert_eq!(
            PcieFilter::decode_ecam_mov_read(&[0x66, 0x8B, 0x43, 0x02]),
            Some((0, 4))
        );
        // Non-MOV opcode rejected.
        assert_eq!(PcieFilter::decode_ecam_mov_read(&[0x90, 0x90]), None);

        // NEW-12: high-byte registers and width-correct merges.
        // `8A 2A` = `mov ch, [rdx]` -> RCX bits 15:8, not RBP.
        let ch = PcieFilter::decode_ecam_read(&[0x8A, 0x2A]).unwrap();
        assert_eq!((ch.gpr, ch.width, ch.high_byte, ch.len), (1, 1, true, 2));
        assert_eq!(
            merge_all_ones_read(0x1234_5678_0000_0011, ch),
            0x1234_5678_0000_FF11
        );
        // `40 8A 2A` = `mov bpl, [rdx]` -> RBP low byte.
        let bpl = PcieFilter::decode_ecam_read(&[0x40, 0x8A, 0x2A]).unwrap();
        assert_eq!((bpl.gpr, bpl.high_byte), (5, false));
        assert_eq!(merge_all_ones_read(0xAA00, bpl), 0xAAFF);
        // `66 8B 02` = `mov ax, [rdx]` keeps RAX bits 63:16.
        let ax = PcieFilter::decode_ecam_read(&[0x66, 0x8B, 0x02]).unwrap();
        assert_eq!((ax.gpr, ax.width), (0, 2));
        assert_eq!(
            merge_all_ones_read(0xDEAD_0000_BEEF_0000, ax),
            0xDEAD_0000_BEEF_FFFF
        );
        // `8B 02` = `mov eax, [rdx]` zero-extends.
        let eax = PcieFilter::decode_ecam_read(&[0x8B, 0x02]).unwrap();
        assert_eq!(merge_all_ones_read(u64::MAX, eax), 0xFFFF_FFFF);
        // `48 8B 02` = `mov rax, [rdx]` replaces all 64 bits.
        let rax = PcieFilter::decode_ecam_read(&[0x48, 0x8B, 0x02]).unwrap();
        assert_eq!(merge_all_ones_read(0, rax), u64::MAX);

        // NEW-12: ECAM write instruction lengths + /0 reg check for C6/C7.
        // `89 07` = `mov dword ptr [rdi], eax` -> len 2.
        assert_eq!(PcieFilter::decode_ecam_mov_write(&[0x89, 0x07]), Some(2));
        // `41 89 43 04` = `mov dword ptr [r11 + 4], eax` -> len 4.
        assert_eq!(
            PcieFilter::decode_ecam_mov_write(&[0x41, 0x89, 0x43, 0x04]),
            Some(4)
        );
        // `C7 07 FF FF FF FF` = `mov dword ptr [rdi], 0xffffffff` -> len 6.
        assert_eq!(
            PcieFilter::decode_ecam_mov_write(&[0xC7, 0x07, 0xFF, 0xFF, 0xFF, 0xFF]),
            Some(6)
        );
        // Invalid C7 with ModRM.reg != 0 (`C7 0A ...`) must be rejected.
        assert_eq!(
            PcieFilter::decode_ecam_mov_write(&[0xC7, 0x0A, 0x00, 0x00, 0x00, 0x00]),
            None
        );
        assert_eq!(PcieFilter::decode_ecam_mov_write(&[0x90, 0x90]), None);
    }

    #[test]
    fn bar_trap_table_and_mem_bar_decoder() {
        // 64-bit prefetchable GPU VRAM BAR at 0x0000_00F0_0000_0000
        assert_eq!(
            decode_pci_mem_bar_base(0x0000_000C, Some(0x0000_00F0)),
            Some(0x0000_00F0_0000_0000)
        );
        // 32-bit NVMe BAR0 at 0xFC80_0000
        assert_eq!(
            decode_pci_mem_bar_base(0xFC80_0000, None),
            Some(0xFC80_0000)
        );
        // I/O BAR rejected
        assert_eq!(decode_pci_mem_bar_base(0x0000_E001, None), None);

        let mut bars = BarTrapTable::new();
        assert!(bars.is_empty());
        assert!(bars.add(0xFC80_0000, 0x4000));
        assert_eq!(bars.len(), 1);
        assert!(bars.contains(0xFC80_1000));
        assert!(!bars.contains(0xFC80_4000));
        assert!(bars.overlaps(0xFC80_0000, 0x20_0000));
    }
}
