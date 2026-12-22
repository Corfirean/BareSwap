// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dedicated hypervisor host descriptor tables (`GDT`, 64-bit `TSS`, `IDT`).
//!
//! Addresses audit finding **HV-01**: after `ExitBootServices`, the hypervisor
//! must not rely on firmware-owned `GDT`/`IDT` memory that could be reclaimed
//! or corrupted by a guest OS. This module builds self-contained, 4 KiB-aligned
//! host descriptor tables inside hypervisor-private `RESERVED` memory, with a
//! dedicated `IST1` stack slot for `#DF` / `NMI` fault isolation.

/// 64-bit kernel code segment selector (GDT index 1).
pub const HOST_CS: u16 = 0x08;
/// 64-bit kernel data segment selector (GDT index 2).
pub const HOST_DS: u16 = 0x10;
/// 64-bit TSS segment selector (GDT index 3, occupies slots 3..=4).
pub const HOST_TSS_SEL: u16 = 0x18;
/// Dedicated non-resetting IDT vector for preemptive LAPIC watchdog timer ticks (HV-11).
pub const WATCHDOG_IRQ_VECTOR: u8 = 0xEE;

/// Standard 64-bit flat ring-0 code descriptor (`P=1, DPL=0, S=1, Type=0xA, L=1`).
pub const GDT_ENTRY_CODE64: u64 = 0x00AF_9A00_0000_FFFF;
/// Standard 64-bit flat ring-0 data descriptor (`P=1, DPL=0, S=1, Type=0x2, DB=1`).
pub const GDT_ENTRY_DATA64: u64 = 0x00CF_9200_0000_FFFF;

/// Hardware `LGDT`/`LIDT` 10-byte pseudo-descriptor.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorTablePointer {
    /// Table size in bytes minus 1.
    pub limit: u16,
    /// Linear base address of the descriptor table.
    pub base: u64,
}

const _: () = assert!(core::mem::size_of::<DescriptorTablePointer>() == 10);

/// 104-byte x86-64 Task State Segment (`TSS64`, Intel SDM Vol. 3A §8.7).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct Tss64 {
    /// Reserved (must be 0).
    pub reserved0: u32,
    /// Privilege-level stack pointers `RSP0..=RSP2`.
    pub rsp: [u64; 3],
    /// Reserved (must be 0).
    pub reserved1: u64,
    /// Interrupt Stack Table pointers `IST1..=IST7`.
    pub ist: [u64; 7],
    /// Reserved (must be 0).
    pub reserved2: u64,
    /// Reserved (must be 0).
    pub reserved3: u16,
    /// I/O Permission Bit Map base offset (104 = empty).
    pub iomap_base: u16,
}

const _: () = assert!(core::mem::size_of::<Tss64>() == 104);

impl Tss64 {
    /// Create a zeroed 64-bit TSS with `iomap_base = 104` (no I/O bitmap).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: core::mem::size_of::<Self>() as u16,
        }
    }

    /// Set the `IST1` stack top (used for `#DF` / `NMI` fault isolation).
    pub const fn set_ist1(&mut self, stack_top: u64) {
        self.ist[0] = stack_top;
    }
}

impl Default for Tss64 {
    fn default() -> Self {
        Self::new()
    }
}

/// 16-byte x86-64 IDT gate descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdtEntry {
    /// Handler RIP bits `15:0`.
    pub offset_low: u16,
    /// Code segment selector (`HOST_CS`).
    pub selector: u16,
    /// IST index (`0..=7`) in bits `2:0`.
    pub ist: u8,
    /// Gate type (`0x8E` = 64-bit interrupt gate, `0x8F` = 64-bit trap gate).
    pub type_attr: u8,
    /// Handler RIP bits `31:16`.
    pub offset_mid: u16,
    /// Handler RIP bits `63:32`.
    pub offset_high: u32,
    /// Reserved (must be 0).
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<IdtEntry>() == 16);

impl IdtEntry {
    /// Empty (not-present) IDT entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    /// Build a present ring-0 64-bit interrupt (`is_trap = false`) or trap
    /// (`is_trap = true`) gate targeting `handler_rip`.
    #[must_use]
    pub const fn new(handler_rip: u64, selector: u16, ist_index: u8, is_trap: bool) -> Self {
        Self {
            offset_low: handler_rip as u16,
            selector,
            ist: ist_index & 0x07,
            type_attr: if is_trap { 0x8F } else { 0x8E },
            offset_mid: (handler_rip >> 16) as u16,
            offset_high: (handler_rip >> 32) as u32,
            reserved: 0,
        }
    }

    /// Reconstruct the 64-bit handler RIP from this gate.
    #[must_use]
    pub const fn handler_rip(&self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }
}

/// Encode a 16-byte 64-bit Available TSS system segment descriptor (`Type = 0x9`, `P = 1`).
#[must_use]
pub const fn encode_tss64_descriptor(tss_base: u64, tss_limit: u16) -> [u64; 2] {
    let limit = tss_limit as u64;
    let base_low = tss_base & 0x00FF_FFFF;
    let base_mid = (tss_base >> 24) & 0xFF;
    let base_high = tss_base >> 32;

    // Access byte: P=1 (0x80) | DPL=0 | Type=0x9 (64-bit Available TSS) => 0x89
    let low = (limit & 0xFFFF)
        | (base_low << 16)
        | (0x89u64 << 40)
        | (((limit >> 16) & 0x0F) << 48)
        | (base_mid << 56);
    let high = base_high & 0xFFFF_FFFF;
    [low, high]
}

/// Self-contained 4 KiB-aligned hypervisor host `GDT` + `TSS64` + `IDT` bundle (HV-01).
#[repr(C, align(4096))]
pub struct HostDescriptorTables {
    /// 5-slot GDT: null, `HOST_CS`, `HOST_DS`, and 16-byte `TSS64` descriptor.
    pub gdt: [u64; 5],
    /// 64-bit Task State Segment.
    pub tss: Tss64,
    /// 256-entry 64-bit Interrupt Descriptor Table.
    pub idt: [IdtEntry; 256],
}

const _: () = assert!(core::mem::align_of::<HostDescriptorTables>() == 4096);

impl HostDescriptorTables {
    /// Create uninitialized host descriptor tables (call [`Self::init`] once
    /// placed at its permanent physical address so the TSS descriptor embeds
    /// the exact final address of `self.tss`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            gdt: [0, GDT_ENTRY_CODE64, GDT_ENTRY_DATA64, 0, 0],
            tss: Tss64::new(),
            idt: [IdtEntry::empty(); 256],
        }
    }

    /// Bind the GDT's `TSS64` descriptor to `&self.tss`, configure `IST1` for
    /// double-fault/NMI isolation, and populate every IDT vector with
    /// `default_handler_rip`.
    pub fn init(&mut self, ist1_stack_top: u64, default_handler_rip: u64) {
        self.tss = Tss64::new();
        self.tss.set_ist1(ist1_stack_top);

        let tss_base = core::ptr::addr_of!(self.tss) as u64;
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u16;
        let [tss_lo, tss_hi] = encode_tss64_descriptor(tss_base, tss_limit);

        self.gdt[0] = 0;
        self.gdt[1] = GDT_ENTRY_CODE64;
        self.gdt[2] = GDT_ENTRY_DATA64;
        self.gdt[3] = tss_lo;
        self.gdt[4] = tss_hi;

        for (vec, entry) in self.idt.iter_mut().enumerate() {
            // Use IST1 for NMI (vector 2) and #DF (vector 8).
            let ist = if vec == 2 || vec == 8 { 1 } else { 0 };
            *entry = IdtEntry::new(default_handler_rip, HOST_CS, ist, false);
        }
    }

    /// Override a specific IDT vector.
    pub fn set_idt_gate(&mut self, vector: u8, handler_rip: u64, ist_index: u8, is_trap: bool) {
        self.idt[vector as usize] = IdtEntry::new(handler_rip, HOST_CS, ist_index, is_trap);
    }

    /// Build the `GDTR` pseudo-descriptor pointing at `self.gdt`.
    #[must_use]
    pub fn gdtr(&self) -> DescriptorTablePointer {
        DescriptorTablePointer {
            limit: (core::mem::size_of_val(&self.gdt) - 1) as u16,
            base: core::ptr::addr_of!(self.gdt) as u64,
        }
    }

    /// Build the `IDTR` pseudo-descriptor pointing at `self.idt`.
    #[must_use]
    pub fn idtr(&self) -> DescriptorTablePointer {
        DescriptorTablePointer {
            limit: (core::mem::size_of_val(&self.idt) - 1) as u16,
            base: core::ptr::addr_of!(self.idt) as u64,
        }
    }

    /// Load this `GDT`, reload `CS`/`DS`/`ES`/`FS`/`GS`/`SS` to [`HOST_CS`]/[`HOST_DS`],
    /// load `TR` ([`HOST_TSS_SEL`]), and load `IDT` onto the current CPU (HV-01).
    ///
    /// Reloading `CS` and data selectors is mandatory so the CPU never retains
    /// firmware selectors that could exceed the new 5-entry GDT limit.
    ///
    /// # Safety
    /// Ring 0, `IF = 0`, `self` must remain pinned at its current address for
    /// the lifetime of the hypervisor, and `default_handler_rip` must be valid
    /// executable code in the active page tables.
    #[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
    pub unsafe fn load(&self) {
        let gdtr = self.gdtr();
        let idtr = self.idtr();
        // SAFETY: caller guarantees ring 0, IF=0, and pinned permanent address.
        unsafe {
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push {cs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ds, {ds:x}",
                "mov es, {ds:x}",
                "mov fs, {ds:x}",
                "mov gs, {ds:x}",
                "mov ss, {ds:x}",
                "ltr {tss:x}",
                "lidt [{idtr}]",
                gdtr = in(reg) &gdtr,
                idtr = in(reg) &idtr,
                cs = const HOST_CS as u64,
                ds = in(reg) HOST_DS,
                tss = in(reg) HOST_TSS_SEL,
                out("rax") _,
                options(preserves_flags),
            );
        }
    }
}

// Fail-safe host exception handler for hypervisor `IDT` (HV-01).
//
// If an unexpected hardware exception occurs in host mode, triggers a clean
// platform reset via port `0xCF9` instead of triple-faulting on firmware IDT.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global bareswap_host_default_isr",
    "bareswap_host_default_isr:",
    "cli",
    "mov dx, 0x0CF9",
    "mov al, 0x02",
    "out dx, al",
    "mov al, 0x06",
    "out dx, al",
    "2:",
    "hlt",
    "jmp 2b",
);

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
unsafe extern "C" {
    fn bareswap_host_default_isr();
}

/// Address of the built-in fail-safe hypervisor host exception handler.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub fn host_default_isr_addr() -> u64 {
    bareswap_host_default_isr as *const () as usize as u64
}

/// Number of NMIs the host has taken on IDT vector 2 (HV-11). Gives the
/// serial log hard evidence that the watchdog NMI source actually fires.
pub static HOST_NMI_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

// Benign non-resetting IDT handler for watchdog NMIs (vector 2 on `IST1`,
// HV-11 / NEW-14).
//
// With `INTERCEPT_NMI` set in the guest VMCB, a watchdog NMI (performance
// counter overflow on bare metal, LVT Timer when nested) preempts even a
// `CLI`-hung guest via `VMEXIT_NMI (0x61)` without touching guest IRQs. On
// `stgi` after `vmrun` the CPU delivers vector 2 here on `IST1`; the handler
// counts it and returns. The VMEXIT handler decides whether the NMI was the
// watchdog's or must be reflected into the guest.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global bareswap_host_watchdog_isr",
    "bareswap_host_watchdog_isr:",
    "lock inc qword ptr [rip + {cnt}]",
    "iretq",
    cnt = sym HOST_NMI_COUNT,
);

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
unsafe extern "C" {
    fn bareswap_host_watchdog_isr();
}

/// Address of the non-resetting preemptive watchdog timer ISR (`iretq`, HV-11).
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
#[must_use]
pub fn host_watchdog_isr_addr() -> u64 {
    bareswap_host_watchdog_isr as *const () as usize as u64
}

/// Load a dedicated hypervisor host `CR3` rooted in `RESERVED` memory (HV-01).
///
/// # Safety
/// Ring 0, `IF = 0`, `cr3_pa` must be a valid 4 KiB-aligned PML4 physical
/// address that identity-maps the executing hypervisor code, stack, and MMIO.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn load_host_cr3(cr3_pa: u64) {
    // SAFETY: caller guarantees ring 0 and valid identity-mapped PML4 at `cr3_pa`.
    unsafe {
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) cr3_pa,
            options(nostack, preserves_flags),
        );
    }
}

impl Default for HostDescriptorTables {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_tss64_descriptor_with_full_64bit_base() {
        let base = 0xFFFF_8000_1234_5678u64;
        let [lo, hi] = encode_tss64_descriptor(base, 103);
        assert_eq!(lo & 0xFFFF, 103);
        assert_eq!((lo >> 16) & 0xFF_FFFF, base & 0xFF_FFFF);
        assert_eq!((lo >> 40) & 0xFF, 0x89);
        assert_eq!((lo >> 56) & 0xFF, (base >> 24) & 0xFF);
        assert_eq!(hi, base >> 32);
    }

    #[test]
    fn initializes_host_tables_with_ist1_for_nmi_and_df() {
        let mut tables = HostDescriptorTables::new();
        tables.init(0x0000_0000_2000_4000, 0x0000_0000_1000_0500);

        let gdtr = tables.gdtr();
        let idtr = tables.idtr();
        let gdt_limit = gdtr.limit;
        let idt_limit = idtr.limit;
        assert_eq!(gdt_limit, 39); // 5 * 8 - 1
        assert_eq!(idt_limit, 256 * 16 - 1);
        assert_eq!(tables.gdt[1], GDT_ENTRY_CODE64);
        assert_eq!(tables.gdt[2], GDT_ENTRY_DATA64);
        assert_ne!(tables.gdt[3], 0);

        let ist1 = tables.tss.ist[0];
        assert_eq!(ist1, 0x0000_0000_2000_4000);
        assert_eq!(tables.idt[2].ist, 1); // NMI
        assert_eq!(tables.idt[8].ist, 1); // #DF
        assert_eq!(tables.idt[14].ist, 0); // #PF
        assert_eq!(tables.idt[8].handler_rip(), 0x0000_0000_1000_0500);
        assert_eq!(tables.idt[8].selector, HOST_CS);

        // HV-11: dedicated non-resetting watchdog vector overrides default trap
        tables.set_idt_gate(WATCHDOG_IRQ_VECTOR, 0x0000_0000_1000_0900, 0, false);
        assert_eq!(
            tables.idt[WATCHDOG_IRQ_VECTOR as usize].handler_rip(),
            0x0000_0000_1000_0900
        );
        assert_eq!(tables.idt[WATCHDOG_IRQ_VECTOR as usize].selector, HOST_CS);
    }
}
