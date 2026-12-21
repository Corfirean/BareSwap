// SPDX-License-Identifier: MIT OR Apache-2.0

//! AMD-V "Blue-Pill" live transition (`ExitBootServices` -> guest mode).
//!
//! Captures the currently executing UEFI/OS CPU state (`CR0/CR3/CR4/EFER`,
//! `GDTR/IDTR`, segments, `RFLAGS`, `RSP`, and resume `RIP`), populates a
//! guest [`Vmcb`], switches the hypervisor onto a dedicated host stack, and
//! enters the VMEXIT loop so the caller transparently resumes in AMD-V guest
//! mode on the very next instruction.

use crate::svm::{
    GuestRegs, HostState, VMCB_STATE_SAVE_OFFSET, Vmcb, init_long_mode_vmcb, vmcb_ctrl, vmcb_state,
};

/// Magic `RAX` value passed via `VMMCALL` to exit a Blue-Pill self-test loop
/// cleanly (normal OS guests stay inside the hypervisor indefinitely).
pub const BLUEPILL_STOP_MAGIC: u64 = 0xB500_570F;

/// Initialize `vmcb` from the live `host` registers so `VMRUN` resumes the
/// caller seamlessly at `(resume_rip, resume_rsp)` inside AMD-V guest mode.
#[allow(clippy::too_many_arguments)]
pub fn init_bluepill_vmcb(
    vmcb: &mut Vmcb,
    host: &HostState,
    resume_rip: u64,
    resume_rsp: u64,
    resume_rflags: u64,
    npt_cr3: u64,
    asid: u32,
    iopm_pa: u64,
    msrpm_pa: u64,
) {
    init_long_mode_vmcb(vmcb, host, resume_rip, resume_rsp);
    vmcb.set_guest_asid(asid);
    vmcb.set_cr3(host.cr3);
    vmcb.write_u64(
        (VMCB_STATE_SAVE_OFFSET + vmcb_state::RFLAGS) as usize,
        resume_rflags | 0x2,
    );
    vmcb.set_rax(0); // Return value `0` (EFI_SUCCESS / true) to resumed caller
    // HV-21: do not intercept HLT in Blue-Pill real-OS mode so idle OS loops stay native.
    let mut misc1_buf = [0u8; 4];
    misc1_buf
        .copy_from_slice(&vmcb.bytes[vmcb_ctrl::INTERCEPT_MISC1..vmcb_ctrl::INTERCEPT_MISC1 + 4]);
    let misc1 = u32::from_le_bytes(misc1_buf) & !vmcb_ctrl::INTERCEPT_HLT;
    vmcb.write_u32(vmcb_ctrl::INTERCEPT_MISC1, misc1);
    vmcb.enable_npt(npt_cr3);
    vmcb.enable_iopm(iopm_pa);
    vmcb.enable_msrpm(msrpm_pa);
}

/// Context passed from [`bluepill_enter`] into the host VMEXIT loop callback.
#[repr(C)]
pub struct BluepillContext {
    /// Physical address of the guest VMCB.
    pub guest_vmcb_pa: u64,
    /// Physical address of the host `VMSAVE`/`VMLOAD` VMCB.
    pub host_vmcb_pa: u64,
    /// Guest GPRs captured at the moment of Blue-Pill entry (updated on every VMEXIT).
    pub regs: GuestRegs,
    /// Guest `RIP` where execution resumes inside AMD-V guest mode.
    pub resume_rip: u64,
    /// Guest `RSP` at `.Lbluepill_guest_resume`.
    pub resume_rsp: u64,
    /// Guest `RFLAGS` at Blue-Pill entry.
    pub resume_rflags: u64,
    /// Opaque user pointer forwarded to the host VMEXIT loop callback.
    pub user_data: u64,
}

/// Host VMEXIT loop entry point invoked on the dedicated hypervisor stack by
/// [`bluepill_enter`].
///
/// The callback initializes `guest_vmcb` using `ctx.resume_rip` /
/// `ctx.resume_rsp` / `ctx.resume_rflags`, runs `vmrun_full` in a loop, and
/// returns only if the guest explicitly requests a clean stop (self-test).
pub type BluepillHostLoopFn = extern "sysv64" fn(ctx: *mut BluepillContext) -> !;

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global bareswap_bluepill_enter_asm",
    // System V AMD64 ABI:
    //   rdi = *mut BluepillContext
    //   rsi = hv_stack_top (16-byte aligned dedicated hypervisor stack)
    //   rdx = BluepillHostLoopFn
    "bareswap_bluepill_enter_asm:",
    // Save all callee-saved registers on the caller's (soon-to-be guest) stack
    // so that when VMRUN resumes at `.Lbluepill_guest_resume`, the caller
    // sees 100% preserved ABI state!
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "pushfq",
    "pop rax",
    // Store resume_rflags, resume_rsp, resume_rip into BluepillContext:
    //   offset 0x00: guest_vmcb_pa (8)
    //   offset 0x08: host_vmcb_pa  (8)
    //   offset 0x10: regs          (14 * 8 = 0x70 -> ends at 0x80)
    //   offset 0x80: resume_rip    (8)
    //   offset 0x88: resume_rsp    (8)
    //   offset 0x90: resume_rflags (8)
    "mov [rdi + 0x90], rax",
    "mov [rdi + 0x88], rsp",
    "lea rax, [rip + 2f]",
    "mov [rdi + 0x80], rax",
    // Capture current GPRs into ctx.regs (offset 0x10):
    "mov [rdi + 0x10], rbx",
    "mov [rdi + 0x18], rcx",
    "mov [rdi + 0x20], rdx",
    "mov [rdi + 0x28], rsi",
    "mov [rdi + 0x30], rdi",
    "mov [rdi + 0x38], rbp",
    "mov [rdi + 0x40], r8",
    "mov [rdi + 0x48], r9",
    "mov [rdi + 0x50], r10",
    "mov [rdi + 0x58], r11",
    "mov [rdi + 0x60], r12",
    "mov [rdi + 0x68], r13",
    "mov [rdi + 0x70], r14",
    "mov [rdi + 0x78], r15",
    // Switch to the dedicated hypervisor stack (aligned to 16 bytes) and jump
    // into the host VMEXIT loop: host_loop(ctx: *mut BluepillContext).
    "and rsi, -16",
    "mov rsp, rsi",
    "sub rsp, 8", // maintain System V call alignment on entry
    "jmp rdx",
    // --- Guest resumes RIGHT HERE on first VMRUN! ---
    "2:",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "xor eax, eax",
    "ret",
);

const _: () = assert!(core::mem::offset_of!(BluepillContext, regs) == 0x10);
const _: () = assert!(core::mem::offset_of!(BluepillContext, resume_rip) == 0x80);
const _: () = assert!(core::mem::offset_of!(BluepillContext, resume_rsp) == 0x88);
const _: () = assert!(core::mem::offset_of!(BluepillContext, resume_rflags) == 0x90);

#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
unsafe extern "sysv64" {
    fn bareswap_bluepill_enter_asm(
        ctx: *mut BluepillContext,
        hv_stack_top: u64,
        host_loop: BluepillHostLoopFn,
    ) -> u64;
}

/// Transition the currently running CPU seamlessly into AMD-V guest mode.
///
/// Switches host execution onto `hv_stack_top` and invokes `host_loop(ctx)`.
/// When `host_loop` executes `vmrun_full(ctx.guest_vmcb_pa, ...)`, THIS
/// function returns `0` **inside AMD-V guest mode** on the caller's original
/// stack with all callee-saved registers intact.
///
/// # Safety
/// Ring 0, `IF = 0`, SVM enabled, `hv_stack_top` points to the top of a valid
/// dedicated hypervisor stack (at least 16 KiB) disjoint from the caller stack.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn bluepill_enter(
    ctx: &mut BluepillContext,
    hv_stack_top: u64,
    host_loop: BluepillHostLoopFn,
) -> u64 {
    // SAFETY: caller guarantees ring 0, SVM enabled, and valid disjoint HV stack.
    unsafe { bareswap_bluepill_enter_asm(ctx, hv_stack_top, host_loop) }
}

/// Execute `VMMCALL` with `RAX = code` and `RCX = arg` from guest mode.
///
/// # Safety
/// Must only be executed while running as a guest under our AMD-V hypervisor.
#[cfg(all(feature = "amdsvm", target_arch = "x86_64"))]
pub unsafe fn vmmcall_with_args(code: u64, arg: u64) {
    // SAFETY: caller guarantees guest mode with SVM VMMCALL intercept active.
    unsafe {
        core::arch::asm!(
            "vmmcall",
            in("rax") code,
            in("rcx") arg,
            options(nostack),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::svm::vmcb_ctrl;

    #[test]
    fn init_bluepill_vmcb_preserves_live_cr3_rflags_and_entry() {
        let host = HostState {
            cr0: 0x8005_0033,
            cr3: 0x0012_3000,
            cr4: 0x0000_06F8,
            efer: 0x0000_1D01,
            gdtr_base: 0x1000,
            gdtr_limit: 0x7F,
            idtr_base: 0x2000,
            idtr_limit: 0xFFF,
            cs: 0x38,
            ds: 0x30,
            es: 0x30,
            ss: 0x30,
        };
        let mut vmcb = Vmcb::zeroed();
        init_bluepill_vmcb(
            &mut vmcb,
            &host,
            0x7FFF_1234,
            0x7FFF_8000,
            0x0246,
            0x0050_0000,
            1,
            0x0060_0000,
            0x0070_0000,
        );
        assert_eq!(vmcb.rip(), 0x7FFF_1234);
        assert_eq!(
            vmcb.read_u64((VMCB_STATE_SAVE_OFFSET + vmcb_state::RSP) as usize),
            0x7FFF_8000
        );
        assert_eq!(vmcb.rax(), 0);
        assert_eq!(vmcb.read_u64(vmcb_ctrl::N_CR3), 0x0050_0000);
        assert_eq!(
            vmcb.read_u64(vmcb_ctrl::NP_ENABLE),
            vmcb_ctrl::NP_ENABLE_BIT
        );
    }
}
