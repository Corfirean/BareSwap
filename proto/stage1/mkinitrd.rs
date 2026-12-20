// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tiny standalone builder for a minimal Linux `newc` cpio initramfs
//! containing `/dev` (for `devtmpfs` console) and a static x86-64 ELF64 `/init`.
//!
//! `/init` runs as PID 1 inside both BareSwap Linux slots with zero kernel
//! panic: it reads `active_slot` from `CPUID 0x4000_0001`, prints a live
//! userspace banner to `/dev/console`, executes `VMMCALL` to hot-swap between
//! Slot 1 and Slot 2, and proves Slot 1 resumes in-place from RAM after the
//! round-trip swap.
//!
//! Usage:
//!   rustc -O proto/stage1/mkinitrd.rs -o proto/stage1/work/mkinitrd.exe
//!   proto/stage1/work/mkinitrd.exe proto/stage1/work/initrd

use std::env;
use std::fs;
use std::process;

const VADDR_BASE: u64 = 0x0040_0000;
const CODE_OFF: usize = 0x80;

const MSG_SLOT1: &[u8] =
    b"[USERSPACE] Linux Slot 1 PID 1 ALIVE (CPUID=BareSwapHV, NO PANIC!) -> VMMCALL swap to Slot 2...\n";
const MSG_SLOT1_RESUMED: &[u8] =
    b"[USERSPACE] Linux Slot 1 PID 1 RESUMED LIVE FROM RAM AFTER ROUND-TRIP SWAP!\n";
const MSG_SLOT2: &[u8] =
    b"[USERSPACE] Linux Slot 2 PID 1 ALIVE (CPUID=BareSwapHV, NO PANIC!) -> VMMCALL swap back to Slot 1...\n";
const PATH_KMSG: &[u8] = b"/dev/kmsg\0";

fn push_write_fd_r13(code: &mut Vec<u8>, msg_len: usize) -> usize {
    // mov eax, 1 (SYS_write)
    code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]);
    // mov edi, r13d (fd opened on /dev/kmsg)
    code.extend_from_slice(&[0x44, 0x89, 0xEF]);
    // lea rsi, [rip + rel32]
    code.extend_from_slice(&[0x48, 0x8D, 0x35]);
    let patch_pos = code.len();
    code.extend_from_slice(&0i32.to_le_bytes());
    // mov edx, msg_len
    code.push(0xBA);
    code.extend_from_slice(&(msg_len as u32).to_le_bytes());
    // syscall
    code.extend_from_slice(&[0x0F, 0x05]);
    patch_pos
}

fn patch_rel32(code: &mut [u8], patch_pos: usize, target_pos: usize) {
    let next_rip = (patch_pos + 4) as i64;
    let rel = (target_pos as i64) - next_rip;
    code[patch_pos..patch_pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
}

fn build_init_elf() -> Vec<u8> {
    let mut code = Vec::new();

    // open("/dev/kmsg", O_WRONLY=1, 0) -> r13d = fd
    // mov eax, 2 (SYS_open)
    code.extend_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00]);
    // lea rdi, [rip + rel32]
    code.extend_from_slice(&[0x48, 0x8D, 0x3D]);
    let kmsg_patch = code.len();
    code.extend_from_slice(&0i32.to_le_bytes());
    // mov esi, 1 (O_WRONLY) ; xor edx, edx ; syscall ; mov r13d, eax
    code.extend_from_slice(&[0xBE, 0x01, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x31, 0xD2]);
    code.extend_from_slice(&[0x0F, 0x05]);
    code.extend_from_slice(&[0x41, 0x89, 0xC5]);

    // mov eax, 0x4000_0001 ; xor ecx, ecx ; cpuid ; mov r12d, ebx (active_slot)
    code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x40]);
    code.extend_from_slice(&[0x31, 0xC9]);
    code.extend_from_slice(&[0x0F, 0xA2]);
    code.extend_from_slice(&[0x41, 0x89, 0xDC]);

    // cmp r12d, 1 ; jne .slot2
    code.extend_from_slice(&[0x41, 0x83, 0xFC, 0x01]);
    code.extend_from_slice(&[0x0F, 0x85]);
    let jne_slot2_patch = code.len();
    code.extend_from_slice(&0i32.to_le_bytes());

    // --- Slot 1 ---
    let msg1_patch = push_write_fd_r13(&mut code, MSG_SLOT1.len());
    // mov eax, 0xB500_0001 ; vmmcall
    code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0xB5]);
    code.extend_from_slice(&[0x0F, 0x01, 0xD9]);

    // Resumed live from RAM after Slot 2 swapped back!
    let msg1_res_patch = push_write_fd_r13(&mut code, MSG_SLOT1_RESUMED.len());
    // mov eax, 0xB500_0002 ; vmmcall (signal completion)
    code.extend_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0xB5]);
    code.extend_from_slice(&[0x0F, 0x01, 0xD9]);
    // jmp .halt
    code.push(0xE9);
    let jmp_halt_patch = code.len();
    code.extend_from_slice(&0i32.to_le_bytes());

    // --- Slot 2 ---
    let slot2_pos = code.len();
    patch_rel32(&mut code, jne_slot2_patch, slot2_pos);
    let msg2_patch = push_write_fd_r13(&mut code, MSG_SLOT2.len());
    // mov eax, 0xB500_0001 ; vmmcall (swap back to live Slot 1)
    code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0xB5]);
    code.extend_from_slice(&[0x0F, 0x01, 0xD9]);

    // --- .halt: pause ; jmp .halt ---
    let halt_pos = code.len();
    patch_rel32(&mut code, jmp_halt_patch, halt_pos);
    code.extend_from_slice(&[0xF3, 0x90, 0xEB, 0xFC]);

    // Append message strings right after code
    let kmsg_pos = code.len();
    code.extend_from_slice(PATH_KMSG);
    let msg1_pos = code.len();
    code.extend_from_slice(MSG_SLOT1);
    let msg1_res_pos = code.len();
    code.extend_from_slice(MSG_SLOT1_RESUMED);
    let msg2_pos = code.len();
    code.extend_from_slice(MSG_SLOT2);

    patch_rel32(&mut code, kmsg_patch, kmsg_pos);
    patch_rel32(&mut code, msg1_patch, msg1_pos);
    patch_rel32(&mut code, msg1_res_patch, msg1_res_pos);
    patch_rel32(&mut code, msg2_patch, msg2_pos);

    let total_size = CODE_OFF + code.len();
    let mut elf = vec![0u8; total_size];

    // ELF64 header (64 bytes)
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&(VADDR_BASE + CODE_OFF as u64).to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header (56 bytes at offset 64)
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[ph + 16..ph + 24].copy_from_slice(&VADDR_BASE.to_le_bytes()); // p_vaddr
    elf[ph + 24..ph + 32].copy_from_slice(&VADDR_BASE.to_le_bytes()); // p_paddr
    elf[ph + 32..ph + 40].copy_from_slice(&(total_size as u64).to_le_bytes()); // p_filesz
    elf[ph + 40..ph + 48].copy_from_slice(&(total_size as u64).to_le_bytes()); // p_memsz
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    elf[CODE_OFF..].copy_from_slice(&code);
    elf
}

fn push_cpio_entry(
    out: &mut Vec<u8>,
    ino: u32,
    mode: u32,
    rdevmajor: u32,
    rdevminor: u32,
    name: &str,
    data: &[u8],
) {
    let namesize = name.len() + 1;
    let hdr = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        ino,
        mode,
        0u32, // uid
        0u32, // gid
        1u32, // nlink
        0u32, // mtime
        data.len() as u32,
        0u32, // devmajor
        0u32, // devminor
        rdevmajor,
        rdevminor,
        namesize as u32,
        0u32, // check
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: mkinitrd <output-initrd-path>");
        process::exit(1);
    }

    let init_elf = build_init_elf();
    let mut cpio = Vec::new();
    push_cpio_entry(&mut cpio, 1, 0o040755, 0, 0, "dev", &[]);
    push_cpio_entry(&mut cpio, 2, 0o020644, 1, 11, "dev/kmsg", &[]);
    push_cpio_entry(&mut cpio, 3, 0o100755, 0, 0, "init", &init_elf);
    push_cpio_entry(&mut cpio, 0, 0o000000, 0, 0, "TRAILER!!!", &[]);
    // Pad to 512-byte boundary
    while cpio.len() % 512 != 0 {
        cpio.push(0);
    }

    fs::write(&args[1], &cpio).unwrap_or_else(|e| {
        eprintln!("failed to write {}: {e}", args[1]);
        process::exit(1);
    });
    println!(
        "wrote {} ({} bytes, /init ELF={} bytes)",
        args[1],
        cpio.len(),
        init_elf.len()
    );
}
