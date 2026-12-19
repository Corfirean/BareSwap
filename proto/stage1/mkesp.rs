// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal FAT12 ESP image builder for the stage-1 QEMU prototype.
//!
//! Standalone host tool (not a workspace crate): compiled with plain
//! `rustc -O` by `run-qemu.ps1`. It writes a small FAT12 image containing
//! exactly one file:
//!
//! ```text
//! EFI/
//!   BOOT/
//!     BOOTX64.EFI   <- the given UEFI application
//! ```
//!
//! OVMF with a fresh NVRAM falls back to removable-media boot, which
//! loads `\EFI\BOOT\BOOTX64.EFI` automatically.
//!
//! Usage: `mkesp.exe <output.img> <input.efi>`

use std::env;
use std::fs;
use std::process;

/// Sector size (FAT12 standard).
const SECTOR_SIZE: usize = 512;
/// Total image size: 16384 sectors = 8 MiB.
const TOTAL_SECTORS: u32 = 16384;
/// Number of FATs (standard: 2).
const NUM_FATS: u32 = 2;
/// Root directory entries (1 sector).
const ROOT_ENTRIES: u16 = 16;
/// FAT12 sector count for this geometry (see derivation in `main`).
const FAT_SECTORS: u32 = 48;

/// First data sector (cluster 2 lives here):
/// 0 boot + FAT_SECTORS*NUM_FATS + root (1 sector).
const FIRST_DATA_SECTOR: u32 = 1 + FAT_SECTORS * NUM_FATS + 1;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: mkesp.exe <output.img> <input.efi>");
        process::exit(2);
    }
    let out_path = &args[1];
    let in_path = &args[2];

    let file = match fs::read(in_path) {
        Ok(data) => data,
        Err(e) => fail(&format!("cannot read {in_path}: {e}")),
    };

    // Cluster layout:
    //   cluster 2: EFI directory   (sector FIRST_DATA_SECTOR + 0)
    //   cluster 3: BOOT directory  (sector FIRST_DATA_SECTOR + 1)
    //   cluster 4..: file data     (sector FIRST_DATA_SECTOR + 2 ...)
    let file_sectors = file.len().div_ceil(SECTOR_SIZE) as u32;
    let used_clusters = 2 + file_sectors; // dirs (2) + file data
    let available = TOTAL_SECTORS - FIRST_DATA_SECTOR + 2; // clusters from 2
    if used_clusters > available {
        fail(&format!(
            "input too large: {used_clusters} clusters needed, {available} available"
        ));
    }

    let mut img = vec![0u8; (TOTAL_SECTORS as usize) * SECTOR_SIZE];

    write_boot_sector(&mut img);
    write_fats(&mut img, 4, file_sectors);
    write_root_dir(&mut img);
    write_efe_dir(&mut img);
    write_boot_dir(&mut img, file.len() as u32);
    write_file_data(&mut img, &file);

    if let Err(e) = fs::write(out_path, &img) {
        fail(&format!("cannot write {out_path}: {e}"));
    }
    println!(
        "wrote {} ({} bytes, file {} bytes in {} sectors)",
        out_path,
        img.len(),
        file.len(),
        file_sectors
    );
}

fn fail(msg: &str) -> ! {
    eprintln!("mkesp: {msg}");
    process::exit(1);
}

fn sector_mut(img: &mut [u8], index: u32) -> &mut [u8] {
    let start = index as usize * SECTOR_SIZE;
    &mut img[start..start + SECTOR_SIZE]
}

/// FAT12 boot sector with a standard BPB (similar to `mkfs.fat -F 12`).
fn write_boot_sector(img: &mut [u8]) {
    let s = sector_mut(img, 0);
    // Jump instruction.
    s[0] = 0xEB;
    s[1] = 0x3C;
    s[2] = 0x90;
    // OEM name.
    s[3..11].copy_from_slice(b"MSWIN4.1");
    // Bytes per sector.
    s[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    // Sectors per cluster.
    s[13] = 1;
    // Reserved sectors (boot sector only).
    s[14..16].copy_from_slice(&1u16.to_le_bytes());
    // Number of FATs.
    s[16] = NUM_FATS as u8;
    // Root directory entries.
    s[17..19].copy_from_slice(&ROOT_ENTRIES.to_le_bytes());
    // Total sectors (16-bit field; valid because < 65536).
    s[19..21].copy_from_slice(&((TOTAL_SECTORS as u16) & 0xFFFF).to_le_bytes());
    // Media descriptor (fixed floppy).
    s[21] = 0xF8;
    // Sectors per FAT.
    s[22..24].copy_from_slice(&(FAT_SECTORS as u16).to_le_bytes());
    // Sectors per track / heads (geometry, cosmetic for OVMF).
    s[24..26].copy_from_slice(&63u16.to_le_bytes());
    s[26..28].copy_from_slice(&255u16.to_le_bytes());
    // Hidden sectors / total sectors (32-bit).
    s[28..32].copy_from_slice(&0u32.to_le_bytes());
    s[32..36].copy_from_slice(&TOTAL_SECTORS.to_le_bytes());
    // Drive number + boot signature + volume info.
    s[36] = 0x80;
    s[37] = 0;
    s[38] = 0x29;
    s[39..43].copy_from_slice(&0x00BA2626u32.to_le_bytes()); // volume id
    s[43..54].copy_from_slice(b"BARESWAP   "); // volume label
    s[54..62].copy_from_slice(b"FAT12   "); // fs type
    // Boot signature.
    s[510] = 0x55;
    s[511] = 0xAA;
}

/// Write both FAT tables: clusters 4..(4+file_sectors) chain to EOF.
fn write_fats(img: &mut [u8], first_cluster: u32, file_sectors: u32) {
    let fat_bytes = (FAT_SECTORS as usize) * SECTOR_SIZE;
    let mut fat = vec![0xF0u8; fat_bytes]; // media byte + fill
    fat[1] = 0xFF;
    fat[2] = 0xFF;

    for i in 0..file_sectors {
        let cluster = first_cluster + i;
        let value: u16 = if i + 1 == file_sectors {
            0xFF8
        } else {
            (cluster + 1) as u16
        };
        fat_put(&mut fat, cluster as usize, value);
    }

    for f in 0..NUM_FATS {
        let start = (1 + f * FAT_SECTORS) as usize * SECTOR_SIZE;
        img[start..start + fat_bytes].copy_from_slice(&fat);
    }
}

/// FAT12 entry at 12-bit index `i`.
fn fat_put(fat: &mut [u8], i: usize, value: u16) {
    let off = i + i / 2;
    if i % 2 == 0 {
        fat[off] = (fat[off] & 0xF0) | (value & 0x0F) as u8;
        fat[off + 1] = (value >> 4) as u8;
    } else {
        fat[off] = (fat[off] & 0x0F) | ((value & 0xF0) as u8) << 4;
        fat[off + 1] = (value >> 8) as u8;
    }
}

/// 8.3 directory entry, 32 bytes.
fn dir_entry(name: &[u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    // Cluster (FAT12: low 16 bits at offset 20).
    e[20..22].copy_from_slice(&cluster.to_le_bytes());
    // File size.
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

fn name83(base: &[u8], ext: &[u8]) -> [u8; 11] {
    let mut n = [b' '; 11];
    n[..base.len()].copy_from_slice(base);
    n[8..8 + ext.len()].copy_from_slice(ext);
    n
}

/// Root directory: one entry "EFI" -> cluster 2.
fn write_root_dir(img: &mut [u8]) {
    let s = sector_mut(img, FIRST_DATA_SECTOR - 1);
    let e = dir_entry(&name83(b"EFI", b""), 0x10, 2, 0);
    s[..32].copy_from_slice(&e);
    // Remaining entries stay 0x00 (end of directory).
}

/// Cluster 2: the `EFI` directory with `.`/`..` and `BOOT`.
fn write_efe_dir(img: &mut [u8]) {
    let s = sector_mut(img, FIRST_DATA_SECTOR);
    // "." and ".." use 0x20-filled names per the FAT spec.
    let mut dot_name = [b' '; 11];
    dot_name[0] = 0x20;
    let mut dotdot_name = [b' '; 11];
    dotdot_name[0] = 0x20;
    dotdot_name[1] = 0x20;
    let dot = dir_entry(&dot_name, 0x10, 2, 0);
    let dotdot = dir_entry(&dotdot_name, 0x10, 0, 0);
    let boot = dir_entry(&name83(b"BOOT", b""), 0x10, 3, 0);
    s[..32].copy_from_slice(&dot);
    s[32..64].copy_from_slice(&dotdot);
    s[64..96].copy_from_slice(&boot);
    s[96] = 0x00; // end of directory
}

/// Cluster 3: the `EFI\BOOT` directory with `BOOTX64.EFI`.
fn write_boot_dir(img: &mut [u8], file_size: u32) {
    let s = sector_mut(img, FIRST_DATA_SECTOR + 1);
    let mut dot_name = [b' '; 11];
    dot_name[0] = 0x20;
    let mut dotdot_name = [b' '; 11];
    dotdot_name[0] = 0x20;
    dotdot_name[1] = 0x20;
    let dot = dir_entry(&dot_name, 0x10, 3, 0);
    let dotdot = dir_entry(&dotdot_name, 0x10, 2, 0);
    let file = dir_entry(&name83(b"BOOTX64", b"EFI"), 0x20, 4, file_size);
    s[..32].copy_from_slice(&dot);
    s[32..64].copy_from_slice(&dotdot);
    s[64..96].copy_from_slice(&file);
    s[96] = 0x00; // end of directory
}

/// Cluster 4..: raw file bytes.
fn write_file_data(img: &mut [u8], file: &[u8]) {
    let start = (FIRST_DATA_SECTOR + 2) as usize * SECTOR_SIZE;
    img[start..start + file.len()].copy_from_slice(file);
}