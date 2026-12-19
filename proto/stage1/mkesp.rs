// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal MBR-partitioned FAT16 ESP image builder for the stage-1 QEMU
//! prototype.
//!
//! Standalone host tool (not a workspace crate): compiled with plain
//! `rustc -O` by `run-qemu.ps1`. It writes a spec-compliant MBR disk image
//! containing a single 8 MiB FAT16 EFI System Partition (type `0xEF`) with:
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

use std::convert::TryFrom;
use std::env;
use std::fs;
use std::process;

/// Sector size (FAT16 standard).
const SECTOR_SIZE: usize = 512;
/// Partition start LBA (sector 0 holds the MBR).
const PART_START_LBA: u32 = 1;
/// Partition size: 16384 sectors = 8 MiB.
const PART_SECTORS: u32 = 16384;
/// Total disk image sectors: MBR + FAT16 partition.
const TOTAL_IMAGE_SECTORS: u32 = PART_START_LBA + PART_SECTORS;
/// Number of FATs (standard: 2).
const NUM_FATS: u32 = 2;
/// Root directory entries (512 entries = 32 sectors).
const ROOT_ENTRIES: u16 = 512;
/// Root directory sector count.
const ROOT_DIR_SECTORS: u32 = (ROOT_ENTRIES as u32 * 32) / SECTOR_SIZE as u32;
/// Sectors per FAT (64 * 512 / 2 = 16384 entries, enough for all clusters).
const FAT_SECTORS: u32 = 64;
/// First root directory sector within the partition.
const FIRST_ROOT_SECTOR: u32 = 1 + NUM_FATS * FAT_SECTORS;
/// First data sector (cluster 2 lives here) within the partition.
const FIRST_DATA_SECTOR: u32 = FIRST_ROOT_SECTOR + ROOT_DIR_SECTORS;
/// Total data clusters in the partition (16223: strictly FAT16, 4085..65524).
const DATA_CLUSTERS: u32 = PART_SECTORS - FIRST_DATA_SECTOR;

/// Build the complete MBR + FAT16 ESP disk image bytes for `file`.
fn build_esp_image(file: &[u8]) -> Result<Vec<u8>, String> {
    const _: () = assert!(DATA_CLUSTERS >= 4085 && DATA_CLUSTERS <= 65524);

    // Cluster layout:
    //   cluster 2: EFI directory   (sector FIRST_DATA_SECTOR + 0)
    //   cluster 3: BOOT directory  (sector FIRST_DATA_SECTOR + 1)
    //   cluster 4..: file data     (sector FIRST_DATA_SECTOR + 2 ...)
    let file_sectors = file.len().div_ceil(SECTOR_SIZE) as u32;
    let used_clusters = 2 + file_sectors; // dirs (2) + file data
    if used_clusters > DATA_CLUSTERS {
        return Err(format!(
            "input too large: {used_clusters} clusters needed, {DATA_CLUSTERS} available"
        ));
    }
    let file_len = u32::try_from(file.len()).map_err(|_| "input file exceeds 4 GiB".to_string())?;

    let mut img = vec![0u8; (TOTAL_IMAGE_SECTORS as usize) * SECTOR_SIZE];

    write_mbr(&mut img[..SECTOR_SIZE]);

    let part = &mut img[SECTOR_SIZE..];
    write_boot_sector(part);
    write_fats(part, 4, file_sectors);
    write_root_dir(part);
    write_efi_dir(part);
    write_boot_dir(part, file_len);
    write_file_data(part, file);

    Ok(img)
}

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

    let img = match build_esp_image(&file) {
        Ok(data) => data,
        Err(e) => fail(&e),
    };

    if let Err(e) = fs::write(out_path, &img) {
        fail(&format!("cannot write {out_path}: {e}"));
    }
    let file_sectors = file.len().div_ceil(SECTOR_SIZE);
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

fn sector_mut(part: &mut [u8], index: u32) -> &mut [u8] {
    let start = index as usize * SECTOR_SIZE;
    &mut part[start..start + SECTOR_SIZE]
}

/// Write a protective-style MBR with a single FAT16 EFI System Partition (0xEF).
fn write_mbr(mbr: &mut [u8]) {
    let entry = &mut mbr[446..462];
    entry[0] = 0x80; // bootable / active
    entry[1..4].copy_from_slice(&[0x00, 0x02, 0x00]); // CHS start (LBA 1)
    entry[4] = 0xEF; // EFI System Partition
    entry[5..8].copy_from_slice(&[0xFE, 0xFF, 0xFF]); // CHS end (saturated)
    entry[8..12].copy_from_slice(&PART_START_LBA.to_le_bytes());
    entry[12..16].copy_from_slice(&PART_SECTORS.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
}

/// FAT16 boot sector with a spec-compliant BPB.
fn write_boot_sector(part: &mut [u8]) {
    let s = sector_mut(part, 0);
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
    s[19..21].copy_from_slice(&(PART_SECTORS as u16).to_le_bytes());
    // Media descriptor (fixed disk).
    s[21] = 0xF8;
    // Sectors per FAT.
    s[22..24].copy_from_slice(&(FAT_SECTORS as u16).to_le_bytes());
    // Sectors per track / heads (geometry, cosmetic for OVMF).
    s[24..26].copy_from_slice(&63u16.to_le_bytes());
    s[26..28].copy_from_slice(&255u16.to_le_bytes());
    // Hidden sectors (partition offset from start of disk).
    s[28..32].copy_from_slice(&PART_START_LBA.to_le_bytes());
    // Total sectors (32-bit field): must be 0 when TotSec16 is non-zero.
    s[32..36].copy_from_slice(&0u32.to_le_bytes());
    // Drive number + extended boot signature + volume info.
    s[36] = 0x80;
    s[37] = 0;
    s[38] = 0x29;
    s[39..43].copy_from_slice(&0x00BA_2626u32.to_le_bytes()); // volume id
    s[43..54].copy_from_slice(b"BARESWAP   "); // volume label
    s[54..62].copy_from_slice(b"FAT16   "); // fs type
    // Boot signature.
    s[510] = 0x55;
    s[511] = 0xAA;
}

/// Write a 16-bit FAT16 entry at cluster index `i`.
fn fat16_put(fat: &mut [u8], i: usize, value: u16) {
    let off = i * 2;
    fat[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Write both FAT16 tables: clusters 2 and 3 are EOF dirs; clusters
/// `first_cluster..(first_cluster + file_sectors)` chain to EOF.
fn write_fats(part: &mut [u8], first_cluster: u32, file_sectors: u32) {
    let fat_bytes = (FAT_SECTORS as usize) * SECTOR_SIZE;
    let mut fat = vec![0u8; fat_bytes];

    // Reserved entries: entry 0 mirrors BPB_Media (0xF8), entry 1 is EOC.
    fat16_put(&mut fat, 0, 0xFFF8);
    fat16_put(&mut fat, 1, 0xFFFF);
    // Single-cluster directory chains.
    fat16_put(&mut fat, 2, 0xFFFF); // EFI/
    fat16_put(&mut fat, 3, 0xFFFF); // EFI/BOOT/

    for i in 0..file_sectors {
        let cluster = first_cluster + i;
        let value: u16 = if i + 1 == file_sectors {
            0xFFFF
        } else {
            (cluster + 1) as u16
        };
        fat16_put(&mut fat, cluster as usize, value);
    }

    for f in 0..NUM_FATS {
        let start = (1 + f * FAT_SECTORS) as usize * SECTOR_SIZE;
        part[start..start + fat_bytes].copy_from_slice(&fat);
    }
}

/// 8.3 directory entry, 32 bytes.
fn dir_entry(name: &[u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    // DIR_FstClusHI (offset 20..22) stays 0 for FAT16.
    // DIR_FstClusLO (offset 26..28).
    e[26..28].copy_from_slice(&cluster.to_le_bytes());
    // DIR_FileSize (offset 28..32).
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
fn write_root_dir(part: &mut [u8]) {
    let s = sector_mut(part, FIRST_ROOT_SECTOR);
    let e = dir_entry(&name83(b"EFI", b""), 0x10, 2, 0);
    s[..32].copy_from_slice(&e);
    // Remaining entries stay 0x00 (end of directory).
}

/// Cluster 2: the `EFI` directory with `.`/`..` and `BOOT`.
fn write_efi_dir(part: &mut [u8]) {
    let s = sector_mut(part, FIRST_DATA_SECTOR);
    let dot_name = name83(b".", b"");
    let dotdot_name = name83(b"..", b"");
    let dot = dir_entry(&dot_name, 0x10, 2, 0);
    let dotdot = dir_entry(&dotdot_name, 0x10, 0, 0);
    let boot = dir_entry(&name83(b"BOOT", b""), 0x10, 3, 0);
    s[..32].copy_from_slice(&dot);
    s[32..64].copy_from_slice(&dotdot);
    s[64..96].copy_from_slice(&boot);
    s[96] = 0x00; // end of directory
}

/// Cluster 3: the `EFI\BOOT` directory with `BOOTX64.EFI`.
fn write_boot_dir(part: &mut [u8], file_size: u32) {
    let s = sector_mut(part, FIRST_DATA_SECTOR + 1);
    let dot_name = name83(b".", b"");
    let dotdot_name = name83(b"..", b"");
    let dot = dir_entry(&dot_name, 0x10, 3, 0);
    let dotdot = dir_entry(&dotdot_name, 0x10, 2, 0);
    let first_cluster = if file_size > 0 { 4 } else { 0 };
    let file = dir_entry(&name83(b"BOOTX64", b"EFI"), 0x20, first_cluster, file_size);
    s[..32].copy_from_slice(&dot);
    s[32..64].copy_from_slice(&dotdot);
    s[64..96].copy_from_slice(&file);
    s[96] = 0x00; // end of directory
}

/// Cluster 4..: raw file bytes.
fn write_file_data(part: &mut [u8], file: &[u8]) {
    if file.is_empty() {
        return;
    }
    let start = (FIRST_DATA_SECTOR + 2) as usize * SECTOR_SIZE;
    part[start..start + file.len()].copy_from_slice(file);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_u16(buf: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([buf[off], buf[off + 1]])
    }

    fn read_u32(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn fat_entry(part: &[u8], cluster: u16) -> u16 {
        read_u16(part, SECTOR_SIZE + (cluster as usize) * 2)
    }

    fn cluster_sector(part: &[u8], cluster: u16) -> &[u8] {
        let sector = FIRST_DATA_SECTOR + (cluster as u32 - 2);
        let start = sector as usize * SECTOR_SIZE;
        &part[start..start + SECTOR_SIZE]
    }

    fn find_entry<'a>(dir: &'a [u8], target: &[u8; 11]) -> Option<&'a [u8]> {
        for chunk in dir.chunks_exact(32) {
            if chunk[0] == 0x00 {
                break;
            }
            if &chunk[..11] == target {
                return Some(chunk);
            }
        }
        None
    }

    fn read_chain(part: &[u8], start_cluster: u16, size: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(size);
        let mut cur = start_cluster;
        while cur >= 2 && out.len() < size {
            let sec = cluster_sector(part, cur);
            let need = (size - out.len()).min(SECTOR_SIZE);
            out.extend_from_slice(&sec[..need]);
            let next = fat_entry(part, cur);
            if next >= 0xFFF8 {
                break;
            }
            cur = next;
        }
        out
    }

    #[test]
    fn mbr_and_bpb_are_valid_fat16_esp() {
        let img = build_esp_image(b"test").unwrap();
        assert_eq!(img.len(), (TOTAL_IMAGE_SECTORS as usize) * SECTOR_SIZE);

        // MBR partition 1: EFI System Partition at LBA 1.
        assert_eq!(img[510], 0x55);
        assert_eq!(img[511], 0xAA);
        assert_eq!(img[446 + 4], 0xEF);
        assert_eq!(read_u32(&img, 446 + 8), 1);
        assert_eq!(read_u32(&img, 446 + 12), PART_SECTORS);

        // BPB inside partition.
        let part = &img[SECTOR_SIZE..];
        assert_eq!(read_u16(part, 11), 512);
        assert_eq!(part[13], 1);
        assert_eq!(read_u16(part, 14), 1);
        assert_eq!(part[16], 2);
        assert_eq!(read_u16(part, 17), ROOT_ENTRIES);
        assert_eq!(read_u16(part, 19), PART_SECTORS as u16);
        assert_eq!(part[21], 0xF8);
        assert_eq!(read_u16(part, 22), FAT_SECTORS as u16);
        assert_eq!(read_u32(part, 28), PART_START_LBA);
        assert_eq!(read_u32(part, 32), 0); // TotSec32 must be 0
        assert_eq!(&part[54..62], b"FAT16   ");
        assert_eq!(part[510], 0x55);
        assert_eq!(part[511], 0xAA);

        // Cluster count must fall strictly within FAT16 range.
        assert!((4085..=65524).contains(&DATA_CLUSTERS));

        // Reserved entries and FAT mirrors match.
        assert_eq!(fat_entry(part, 0), 0xFFF8);
        assert_eq!(fat_entry(part, 1), 0xFFFF);
        assert_eq!(fat_entry(part, 2), 0xFFFF);
        assert_eq!(fat_entry(part, 3), 0xFFFF);
        let fat_bytes = (FAT_SECTORS as usize) * SECTOR_SIZE;
        let fat1 = &part[SECTOR_SIZE..SECTOR_SIZE + fat_bytes];
        let fat2 = &part[SECTOR_SIZE + fat_bytes..SECTOR_SIZE + 2 * fat_bytes];
        assert_eq!(fat1, fat2);
    }

    #[test]
    fn multi_sector_payload_roundtrips_through_fat16() {
        let payload: Vec<u8> = (0..(4096 + 333)).map(|i| (i % 251) as u8).collect();
        let img = build_esp_image(&payload).unwrap();
        let part = &img[SECTOR_SIZE..];

        // Root -> EFI.
        let root_start = FIRST_ROOT_SECTOR as usize * SECTOR_SIZE;
        let root_end = root_start + (ROOT_DIR_SECTORS as usize) * SECTOR_SIZE;
        let efi_entry = find_entry(&part[root_start..root_end], b"EFI        ").unwrap();
        assert_eq!(efi_entry[11], 0x10);
        assert_eq!(read_u16(efi_entry, 20), 0); // FstClusHI == 0
        let efi_clus = read_u16(efi_entry, 26);
        assert_eq!(efi_clus, 2);

        // EFI -> dot, dotdot, BOOT.
        let efi_dir = cluster_sector(part, efi_clus);
        assert_eq!(&efi_dir[0..11], b".          ");
        assert_eq!(&efi_dir[32..43], b"..         ");
        let boot_entry = find_entry(efi_dir, b"BOOT       ").unwrap();
        assert_eq!(boot_entry[11], 0x10);
        let boot_clus = read_u16(boot_entry, 26);
        assert_eq!(boot_clus, 3);

        // BOOT -> dot, dotdot, BOOTX64.EFI.
        let boot_dir = cluster_sector(part, boot_clus);
        assert_eq!(&boot_dir[0..11], b".          ");
        assert_eq!(&boot_dir[32..43], b"..         ");
        let file_entry = find_entry(boot_dir, b"BOOTX64 EFI").unwrap();
        assert_eq!(file_entry[11], 0x20);
        assert_eq!(read_u16(file_entry, 20), 0);
        let file_clus = read_u16(file_entry, 26);
        let file_size = read_u32(file_entry, 28) as usize;
        assert_eq!(file_clus, 4);
        assert_eq!(file_size, payload.len());

        // Follow FAT16 chain and verify exact payload bytes.
        let recovered = read_chain(part, file_clus, file_size);
        assert_eq!(recovered, payload);
    }

    #[test]
    fn empty_payload_uses_cluster_zero() {
        let img = build_esp_image(&[]).unwrap();
        let part = &img[SECTOR_SIZE..];
        let boot_dir = cluster_sector(part, 3);
        let file_entry = find_entry(boot_dir, b"BOOTX64 EFI").unwrap();
        assert_eq!(read_u16(file_entry, 26), 0);
        assert_eq!(read_u32(file_entry, 28), 0);
    }
}
