// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal MBR-partitioned FAT16 ESP image builder for QEMU testing.
//!
//! Standalone host tool (not a workspace crate): compiled with plain
//! `rustc -O`. Writes a spec-compliant MBR disk image containing a 32 MiB
//! FAT16 EFI System Partition (type `0xEF`) with:
//!
//! ```text
//! EFI/
//!   BOOT/
//!     BOOTX64.EFI   <- the given UEFI application
//!   BARESWAP/       <- optional, created for a kernel, initrd or config
//!     VMLINUZ
//!     INITRD
//!     config.json   <- long file name (LFN) entry + 8.3 alias CONFIG~1.JSO
//! ```
//!
//! Usage: `mkesp.exe [--config=<config.json>] <output.img> <input.efi> [vmlinuz] [initrd]`

use std::convert::TryFrom;
use std::env;
use std::fs;
use std::process;

/// Sector size (FAT16 standard).
const SECTOR_SIZE: usize = 512;
/// Sectors per cluster (8 * 512 = 4 KiB clusters).
const SECTORS_PER_CLUSTER: u32 = 8;
/// Bytes per cluster.
const CLUSTER_SIZE: usize = SECTOR_SIZE * (SECTORS_PER_CLUSTER as usize);
/// Partition start LBA (sector 0 holds the MBR).
const PART_START_LBA: u32 = 1;
/// Partition size: 65536 sectors = 32 MiB.
const PART_SECTORS: u32 = 65536;
/// Total disk image sectors: MBR + FAT16 partition.
const TOTAL_IMAGE_SECTORS: u32 = PART_START_LBA + PART_SECTORS;
/// Number of FATs (standard: 2).
const NUM_FATS: u32 = 2;
/// Root directory entries (512 entries = 32 sectors).
const ROOT_ENTRIES: u16 = 512;
/// Root directory sector count.
const ROOT_DIR_SECTORS: u32 = (ROOT_ENTRIES as u32 * 32) / SECTOR_SIZE as u32;
/// Sectors per FAT (32 * 512 / 2 = 8192 entries, enough for all clusters).
const FAT_SECTORS: u32 = 32;
/// First root directory sector within the partition.
const FIRST_ROOT_SECTOR: u32 = 1 + NUM_FATS * FAT_SECTORS;
/// First data sector (cluster 2 lives here) within the partition.
const FIRST_DATA_SECTOR: u32 = FIRST_ROOT_SECTOR + ROOT_DIR_SECTORS;
/// Total data clusters in the partition (8179: strictly FAT16, 4085..65524).
const DATA_CLUSTERS: u32 = (PART_SECTORS - FIRST_DATA_SECTOR) / SECTORS_PER_CLUSTER;

/// Build the complete MBR + FAT16 ESP disk image bytes for `efi`, optional
/// `vmlinuz`, and optional `initrd`.
fn build_esp_image(
    efi: &[u8],
    vmlinuz: Option<&[u8]>,
    initrd: Option<&[u8]>,
    config: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    const _: () = assert!(DATA_CLUSTERS >= 4085 && DATA_CLUSTERS <= 65524);

    let has_bareswap_dir = vmlinuz.is_some() || initrd.is_some() || config.is_some();
    let efi_first_cluster: u32 = if has_bareswap_dir { 5 } else { 4 };
    let efi_clusters = efi.len().div_ceil(CLUSTER_SIZE) as u32;
    let kernel_first_cluster = efi_first_cluster + efi_clusters;
    let kernel_clusters = vmlinuz.map_or(0, |k| k.len().div_ceil(CLUSTER_SIZE) as u32);
    let initrd_first_cluster = kernel_first_cluster + kernel_clusters;
    let initrd_clusters = initrd.map_or(0, |r| r.len().div_ceil(CLUSTER_SIZE) as u32);
    let config_first_cluster = initrd_first_cluster + initrd_clusters;
    let config_clusters = config.map_or(0, |c| c.len().div_ceil(CLUSTER_SIZE) as u32);

    let used_clusters = (efi_first_cluster - 2)
        + efi_clusters
        + kernel_clusters
        + initrd_clusters
        + config_clusters;
    if used_clusters > DATA_CLUSTERS {
        return Err(format!(
            "inputs too large: {used_clusters} clusters needed, {DATA_CLUSTERS} available"
        ));
    }
    let efi_len = u32::try_from(efi.len()).map_err(|_| "efi file exceeds 4 GiB".to_string())?;
    let kernel_len = match vmlinuz {
        Some(k) => Some(u32::try_from(k.len()).map_err(|_| "vmlinuz exceeds 4 GiB".to_string())?),
        None => None,
    };
    let initrd_len = match initrd {
        Some(r) => Some(u32::try_from(r.len()).map_err(|_| "initrd exceeds 4 GiB".to_string())?),
        None => None,
    };
    let config_len = match config {
        Some(c) => Some(u32::try_from(c.len()).map_err(|_| "config exceeds 4 GiB".to_string())?),
        None => None,
    };

    let mut img = vec![0u8; (TOTAL_IMAGE_SECTORS as usize) * SECTOR_SIZE];
    write_mbr(&mut img[..SECTOR_SIZE]);

    let part = &mut img[SECTOR_SIZE..];
    write_boot_sector(part);
    write_fats(
        part,
        has_bareswap_dir,
        efi_first_cluster,
        efi_clusters,
        kernel_first_cluster,
        kernel_clusters,
        initrd_first_cluster,
        initrd_clusters,
    );
    write_chain_both_fats(part, config_first_cluster, config_clusters);
    write_root_dir(part);
    write_efi_dir(part, has_bareswap_dir);
    write_boot_dir(part, efi_first_cluster as u16, efi_len);
    write_cluster_data(part, efi_first_cluster, efi);

    if has_bareswap_dir {
        write_bareswap_dir(
            part,
            kernel_len.map(|len| (kernel_first_cluster as u16, len)),
            initrd_len.map(|len| (initrd_first_cluster as u16, len)),
            config_len.map(|len| (config_first_cluster as u16, len)),
        );
        if let Some(kdata) = vmlinuz {
            write_cluster_data(part, kernel_first_cluster, kdata);
        }
        if let Some(rdata) = initrd {
            write_cluster_data(part, initrd_first_cluster, rdata);
        }
        if let Some(cdata) = config {
            write_cluster_data(part, config_first_cluster, cdata);
        }
    }

    Ok(img)
}

fn main() {
    let mut config_path: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    for arg in env::args().skip(1) {
        if let Some(p) = arg.strip_prefix("--config=") {
            config_path = Some(p.to_string());
        } else {
            positional.push(arg);
        }
    }
    if positional.len() < 2 || positional.len() > 4 {
        eprintln!(
            "usage: mkesp.exe [--config=<config.json>] <output.img> <input.efi> [vmlinuz] [initrd]"
        );
        process::exit(2);
    }
    let read = |path: &str| match fs::read(path) {
        Ok(data) => data,
        Err(e) => fail(&format!("cannot read {path}: {e}")),
    };
    let out_path = &positional[0];
    let efi = read(&positional[1]);
    let kernel = positional.get(2).map(|p| read(p));
    let initrd = positional.get(3).map(|p| read(p));
    let config = config_path.as_deref().map(read);

    let img = match build_esp_image(&efi, kernel.as_deref(), initrd.as_deref(), config.as_deref())
    {
        Ok(data) => data,
        Err(e) => fail(&e),
    };

    if let Err(e) = fs::write(out_path, &img) {
        fail(&format!("cannot write {out_path}: {e}"));
    }
    println!(
        "wrote {} ({} bytes, efi={} bytes, vmlinuz={} bytes, initrd={} bytes, config={} bytes)",
        out_path,
        img.len(),
        efi.len(),
        kernel.as_ref().map_or(0, Vec::len),
        initrd.as_ref().map_or(0, Vec::len),
        config.as_ref().map_or(0, Vec::len)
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

fn cluster_offset(cluster: u32) -> usize {
    let sector = FIRST_DATA_SECTOR + (cluster - 2) * SECTORS_PER_CLUSTER;
    sector as usize * SECTOR_SIZE
}

/// Write a protective-style MBR with a single FAT16 EFI System Partition (0xEF).
fn write_mbr(mbr: &mut [u8]) {
    let entry = &mut mbr[446..462];
    entry[0] = 0x80;
    entry[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    entry[4] = 0xEF;
    entry[5..8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    entry[8..12].copy_from_slice(&PART_START_LBA.to_le_bytes());
    entry[12..16].copy_from_slice(&PART_SECTORS.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
}

/// FAT16 boot sector with a spec-compliant BPB (TotSec32 = 65536).
fn write_boot_sector(part: &mut [u8]) {
    let s = sector_mut(part, 0);
    s[0] = 0xEB;
    s[1] = 0x3C;
    s[2] = 0x90;
    s[3..11].copy_from_slice(b"MSWIN4.1");
    s[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    s[13] = SECTORS_PER_CLUSTER as u8;
    s[14..16].copy_from_slice(&1u16.to_le_bytes());
    s[16] = NUM_FATS as u8;
    s[17..19].copy_from_slice(&ROOT_ENTRIES.to_le_bytes());
    s[19..21].copy_from_slice(&0u16.to_le_bytes()); // TotSec16 = 0 (>= 65536)
    s[21] = 0xF8;
    s[22..24].copy_from_slice(&(FAT_SECTORS as u16).to_le_bytes());
    s[24..26].copy_from_slice(&63u16.to_le_bytes());
    s[26..28].copy_from_slice(&255u16.to_le_bytes());
    s[28..32].copy_from_slice(&PART_START_LBA.to_le_bytes());
    s[32..36].copy_from_slice(&PART_SECTORS.to_le_bytes()); // TotSec32
    s[36] = 0x80;
    s[37] = 0;
    s[38] = 0x29;
    s[39..43].copy_from_slice(&0x00BA_2626u32.to_le_bytes());
    s[43..54].copy_from_slice(b"BARESWAP   ");
    s[54..62].copy_from_slice(b"FAT16   ");
    s[510] = 0x55;
    s[511] = 0xAA;
}

fn fat16_put(fat: &mut [u8], i: usize, value: u16) {
    let off = i * 2;
    fat[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_chain(fat: &mut [u8], first: u32, count: u32) {
    for i in 0..count {
        let cluster = first + i;
        let value = if i + 1 == count {
            0xFFFF
        } else {
            (cluster + 1) as u16
        };
        fat16_put(fat, cluster as usize, value);
    }
}

#[allow(clippy::too_many_arguments)]
fn write_fats(
    part: &mut [u8],
    has_bareswap_dir: bool,
    efi_first: u32,
    efi_clusters: u32,
    kernel_first: u32,
    kernel_clusters: u32,
    initrd_first: u32,
    initrd_clusters: u32,
) {
    let fat_bytes = (FAT_SECTORS as usize) * SECTOR_SIZE;
    let mut fat = vec![0u8; fat_bytes];

    fat16_put(&mut fat, 0, 0xFFF8);
    fat16_put(&mut fat, 1, 0xFFFF);
    fat16_put(&mut fat, 2, 0xFFFF); // EFI/
    fat16_put(&mut fat, 3, 0xFFFF); // EFI/BOOT/
    if has_bareswap_dir {
        fat16_put(&mut fat, 4, 0xFFFF); // EFI/BARESWAP/
    }
    write_chain(&mut fat, efi_first, efi_clusters);
    write_chain(&mut fat, kernel_first, kernel_clusters);
    write_chain(&mut fat, initrd_first, initrd_clusters);

    for f in 0..NUM_FATS {
        let start = (1 + f * FAT_SECTORS) as usize * SECTOR_SIZE;
        part[start..start + fat_bytes].copy_from_slice(&fat);
    }
}

/// Append a cluster chain to both FAT copies (used for files added after
/// [`write_fats`]).
fn write_chain_both_fats(part: &mut [u8], first: u32, count: u32) {
    for f in 0..NUM_FATS {
        let start = (1 + f * FAT_SECTORS) as usize * SECTOR_SIZE;
        let fat_bytes = (FAT_SECTORS as usize) * SECTOR_SIZE;
        write_chain(&mut part[start..start + fat_bytes], first, count);
    }
}

/// Checksum of an 8.3 short name used by VFAT long-file-name entries.
fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short
        .iter()
        .fold(0u8, |sum, &c| ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(c))
}

/// Single VFAT long-file-name entry for names of up to 13 UCS-2 characters.
fn lfn_entry(name: &str, short: &[u8; 11]) -> [u8; 32] {
    let mut units = [0xFFFFu16; 13];
    let chars: Vec<u16> = name.encode_utf16().collect();
    assert!(chars.len() <= 13, "LFN longer than one entry");
    units[..chars.len()].copy_from_slice(&chars);
    if chars.len() < 13 {
        units[chars.len()] = 0x0000;
    }
    let mut e = [0u8; 32];
    e[0] = 0x41; // sequence 1 | last-entry flag
    e[11] = 0x0F; // LFN attribute
    e[13] = lfn_checksum(short);
    let slots = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (u, &off) in units.iter().zip(slots.iter()) {
        e[off..off + 2].copy_from_slice(&u.to_le_bytes());
    }
    e
}

fn dir_entry(name: &[u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[26..28].copy_from_slice(&cluster.to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

fn name83(base: &[u8], ext: &[u8]) -> [u8; 11] {
    let mut n = [b' '; 11];
    n[..base.len()].copy_from_slice(base);
    n[8..8 + ext.len()].copy_from_slice(ext);
    n
}

fn write_root_dir(part: &mut [u8]) {
    let s = sector_mut(part, FIRST_ROOT_SECTOR);
    let e = dir_entry(&name83(b"EFI", b""), 0x10, 2, 0);
    s[..32].copy_from_slice(&e);
}

fn write_efi_dir(part: &mut [u8], has_kernel: bool) {
    let off = cluster_offset(2);
    let s = &mut part[off..off + CLUSTER_SIZE];
    s[..32].copy_from_slice(&dir_entry(&name83(b".", b""), 0x10, 2, 0));
    s[32..64].copy_from_slice(&dir_entry(&name83(b"..", b""), 0x10, 0, 0));
    s[64..96].copy_from_slice(&dir_entry(&name83(b"BOOT", b""), 0x10, 3, 0));
    if has_kernel {
        s[96..128].copy_from_slice(&dir_entry(&name83(b"BARESWAP", b""), 0x10, 4, 0));
    }
}

fn write_boot_dir(part: &mut [u8], first_cluster: u16, file_size: u32) {
    let off = cluster_offset(3);
    let s = &mut part[off..off + CLUSTER_SIZE];
    s[..32].copy_from_slice(&dir_entry(&name83(b".", b""), 0x10, 3, 0));
    s[32..64].copy_from_slice(&dir_entry(&name83(b"..", b""), 0x10, 2, 0));
    let clus = if file_size > 0 { first_cluster } else { 0 };
    s[64..96].copy_from_slice(&dir_entry(&name83(b"BOOTX64", b"EFI"), 0x20, clus, file_size));
}

fn write_bareswap_dir(
    part: &mut [u8],
    kernel: Option<(u16, u32)>,
    initrd: Option<(u16, u32)>,
    config: Option<(u16, u32)>,
) {
    let off = cluster_offset(4);
    let s = &mut part[off..off + CLUSTER_SIZE];
    s[..32].copy_from_slice(&dir_entry(&name83(b".", b""), 0x10, 4, 0));
    s[32..64].copy_from_slice(&dir_entry(&name83(b"..", b""), 0x10, 2, 0));
    let mut pos = 64usize;
    if let Some((first_cluster, file_size)) = kernel {
        let clus = if file_size > 0 { first_cluster } else { 0 };
        s[pos..pos + 32].copy_from_slice(&dir_entry(&name83(b"VMLINUZ", b""), 0x20, clus, file_size));
        pos += 32;
    }
    if let Some((first_cluster, file_size)) = initrd {
        let clus = if file_size > 0 { first_cluster } else { 0 };
        s[pos..pos + 32].copy_from_slice(&dir_entry(&name83(b"INITRD", b""), 0x20, clus, file_size));
        pos += 32;
    }
    if let Some((first_cluster, file_size)) = config {
        let clus = if file_size > 0 { first_cluster } else { 0 };
        let short = name83(b"CONFIG~1", b"JSO");
        s[pos..pos + 32].copy_from_slice(&lfn_entry("config.json", &short));
        pos += 32;
        s[pos..pos + 32].copy_from_slice(&dir_entry(&short, 0x20, clus, file_size));
    }
}

fn write_cluster_data(part: &mut [u8], first_cluster: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let start = cluster_offset(first_cluster);
    part[start..start + data.len()].copy_from_slice(data);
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

    #[test]
    fn builds_valid_32mib_fat16_with_optional_vmlinuz_and_initrd() {
        let efi = vec![0x4Du8; 5000];
        let kern = vec![0x5Au8; 9000];
        let initrd = vec![0xA5u8; 4096];
        let img = build_esp_image(&efi, Some(&kern), Some(&initrd), None).unwrap();
        assert_eq!(img.len(), (TOTAL_IMAGE_SECTORS as usize) * SECTOR_SIZE);
        assert_eq!(img[446 + 4], 0xEF);
        assert_eq!(img[510], 0x55);
        assert_eq!(img[511], 0xAA);

        let part = &img[SECTOR_SIZE..];
        assert_eq!(&part[54..62], b"FAT16   ");
        assert_eq!(read_u32(part, 32), PART_SECTORS);
        assert_eq!(fat_entry(part, 2), 0xFFFF);
        assert_eq!(fat_entry(part, 3), 0xFFFF);
        assert_eq!(fat_entry(part, 4), 0xFFFF);
        assert_eq!(fat_entry(part, 5), 6);
        assert_eq!(fat_entry(part, 6), 0xFFFF);
        assert_eq!(fat_entry(part, 7), 8);
        assert_eq!(fat_entry(part, 8), 9);
        assert_eq!(fat_entry(part, 9), 0xFFFF);
        assert_eq!(fat_entry(part, 10), 0xFFFF);
    }

    #[test]
    fn writes_config_json_with_lfn_entry() {
        let efi = vec![0x4Du8; 100];
        let cfg = br#"{"protection":{"demo_mode":true}}"#;
        let img = build_esp_image(&efi, None, None, Some(cfg)).unwrap();
        let part = &img[SECTOR_SIZE..];
        // EFI first cluster 5 (1 cluster), config at cluster 6.
        assert_eq!(fat_entry(part, 4), 0xFFFF, "BARESWAP dir");
        assert_eq!(fat_entry(part, 6), 0xFFFF, "config chain");
        let dir = &part[cluster_offset(4)..cluster_offset(4) + CLUSTER_SIZE];
        assert_eq!(dir[64], 0x41);
        assert_eq!(dir[64 + 11], 0x0F);
        let short = name83(b"CONFIG~1", b"JSO");
        assert_eq!(dir[64 + 13], lfn_checksum(&short));
        assert_eq!(&dir[96..107], &short);
        assert_eq!(read_u32(dir, 96 + 28), cfg.len() as u32);
        let data = &part[cluster_offset(6)..cluster_offset(6) + cfg.len()];
        assert_eq!(data, cfg);
    }
}
