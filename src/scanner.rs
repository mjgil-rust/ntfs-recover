use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, info, warn};
use rayon::prelude::*;

use crate::parser::boot_sector::{parse_boot_sector, BootSector};
use crate::parser::mft_record::{has_file_signature, parse_mft_record, validate_mft_record};
use crate::types::{ScanResult, ScannedRecord};

// ── Constants ───────────────────────────────────────────────────────────────

const CHUNK_SIZE: usize = 64 * 1024 * 1024;
const DEFAULT_RECORD_SIZE: u32 = 1024;
const DEFAULT_SECTOR_SIZE: u16 = 512;
const FLUSH_INTERVAL: u64 = 1024 * 1024 * 1024;

// ── Scan file format (v3) ───────────────────────────────────────────────────
//
//  Header (64 bytes):
//    [0..8]    magic: b"RNTFS003"
//    [8..10]   sector_size: u16 LE
//    [10..14]  cluster_size: u32 LE
//    [14..18]  mft_record_size: u32 LE
//    [18..26]  last_scanned_offset: u64 LE
//    [26..34]  device_size: u64 LE
//    [34..38]  total_records: u32 LE
//    [38..46]  mft_start_offset: u64 LE
//    [46..64]  reserved
//
//  Body: length-prefixed bincode batches of Vec<ScannedRecord>.

const SCAN_MAGIC: &[u8; 8] = b"RNTFS003";
const SCAN_MAGIC_V2: &[u8; 8] = b"RNTFS002";
const HEADER_SIZE: u64 = 64;
const OFF_LAST_SCANNED: u64 = 18;
const OFF_TOTAL_RECORDS: u64 = 34;
const OFF_MFT_START: u64 = 38;

struct ResumeState {
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    mft_start_offset: u64,
    last_scanned_offset: u64,
    device_size: u64,
    total_records: u32,
    records: Vec<ScannedRecord>,
}

// ── Boot sector ─────────────────────────────────────────────────────────────

pub fn read_boot_sector(path: &Path) -> Result<Option<BootSector>> {
    let mut file = File::open(path).context("failed to open device/image")?;
    let mut buf = vec![0u8; 512];
    file.read_exact(&mut buf)
        .context("failed to read boot sector")?;
    match parse_boot_sector(&buf) {
        Ok(bs) => {
            info!(
                "Boot sector: sector_size={}, cluster_size={}, mft_record_size={}, mft_start_cluster={}",
                bs.bytes_per_sector, bs.cluster_size, bs.mft_record_size, bs.mft_start_cluster
            );
            Ok(Some(bs))
        }
        Err(e) => {
            warn!("Could not parse boot sector: {} — using defaults", e);
            Ok(None)
        }
    }
}

fn get_device_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path).context("failed to open device/image")?;
    let size = f.seek(SeekFrom::End(0))?;
    if size == 0 {
        anyhow::bail!("Device/image reports size 0 — check permissions or path");
    }
    Ok(size)
}

// ── Phase 1: Scan ───────────────────────────────────────────────────────────

pub fn scan_device(
    device_path: &Path,
    scan_file: &Path,
    cluster_size_override: Option<u32>,
    threads: usize,
) -> Result<ScanResult> {
    let boot_sector = read_boot_sector(device_path)?;

    let sector_size = boot_sector
        .as_ref()
        .map(|bs| bs.bytes_per_sector)
        .unwrap_or(DEFAULT_SECTOR_SIZE);
    let cluster_size = cluster_size_override
        .or(boot_sector.as_ref().map(|bs| bs.cluster_size))
        .unwrap_or(4096);
    let record_size = boot_sector
        .as_ref()
        .map(|bs| bs.mft_record_size)
        .unwrap_or(DEFAULT_RECORD_SIZE);
    let mft_start_offset = boot_sector
        .as_ref()
        .map(|bs| bs.mft_start_cluster * cluster_size as u64)
        .unwrap_or(0);

    let device_size = get_device_size(device_path)?;

    info!(
        "Scan parameters: sector_size={}, cluster_size={}, record_size={}, mft_start={:#x}",
        sector_size, cluster_size, record_size, mft_start_offset
    );
    info!(
        "Device/image size: {} bytes ({:.2} GB)",
        device_size,
        device_size as f64 / (1024.0 * 1024.0 * 1024.0)
    );

    let (start_offset, mut all_records, mut scan_out) = match try_resume(
        scan_file,
        device_size,
        sector_size,
        cluster_size,
        record_size,
        mft_start_offset,
    ) {
        Ok(resume) => {
            info!(
                "Resuming scan from offset {:#x} ({:.2} GB) — {} records already saved",
                resume.last_scanned_offset,
                resume.last_scanned_offset as f64 / (1024.0 * 1024.0 * 1024.0),
                resume.total_records
            );
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(scan_file)
                .context("failed to reopen scan file for appending")?;
            (resume.last_scanned_offset, resume.records, f)
        }
        Err(e) => {
            if scan_file.exists() {
                info!("Cannot resume ({}), starting fresh scan", e);
            }
            let f = create_scan_file(
                scan_file,
                sector_size,
                cluster_size,
                record_size,
                device_size,
                mft_start_offset,
            )?;
            (0u64, Vec::new(), f)
        }
    };

    scan_out.seek(SeekFrom::End(0))?;

    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global()
        .ok();

    let pb = ProgressBar::new(device_size);
    pb.set_position(start_offset);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}")
            .unwrap()
            .progress_chars("#>-"),
    );

    if start_offset >= device_size {
        pb.finish_with_message(format!(
            "Scan already complete: {} MFT records",
            all_records.len()
        ));
        return Ok(ScanResult {
            sector_size,
            cluster_size,
            mft_record_size: record_size,
            mft_start_offset,
            records: all_records,
        });
    }

    let record_sz = record_size as usize;
    let mut device = File::open(device_path)?;
    let mut chunk_offset = start_offset;
    let mut pending_records: Vec<ScannedRecord> = Vec::new();
    let mut last_flush_offset = start_offset;

    loop {
        if chunk_offset >= device_size {
            break;
        }

        let remaining = (device_size - chunk_offset) as usize;
        let read_size = remaining.min(CHUNK_SIZE);

        device.seek(SeekFrom::Start(chunk_offset))?;
        let mut chunk = vec![0u8; read_size];
        let bytes_read = device.read(&mut chunk)?;
        if bytes_read == 0 {
            break;
        }
        chunk.truncate(bytes_read);

        let sub_chunk_size = 1024 * 1024;
        let results: Vec<Vec<ScannedRecord>> = chunk
            .par_chunks(sub_chunk_size)
            .enumerate()
            .map(|(sub_idx, sub_chunk)| {
                let sub_offset = chunk_offset + (sub_idx * sub_chunk_size) as u64;
                scan_chunk(sub_chunk, sub_offset, record_sz, sector_size as usize, mft_start_offset)
            })
            .collect();

        for sub_records in results {
            pending_records.extend(sub_records);
        }

        chunk_offset += bytes_read as u64;
        pb.set_position(chunk_offset);

        if chunk_offset - last_flush_offset >= FLUSH_INTERVAL || chunk_offset >= device_size {
            if !pending_records.is_empty() {
                let count = pending_records.len();
                all_records.extend(pending_records.drain(..));
                flush_batch(
                    &mut scan_out,
                    &all_records[all_records.len() - count..],
                    chunk_offset,
                    all_records.len() as u32,
                )?;
                pb.set_message(format!("{} records", all_records.len()));
            } else {
                update_header_offset(&mut scan_out, chunk_offset, all_records.len() as u32)?;
            }
            last_flush_offset = chunk_offset;
        }
    }

    if !pending_records.is_empty() {
        let count = pending_records.len();
        all_records.extend(pending_records.drain(..));
        flush_batch(
            &mut scan_out,
            &all_records[all_records.len() - count..],
            chunk_offset,
            all_records.len() as u32,
        )?;
    } else {
        update_header_offset(&mut scan_out, device_size, all_records.len() as u32)?;
    }

    pb.finish_with_message(format!("Found {} MFT records", all_records.len()));
    info!("Scan complete: {} records found", all_records.len());

    Ok(ScanResult {
        sector_size,
        cluster_size,
        mft_record_size: record_size,
        mft_start_offset,
        records: all_records,
    })
}

// ── Chunk scanner ───────────────────────────────────────────────────────────

fn scan_chunk(
    chunk: &[u8],
    base_offset: u64,
    record_size: usize,
    sector_size: usize,
    mft_start_offset: u64,
) -> Vec<ScannedRecord> {
    let mut records = Vec::new();
    let mut pos = 0;

    while pos + record_size <= chunk.len() {
        let slice = &chunk[pos..pos + record_size];

        if has_file_signature(slice) && validate_mft_record(slice) {
            let mut raw = slice.to_vec();
            match parse_mft_record(&mut raw, sector_size) {
                Ok(header) => {
                    let disk_offset = base_offset + pos as u64;

                    // Resolve MFT record number.
                    // On corrupted drives, the 0x2C field is often wrong
                    // (e.g., record at MFT position 323607 has 0x2C=3).
                    // ALWAYS prefer positional computation when the record
                    // falls within the MFT region. Only use 0x2C for records
                    // found outside the MFT (scattered fragments).
                    let mft_num = if mft_start_offset > 0
                        && disk_offset >= mft_start_offset
                    {
                        (disk_offset - mft_start_offset) / record_size as u64
                    } else if header.mft_record_number != 0 {
                        header.mft_record_number as u64
                    } else {
                        disk_offset / record_size as u64
                    };

                    records.push(ScannedRecord {
                        disk_offset,
                        mft_record_number: mft_num,
                        sequence_number: header.sequence_number,
                        flags: header.flags,
                        base_record: header.base_record_number(),
                        raw_data: raw,
                    });
                }
                Err(e) => {
                    debug!(
                        "Failed to parse MFT record at offset {:#x}: {}",
                        base_offset + pos as u64,
                        e
                    );
                }
            }
        }

        pos += record_size;
    }

    records
}

// ── Scan file I/O ───────────────────────────────────────────────────────────

fn create_scan_file(
    path: &Path,
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    device_size: u64,
    mft_start_offset: u64,
) -> Result<File> {
    let mut f = File::create(path).context("failed to create scan file")?;
    let mut header = [0u8; HEADER_SIZE as usize];
    header[0..8].copy_from_slice(SCAN_MAGIC);
    header[8..10].copy_from_slice(&sector_size.to_le_bytes());
    header[10..14].copy_from_slice(&cluster_size.to_le_bytes());
    header[14..18].copy_from_slice(&mft_record_size.to_le_bytes());
    header[26..34].copy_from_slice(&device_size.to_le_bytes());
    header[38..46].copy_from_slice(&mft_start_offset.to_le_bytes());
    f.write_all(&header)?;
    f.flush()?;
    info!("Created scan file: {}", path.display());
    Ok(f)
}

fn flush_batch(
    f: &mut File,
    batch: &[ScannedRecord],
    scanned_offset: u64,
    total_records: u32,
) -> Result<()> {
    f.seek(SeekFrom::End(0))?;
    let blob =
        bincode::serialize(&batch.to_vec()).context("failed to serialize record batch")?;
    let batch_len = blob.len() as u64;
    f.write_all(&batch_len.to_le_bytes())?;
    f.write_all(&blob)?;
    update_header_offset(f, scanned_offset, total_records)?;
    debug!(
        "Flushed {} records (offset {:#x}, {} total)",
        batch.len(),
        scanned_offset,
        total_records
    );
    Ok(())
}

fn update_header_offset(f: &mut File, scanned_offset: u64, total_records: u32) -> Result<()> {
    f.seek(SeekFrom::Start(OFF_LAST_SCANNED))?;
    f.write_all(&scanned_offset.to_le_bytes())?;
    f.seek(SeekFrom::Start(OFF_TOTAL_RECORDS))?;
    f.write_all(&total_records.to_le_bytes())?;
    f.flush()?;
    Ok(())
}

fn try_resume(
    path: &Path,
    device_size: u64,
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    mft_start_offset: u64,
) -> Result<ResumeState> {
    if !path.exists() {
        anyhow::bail!("no scan file");
    }

    let mut f = File::open(path).context("failed to open scan file")?;
    let mut header = [0u8; HEADER_SIZE as usize];
    f.read_exact(&mut header)
        .context("scan file too small for header")?;

    // Accept both v2 and v3 magic for resume.
    let is_v3 = &header[0..8] == SCAN_MAGIC;
    let is_v2 = &header[0..8] == SCAN_MAGIC_V2;
    if !is_v3 && !is_v2 {
        anyhow::bail!("scan file has wrong magic (old format or corrupt)");
    }

    let file_sector_size = u16::from_le_bytes([header[8], header[9]]);
    let file_cluster_size = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
    let file_mft_record_size =
        u32::from_le_bytes([header[14], header[15], header[16], header[17]]);
    let last_scanned_offset = u64::from_le_bytes(header[18..26].try_into().unwrap());
    let file_device_size = u64::from_le_bytes(header[26..34].try_into().unwrap());
    let total_records = u32::from_le_bytes([header[34], header[35], header[36], header[37]]);
    let file_mft_start = if is_v3 {
        u64::from_le_bytes(header[38..46].try_into().unwrap())
    } else {
        0
    };

    if file_device_size != device_size {
        anyhow::bail!(
            "device size mismatch: scan file has {}, device is {}",
            file_device_size,
            device_size
        );
    }
    if file_sector_size != sector_size
        || file_cluster_size != cluster_size
        || file_mft_record_size != mft_record_size
    {
        anyhow::bail!("scan parameters mismatch");
    }
    // If v2 file, mft_start won't match — that's okay, we can still resume
    // but record numbers from old batches may use old numbering.
    // For v3, validate mft_start matches.
    if is_v3 && file_mft_start != mft_start_offset {
        anyhow::bail!("mft_start_offset mismatch");
    }

    let records = read_all_batches(&mut f)?;

    info!(
        "Read {} records from scan file (header says {})",
        records.len(),
        total_records
    );

    Ok(ResumeState {
        sector_size: file_sector_size,
        cluster_size: file_cluster_size,
        mft_record_size: file_mft_record_size,
        mft_start_offset: file_mft_start,
        last_scanned_offset,
        device_size: file_device_size,
        total_records,
        records,
    })
}

/// Read all record batches from an open scan file (positioned after header).
fn read_all_batches(f: &mut File) -> Result<Vec<ScannedRecord>> {
    let mut records: Vec<ScannedRecord> = Vec::new();
    loop {
        let mut len_buf = [0u8; 8];
        match f.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => {
                warn!(
                    "Truncated batch in scan file, using {} records read so far",
                    records.len()
                );
                break;
            }
        }

        let batch_len = u64::from_le_bytes(len_buf);
        if batch_len == 0 || batch_len > 1_000_000_000 {
            warn!("Invalid batch length {}, stopping read", batch_len);
            break;
        }

        let mut blob = vec![0u8; batch_len as usize];
        match f.read_exact(&mut blob) {
            Ok(()) => {}
            Err(_) => {
                warn!(
                    "Truncated batch data, using {} records read so far",
                    records.len()
                );
                break;
            }
        }

        match bincode::deserialize::<Vec<ScannedRecord>>(&blob) {
            Ok(batch) => records.extend(batch),
            Err(e) => {
                warn!("Failed to deserialize batch: {}, stopping", e);
                break;
            }
        }
    }
    Ok(records)
}

/// Load scan results from a scan file.
///
/// Handles v3, v2, and legacy (raw bincode) formats.
pub fn load_scan(path: &Path) -> Result<ScanResult> {
    let mut f = File::open(path).context("failed to read scan file")?;

    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).context("scan file too small")?;

    let is_v3 = &magic == SCAN_MAGIC;
    let is_v2 = &magic == SCAN_MAGIC_V2;

    if is_v3 || is_v2 {
        f.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; HEADER_SIZE as usize];
        f.read_exact(&mut header)?;

        let sector_size = u16::from_le_bytes([header[8], header[9]]);
        let cluster_size = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
        let mft_record_size =
            u32::from_le_bytes([header[14], header[15], header[16], header[17]]);
        let last_scanned = u64::from_le_bytes(header[18..26].try_into().unwrap());
        let device_size = u64::from_le_bytes(header[26..34].try_into().unwrap());
        let mft_start_offset = if is_v3 {
            u64::from_le_bytes(header[38..46].try_into().unwrap())
        } else {
            0
        };

        let records = read_all_batches(&mut f)?;

        let complete = if device_size > 0 {
            if last_scanned >= device_size {
                "complete".to_string()
            } else {
                format!("{:.1}% scanned", last_scanned as f64 / device_size as f64 * 100.0)
            }
        } else {
            "unknown".to_string()
        };

        info!(
            "Loaded scan: {} records, cluster_size={}, {}",
            records.len(),
            cluster_size,
            complete
        );

        Ok(ScanResult {
            sector_size,
            cluster_size,
            mft_record_size,
            mft_start_offset,
            records,
        })
    } else {
        // Legacy format.
        info!("Detected legacy scan format, reading...");
        f.seek(SeekFrom::Start(0))?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        let result: ScanResult =
            bincode::deserialize(&data).context("failed to deserialize legacy scan file")?;
        info!(
            "Loaded legacy scan: {} records, cluster_size={}",
            result.records.len(),
            result.cluster_size
        );
        Ok(result)
    }
}
