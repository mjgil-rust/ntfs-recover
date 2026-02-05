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

/// Default chunk size for reading: 64 MB.
const CHUNK_SIZE: usize = 64 * 1024 * 1024;

/// Default MFT record size.
const DEFAULT_RECORD_SIZE: u32 = 1024;

/// Default sector size.
const DEFAULT_SECTOR_SIZE: u16 = 512;

/// Flush to disk every 1 GB of device bytes scanned.
const FLUSH_INTERVAL: u64 = 1024 * 1024 * 1024;

// ── Scan file format ────────────────────────────────────────────────────────
//
//  Header (64 bytes, fixed):
//    [0..8]    magic: b"RNTFS002"
//    [8..10]   sector_size: u16 LE
//    [10..14]  cluster_size: u32 LE
//    [14..18]  mft_record_size: u32 LE
//    [18..26]  last_scanned_offset: u64 LE  (updated in-place on each flush)
//    [26..34]  device_size: u64 LE
//    [34..38]  total_records: u32 LE        (updated in-place on each flush)
//    [38..64]  reserved (zeros)
//
//  Body (appended batches):
//    Each batch:
//      batch_byte_len: u64 LE   (byte count of the bincode blob that follows)
//      bincode(Vec<ScannedRecord>)
//
//  Resume: read header → last_scanned_offset → seek device there → append.
//  Load:   read header → read batches until EOF → assemble ScanResult.
//

const SCAN_MAGIC: &[u8; 8] = b"RNTFS002";
const HEADER_SIZE: u64 = 64;

// Header field offsets.
const OFF_SECTOR_SIZE: u64 = 8;
const OFF_CLUSTER_SIZE: u64 = 10;
const OFF_MFT_RECORD_SIZE: u64 = 14;
const OFF_LAST_SCANNED: u64 = 18;
const OFF_DEVICE_SIZE: u64 = 26;
const OFF_TOTAL_RECORDS: u64 = 34;

/// State read back from an existing scan file for resume.
struct ResumeState {
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    last_scanned_offset: u64,
    device_size: u64,
    total_records: u32,
    records: Vec<ScannedRecord>,
}

/// Try to read the NTFS boot sector from the device/image.
pub fn read_boot_sector(path: &Path) -> Result<Option<BootSector>> {
    let mut file = File::open(path).context("failed to open device/image")?;
    let mut buf = vec![0u8; 512];
    file.read_exact(&mut buf).context("failed to read boot sector")?;
    match parse_boot_sector(&buf) {
        Ok(bs) => {
            info!(
                "Boot sector: sector_size={}, cluster_size={}, mft_record_size={}",
                bs.bytes_per_sector, bs.cluster_size, bs.mft_record_size
            );
            Ok(Some(bs))
        }
        Err(e) => {
            warn!("Could not parse boot sector: {} — using defaults", e);
            Ok(None)
        }
    }
}

/// Get the size of a file or block device.
fn get_device_size(path: &Path) -> Result<u64> {
    let mut f = File::open(path).context("failed to open device/image")?;
    let size = f.seek(SeekFrom::End(0))?;
    if size == 0 {
        anyhow::bail!("Device/image reports size 0 — check permissions or path");
    }
    Ok(size)
}

// ── Phase 1: Scan ───────────────────────────────────────────────────────────

/// Phase 1: Scan the entire device/image for MFT records.
///
/// Writes results incrementally to `scan_file`. If the scan file already
/// exists with a partial scan from the same device, resumes from where it
/// left off.
pub fn scan_device(
    device_path: &Path,
    scan_file: &Path,
    cluster_size_override: Option<u32>,
    threads: usize,
) -> Result<ScanResult> {
    // Read boot sector for parameters.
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

    let device_size = get_device_size(device_path)?;

    info!(
        "Scan parameters: sector_size={}, cluster_size={}, record_size={}",
        sector_size, cluster_size, record_size
    );
    info!(
        "Device/image size: {} bytes ({:.2} GB)",
        device_size,
        device_size as f64 / (1024.0 * 1024.0 * 1024.0)
    );

    // Try to resume from an existing scan file.
    let (start_offset, mut all_records, mut scan_out) =
        match try_resume(scan_file, device_size, sector_size, cluster_size, record_size) {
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
                )?;
                (0u64, Vec::new(), f)
            }
        };

    // Seek scan output file to end for appending.
    scan_out.seek(SeekFrom::End(0))?;

    // Configure thread pool.
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global()
        .ok();

    // Progress bar.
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

        // Parallel scan of sub-chunks.
        let sub_chunk_size = 1024 * 1024;
        let results: Vec<Vec<ScannedRecord>> = chunk
            .par_chunks(sub_chunk_size)
            .enumerate()
            .map(|(sub_idx, sub_chunk)| {
                let sub_offset = chunk_offset + (sub_idx * sub_chunk_size) as u64;
                scan_chunk(sub_chunk, sub_offset, record_sz, sector_size as usize)
            })
            .collect();

        for sub_records in results {
            pending_records.extend(sub_records);
        }

        chunk_offset += bytes_read as u64;
        pb.set_position(chunk_offset);

        // Flush if we've scanned enough since last flush.
        if chunk_offset - last_flush_offset >= FLUSH_INTERVAL || chunk_offset >= device_size {
            if !pending_records.is_empty() {
                let count = pending_records.len();
                all_records.extend(pending_records.drain(..));
                flush_batch(&mut scan_out, &all_records[all_records.len() - count..], chunk_offset, all_records.len() as u32)?;
                pb.set_message(format!("{} records", all_records.len()));
            } else {
                // No new records, but still update the offset so resume skips this region.
                update_header_offset(&mut scan_out, chunk_offset, all_records.len() as u32)?;
            }
            last_flush_offset = chunk_offset;
        }
    }

    // Final flush of any remaining.
    if !pending_records.is_empty() {
        let count = pending_records.len();
        all_records.extend(pending_records.drain(..));
        flush_batch(&mut scan_out, &all_records[all_records.len() - count..], chunk_offset, all_records.len() as u32)?;
    } else {
        update_header_offset(&mut scan_out, device_size, all_records.len() as u32)?;
    }

    pb.finish_with_message(format!("Found {} MFT records", all_records.len()));
    info!("Scan complete: {} records found", all_records.len());

    Ok(ScanResult {
        sector_size,
        cluster_size,
        mft_record_size: record_size,
        records: all_records,
    })
}

// ── Scan file I/O ───────────────────────────────────────────────────────────

/// Create a new scan file and write the header.
fn create_scan_file(
    path: &Path,
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    device_size: u64,
) -> Result<File> {
    let mut f = File::create(path).context("failed to create scan file")?;
    let mut header = [0u8; HEADER_SIZE as usize];

    header[0..8].copy_from_slice(SCAN_MAGIC);
    header[8..10].copy_from_slice(&sector_size.to_le_bytes());
    header[10..14].copy_from_slice(&cluster_size.to_le_bytes());
    header[14..18].copy_from_slice(&mft_record_size.to_le_bytes());
    // last_scanned_offset = 0
    header[26..34].copy_from_slice(&device_size.to_le_bytes());
    // total_records = 0

    f.write_all(&header)?;
    f.flush()?;
    info!("Created scan file: {}", path.display());
    Ok(f)
}

/// Append a batch of records and update the header.
fn flush_batch(
    f: &mut File,
    batch: &[ScannedRecord],
    scanned_offset: u64,
    total_records: u32,
) -> Result<()> {
    // Seek to end for appending.
    f.seek(SeekFrom::End(0))?;

    // Serialize the batch.
    let blob = bincode::serialize(&batch.to_vec())
        .context("failed to serialize record batch")?;
    let batch_len = blob.len() as u64;

    // Write: batch_byte_len + blob.
    f.write_all(&batch_len.to_le_bytes())?;
    f.write_all(&blob)?;

    // Update header fields.
    update_header_offset(f, scanned_offset, total_records)?;

    debug!(
        "Flushed {} records (offset {:#x}, {} total)",
        batch.len(),
        scanned_offset,
        total_records
    );
    Ok(())
}

/// Update the last_scanned_offset and total_records in the header.
fn update_header_offset(f: &mut File, scanned_offset: u64, total_records: u32) -> Result<()> {
    f.seek(SeekFrom::Start(OFF_LAST_SCANNED))?;
    f.write_all(&scanned_offset.to_le_bytes())?;

    f.seek(SeekFrom::Start(OFF_TOTAL_RECORDS))?;
    f.write_all(&total_records.to_le_bytes())?;

    f.flush()?;
    Ok(())
}

/// Try to read an existing scan file for resume.
fn try_resume(
    path: &Path,
    device_size: u64,
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
) -> Result<ResumeState> {
    if !path.exists() {
        anyhow::bail!("no scan file");
    }

    let mut f = File::open(path).context("failed to open scan file")?;
    let mut header = [0u8; HEADER_SIZE as usize];
    f.read_exact(&mut header)
        .context("scan file too small for header")?;

    // Validate magic.
    if &header[0..8] != SCAN_MAGIC {
        // Check for old format magic or just invalid.
        anyhow::bail!("scan file has wrong magic (old format or corrupt)");
    }

    // Read header fields.
    let file_sector_size = u16::from_le_bytes([header[8], header[9]]);
    let file_cluster_size = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
    let file_mft_record_size =
        u32::from_le_bytes([header[14], header[15], header[16], header[17]]);
    let last_scanned_offset = u64::from_le_bytes(
        header[18..26].try_into().unwrap(),
    );
    let file_device_size = u64::from_le_bytes(
        header[26..34].try_into().unwrap(),
    );
    let total_records = u32::from_le_bytes([header[34], header[35], header[36], header[37]]);

    // Validate: parameters must match (same device, same settings).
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
        anyhow::bail!("scan parameters mismatch (sector/cluster/record size differs)");
    }

    // Read all batches.
    let mut records: Vec<ScannedRecord> = Vec::new();
    loop {
        let mut len_buf = [0u8; 8];
        match f.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => {
                warn!("Truncated batch in scan file, using {} records read so far", records.len());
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
                warn!("Truncated batch data, using {} records read so far", records.len());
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

    info!(
        "Read {} records from scan file (header says {})",
        records.len(),
        total_records
    );

    Ok(ResumeState {
        sector_size: file_sector_size,
        cluster_size: file_cluster_size,
        mft_record_size: file_mft_record_size,
        last_scanned_offset,
        device_size: file_device_size,
        total_records,
        records,
    })
}

/// Load scan results from a scan file.
///
/// Reads the incremental format (header + batches) and assembles a ScanResult.
/// Also handles the legacy single-blob format (RNTFS001 / raw bincode) for
/// backward compatibility.
pub fn load_scan(path: &Path) -> Result<ScanResult> {
    let mut f = File::open(path).context("failed to read scan file")?;

    // Peek at the first 8 bytes to determine format.
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .context("scan file too small")?;

    if &magic == SCAN_MAGIC {
        // New incremental format.
        f.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; HEADER_SIZE as usize];
        f.read_exact(&mut header)?;

        let sector_size = u16::from_le_bytes([header[8], header[9]]);
        let cluster_size =
            u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
        let mft_record_size =
            u32::from_le_bytes([header[14], header[15], header[16], header[17]]);
        let last_scanned = u64::from_le_bytes(header[18..26].try_into().unwrap());
        let device_size = u64::from_le_bytes(header[26..34].try_into().unwrap());

        // Read all batches.
        let mut records: Vec<ScannedRecord> = Vec::new();
        loop {
            let mut len_buf = [0u8; 8];
            match f.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }

            let batch_len = u64::from_le_bytes(len_buf);
            if batch_len == 0 || batch_len > 1_000_000_000 {
                break;
            }

            let mut blob = vec![0u8; batch_len as usize];
            match f.read_exact(&mut blob) {
                Ok(()) => {}
                Err(_) => break,
            }

            match bincode::deserialize::<Vec<ScannedRecord>>(&blob) {
                Ok(batch) => records.extend(batch),
                Err(_) => break,
            }
        }

        let complete = if device_size > 0 {
            let pct = last_scanned as f64 / device_size as f64 * 100.0;
            if last_scanned >= device_size {
                "complete".to_string()
            } else {
                format!("{:.1}% scanned", pct)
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
            records,
        })
    } else {
        // Legacy format: entire file is a single bincode(ScanResult).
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

// ── Chunk scanner ───────────────────────────────────────────────────────────

/// Scan a chunk of bytes for MFT records at `record_size`-aligned boundaries.
fn scan_chunk(
    chunk: &[u8],
    base_offset: u64,
    record_size: usize,
    sector_size: usize,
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
                    records.push(ScannedRecord {
                        disk_offset,
                        mft_record_number: header.mft_record_number as u64,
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
