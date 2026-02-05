use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, info, warn};
use rayon::prelude::*;

use crate::parser::boot_sector::{parse_boot_sector, BootSector};
use crate::parser::mft_record::{has_file_signature, parse_mft_record, validate_mft_record};
use crate::types::{ScanResult, ScannedRecord};

/// Default chunk size for reading: 64 MB.
const CHUNK_SIZE: usize = 64 * 1024 * 1024;

/// Default MFT record size.
const DEFAULT_RECORD_SIZE: u32 = 1024;

/// Default sector size.
const DEFAULT_SECTOR_SIZE: u16 = 512;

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

/// Phase 1: Scan the entire device/image for MFT records.
pub fn scan_device(
    path: &Path,
    cluster_size_override: Option<u32>,
    threads: usize,
) -> Result<ScanResult> {
    // Try to read boot sector for parameters.
    let boot_sector = read_boot_sector(path)?;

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

    info!(
        "Scan parameters: sector_size={}, cluster_size={}, record_size={}",
        sector_size, cluster_size, record_size
    );

    // Get device/file size. metadata().len() returns 0 for block devices,
    // so we seek to the end to determine the real size.
    let mut size_file = File::open(path).context("failed to open device/image")?;
    let file_size = size_file.seek(SeekFrom::End(0))?;
    if file_size == 0 {
        anyhow::bail!("Device/image reports size 0 — check permissions or path");
    }
    info!(
        "Device/image size: {} bytes ({:.2} GB)",
        file_size,
        file_size as f64 / (1024.0 * 1024.0 * 1024.0)
    );

    // Configure thread pool.
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global()
        .ok(); // Ignore error if already initialized.

    // Set up progress bar.
    let pb = ProgressBar::new(file_size);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}")
            .unwrap()
            .progress_chars("#>-"),
    );

    let record_sz = record_size as usize;
    let mut all_records: Vec<ScannedRecord> = Vec::new();

    // Read in large chunks and scan for FILE signatures.
    let mut file = File::open(path)?;
    let mut chunk_offset: u64 = 0;

    loop {
        if chunk_offset >= file_size {
            break;
        }

        let remaining = (file_size - chunk_offset) as usize;
        let read_size = remaining.min(CHUNK_SIZE);

        // Read chunk.
        file.seek(SeekFrom::Start(chunk_offset))?;
        let mut chunk = vec![0u8; read_size];
        let bytes_read = file.read(&mut chunk)?;
        if bytes_read == 0 {
            break;
        }
        chunk.truncate(bytes_read);

        // Scan chunk in parallel: divide into sub-chunks for parallel processing.
        let sub_chunk_size = 1024 * 1024; // 1 MB sub-chunks.
        let results: Vec<Vec<ScannedRecord>> = chunk
            .par_chunks(sub_chunk_size)
            .enumerate()
            .map(|(sub_idx, sub_chunk)| {
                let sub_offset = chunk_offset + (sub_idx * sub_chunk_size) as u64;
                scan_chunk(sub_chunk, sub_offset, record_sz, sector_size as usize)
            })
            .collect();

        for sub_records in results {
            all_records.extend(sub_records);
        }

        pb.set_position(chunk_offset + bytes_read as u64);
        chunk_offset += bytes_read as u64;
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
            // Clone for fixup (we don't modify the original chunk).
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

/// Save scan results to a binary file.
pub fn save_scan(result: &ScanResult, path: &Path) -> Result<()> {
    let data = bincode::serialize(result).context("failed to serialize scan results")?;
    std::fs::write(path, &data).context("failed to write scan file")?;
    info!("Scan saved to {}", path.display());
    Ok(())
}

/// Load scan results from a binary file.
pub fn load_scan(path: &Path) -> Result<ScanResult> {
    let data = std::fs::read(path).context("failed to read scan file")?;
    let result: ScanResult =
        bincode::deserialize(&data).context("failed to deserialize scan results")?;
    info!(
        "Loaded scan: {} records, cluster_size={}",
        result.records.len(),
        result.cluster_size
    );
    Ok(result)
}
