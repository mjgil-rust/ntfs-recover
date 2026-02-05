use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, info, warn};
use rayon::prelude::*;

use crate::parser::attributes::{iterate_attributes, ATTR_DATA};
use crate::parser::boot_sector::{parse_boot_sector, BootSector};
use crate::parser::data_runs::decode_data_runs;
use crate::parser::mft_record::{has_file_signature, parse_mft_record, validate_mft_record};
use crate::types::{MftFragment, ScanResult, ScannedRecord};

const CHUNK_SIZE: usize = 64 * 1024 * 1024;
const DEFAULT_RECORD_SIZE: u32 = 1024;
const DEFAULT_SECTOR_SIZE: u16 = 512;
const FLUSH_INTERVAL: u64 = 1024 * 1024 * 1024;

// ── Scan file format (v4) ───────────────────────────────────────────────────
//
//  Header (64 bytes):
//    [0..8]    magic: b"RNTFS004"
//    [8..10]   sector_size: u16 LE
//    [10..14]  cluster_size: u32 LE
//    [14..18]  mft_record_size: u32 LE
//    [18..26]  last_scanned_offset: u64 LE
//    [26..34]  device_size: u64 LE
//    [34..38]  total_records: u32 LE
//    [38..46]  mft_start_offset: u64 LE
//    [46..64]  reserved
//
//  Fragment table (variable):
//    frag_count: u32 LE
//    For each fragment: logical_start(u64), cluster_start(u64), cluster_count(u64) = 24 bytes
//
//  Body: length-prefixed bincode batches of Vec<ScannedRecord>.

const SCAN_MAGIC: &[u8; 8] = b"RNTFS004";
const SCAN_MAGIC_V3: &[u8; 8] = b"RNTFS003";
const SCAN_MAGIC_V2: &[u8; 8] = b"RNTFS002";
const HEADER_SIZE: u64 = 64;
const OFF_LAST_SCANNED: u64 = 18;
const OFF_TOTAL_RECORDS: u64 = 34;

struct ResumeState {
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    mft_start_offset: u64,
    mft_fragments: Vec<MftFragment>,
    last_scanned_offset: u64,
    device_size: u64,
    total_records: u32,
    records: Vec<ScannedRecord>,
}

// ── MFT fragment map ────────────────────────────────────────────────────────

fn parse_mft_fragments(
    device_path: &Path,
    mft_start_offset: u64,
    record_size: u32,
    cluster_size: u32,
    sector_size: u16,
) -> Vec<MftFragment> {
    let mut fragments = Vec::new();

    let mut file = match File::open(device_path) {
        Ok(f) => f,
        Err(_) => return fragments,
    };
    if file.seek(SeekFrom::Start(mft_start_offset)).is_err() {
        return fragments;
    }
    let mut buf = vec![0u8; record_size as usize];
    if file.read_exact(&mut buf).is_err() {
        return fragments;
    }
    if !has_file_signature(&buf) {
        warn!("$MFT record 0 has no FILE signature");
        return fragments;
    }

    let _ = parse_mft_record(&mut buf, sector_size as usize);

    let first_attr = u16::from_le_bytes([buf[0x14], buf[0x15]]);
    let attrs = iterate_attributes(&buf, first_attr);

    for attr in &attrs {
        if attr.header.attr_type == ATTR_DATA
            && attr.header.name_length == 0
            && attr.header.non_resident
        {
            if let Some(run_bytes) = attr.data_run_bytes(&buf) {
                match decode_data_runs(run_bytes) {
                    Ok(runs) => {
                        let recs_per_cluster = cluster_size as u64 / record_size as u64;
                        let mut logical_start: u64 = 0;

                        for run in &runs {
                            if run.is_sparse {
                                logical_start += run.cluster_count * recs_per_cluster;
                                continue;
                            }
                            // Sanity: stop at absurd cluster offsets (corruption).
                            if run.cluster_offset > 0x1_0000_0000_0000 {
                                info!(
                                    "MFT data runs corrupt at fragment {} (cluster {:#x}), stopping",
                                    fragments.len(),
                                    run.cluster_offset
                                );
                                break;
                            }
                            fragments.push(MftFragment {
                                logical_start,
                                cluster_start: run.cluster_offset,
                                cluster_count: run.cluster_count,
                            });
                            logical_start += run.cluster_count * recs_per_cluster;
                        }
                    }
                    Err(e) => warn!("Failed to decode $MFT data runs: {}", e),
                }
            }
            break;
        }
    }

    let rpc = cluster_size as u64 / record_size as u64;
    let total_recs = fragments
        .last()
        .map(|f| f.logical_start + f.cluster_count * rpc)
        .unwrap_or(0);
    info!(
        "Parsed {} MFT fragments covering {} logical records",
        fragments.len(),
        total_recs
    );
    for (i, frag) in fragments.iter().enumerate() {
        let end = frag.logical_start + frag.cluster_count * rpc - 1;
        debug!(
            "  Fragment {}: clusters {}-{}, records {}-{} (disk {:#x}-{:#x})",
            i,
            frag.cluster_start,
            frag.cluster_start + frag.cluster_count - 1,
            frag.logical_start,
            end,
            frag.cluster_start * cluster_size as u64,
            (frag.cluster_start + frag.cluster_count) * cluster_size as u64
        );
    }

    fragments
}

fn resolve_mft_record_number(
    disk_offset: u64,
    fragments: &[MftFragment],
    cluster_size: u32,
    record_size: u32,
) -> Option<u64> {
    let cluster = disk_offset / cluster_size as u64;
    let offset_in_cluster = disk_offset % cluster_size as u64;
    let record_in_cluster = offset_in_cluster / record_size as u64;
    let recs_per_cluster = cluster_size as u64 / record_size as u64;

    for frag in fragments {
        if cluster >= frag.cluster_start && cluster < frag.cluster_start + frag.cluster_count {
            let cluster_offset = cluster - frag.cluster_start;
            return Some(frag.logical_start + cluster_offset * recs_per_cluster + record_in_cluster);
        }
    }
    None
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
        anyhow::bail!("Device/image reports size 0");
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

    let sector_size = boot_sector.as_ref().map(|b| b.bytes_per_sector).unwrap_or(DEFAULT_SECTOR_SIZE);
    let cluster_size = cluster_size_override.or(boot_sector.as_ref().map(|b| b.cluster_size)).unwrap_or(4096);
    let record_size = boot_sector.as_ref().map(|b| b.mft_record_size).unwrap_or(DEFAULT_RECORD_SIZE);
    let mft_start_offset = boot_sector.as_ref().map(|b| b.mft_start_cluster * cluster_size as u64).unwrap_or(0);
    let device_size = get_device_size(device_path)?;

    info!("Scan: sector={}, cluster={}, record={}, mft_start={:#x}", sector_size, cluster_size, record_size, mft_start_offset);
    info!("Device: {} bytes ({:.2} GB)", device_size, device_size as f64 / (1024.0 * 1024.0 * 1024.0));

    let mft_fragments = parse_mft_fragments(device_path, mft_start_offset, record_size, cluster_size, sector_size);

    let (start_offset, mut all_records, mut scan_out) = match try_resume(scan_file, device_size, sector_size, cluster_size, record_size, mft_start_offset, &mft_fragments) {
        Ok(resume) => {
            info!("Resuming from {:#x} ({:.2} GB) — {} records", resume.last_scanned_offset, resume.last_scanned_offset as f64 / (1024.0 * 1024.0 * 1024.0), resume.total_records);
            let f = OpenOptions::new().read(true).write(true).open(scan_file).context("reopen scan file")?;
            (resume.last_scanned_offset, resume.records, f)
        }
        Err(e) => {
            if scan_file.exists() { info!("Cannot resume ({}), fresh scan", e); }
            let f = create_scan_file(scan_file, sector_size, cluster_size, record_size, device_size, mft_start_offset, &mft_fragments)?;
            (0u64, Vec::new(), f)
        }
    };

    scan_out.seek(SeekFrom::End(0))?;
    rayon::ThreadPoolBuilder::new().num_threads(threads).build_global().ok();

    let pb = ProgressBar::new(device_size);
    pb.set_position(start_offset);
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}").unwrap()
        .progress_chars("#>-"));

    if start_offset >= device_size {
        pb.finish_with_message(format!("Already complete: {} records", all_records.len()));
        return Ok(ScanResult { sector_size, cluster_size, mft_record_size: record_size, mft_start_offset, mft_fragments, records: all_records });
    }

    let record_sz = record_size as usize;
    let mut device = File::open(device_path)?;
    let mut chunk_offset = start_offset;
    let mut pending: Vec<ScannedRecord> = Vec::new();
    let mut last_flush = start_offset;

    loop {
        if chunk_offset >= device_size { break; }
        let read_size = ((device_size - chunk_offset) as usize).min(CHUNK_SIZE);
        device.seek(SeekFrom::Start(chunk_offset))?;
        let mut chunk = vec![0u8; read_size];
        let n = device.read(&mut chunk)?;
        if n == 0 { break; }
        chunk.truncate(n);

        let frags = &mft_fragments;
        let cs = cluster_size;
        let rs = record_size;
        let sub_size = 1024 * 1024;
        let results: Vec<Vec<ScannedRecord>> = chunk.par_chunks(sub_size).enumerate().map(|(i, sub)| {
            let off = chunk_offset + (i * sub_size) as u64;
            scan_chunk(sub, off, record_sz, sector_size as usize, frags, cs, rs)
        }).collect();

        for r in results { pending.extend(r); }
        chunk_offset += n as u64;
        pb.set_position(chunk_offset);

        if chunk_offset - last_flush >= FLUSH_INTERVAL || chunk_offset >= device_size {
            if !pending.is_empty() {
                let count = pending.len();
                all_records.extend(pending.drain(..));
                flush_batch(&mut scan_out, &all_records[all_records.len() - count..], chunk_offset, all_records.len() as u32)?;
                pb.set_message(format!("{} records", all_records.len()));
            } else {
                update_header_offset(&mut scan_out, chunk_offset, all_records.len() as u32)?;
            }
            last_flush = chunk_offset;
        }
    }

    if !pending.is_empty() {
        let count = pending.len();
        all_records.extend(pending.drain(..));
        flush_batch(&mut scan_out, &all_records[all_records.len() - count..], chunk_offset, all_records.len() as u32)?;
    } else {
        update_header_offset(&mut scan_out, device_size, all_records.len() as u32)?;
    }

    pb.finish_with_message(format!("Found {} MFT records", all_records.len()));
    info!("Scan complete: {} records", all_records.len());

    Ok(ScanResult { sector_size, cluster_size, mft_record_size: record_size, mft_start_offset, mft_fragments, records: all_records })
}

// ── Chunk scanner ───────────────────────────────────────────────────────────

fn scan_chunk(
    chunk: &[u8],
    base_offset: u64,
    record_size: usize,
    sector_size: usize,
    fragments: &[MftFragment],
    cluster_size: u32,
    mft_record_size: u32,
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
                    let mft_num = if let Some(logical) = resolve_mft_record_number(disk_offset, fragments, cluster_size, mft_record_size) {
                        logical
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
                    debug!("Parse fail at {:#x}: {}", base_offset + pos as u64, e);
                }
            }
        }
        pos += record_size;
    }
    records
}

// ── Scan file I/O ───────────────────────────────────────────────────────────

fn write_fragment_table(f: &mut File, fragments: &[MftFragment]) -> Result<()> {
    f.write_all(&(fragments.len() as u32).to_le_bytes())?;
    for frag in fragments {
        f.write_all(&frag.logical_start.to_le_bytes())?;
        f.write_all(&frag.cluster_start.to_le_bytes())?;
        f.write_all(&frag.cluster_count.to_le_bytes())?;
    }
    Ok(())
}

fn read_fragment_table(f: &mut File) -> Result<Vec<MftFragment>> {
    let mut buf4 = [0u8; 4];
    f.read_exact(&mut buf4)?;
    let count = u32::from_le_bytes(buf4) as usize;
    if count > 10_000 {
        anyhow::bail!("fragment count too large: {}", count);
    }
    let mut fragments = Vec::with_capacity(count);
    let mut buf24 = [0u8; 24];
    for _ in 0..count {
        f.read_exact(&mut buf24)?;
        fragments.push(MftFragment {
            logical_start: u64::from_le_bytes(buf24[0..8].try_into().unwrap()),
            cluster_start: u64::from_le_bytes(buf24[8..16].try_into().unwrap()),
            cluster_count: u64::from_le_bytes(buf24[16..24].try_into().unwrap()),
        });
    }
    Ok(fragments)
}

fn create_scan_file(
    path: &Path,
    sector_size: u16,
    cluster_size: u32,
    mft_record_size: u32,
    device_size: u64,
    mft_start_offset: u64,
    fragments: &[MftFragment],
) -> Result<File> {
    let mut f = File::create(path).context("create scan file")?;
    let mut header = [0u8; HEADER_SIZE as usize];
    header[0..8].copy_from_slice(SCAN_MAGIC);
    header[8..10].copy_from_slice(&sector_size.to_le_bytes());
    header[10..14].copy_from_slice(&cluster_size.to_le_bytes());
    header[14..18].copy_from_slice(&mft_record_size.to_le_bytes());
    header[26..34].copy_from_slice(&device_size.to_le_bytes());
    header[38..46].copy_from_slice(&mft_start_offset.to_le_bytes());
    f.write_all(&header)?;
    write_fragment_table(&mut f, fragments)?;
    f.flush()?;
    info!("Created scan file: {}", path.display());
    Ok(f)
}

fn flush_batch(f: &mut File, batch: &[ScannedRecord], scanned_offset: u64, total_records: u32) -> Result<()> {
    f.seek(SeekFrom::End(0))?;
    let blob = bincode::serialize(&batch.to_vec()).context("serialize batch")?;
    let len = blob.len() as u64;
    f.write_all(&len.to_le_bytes())?;
    f.write_all(&blob)?;
    update_header_offset(f, scanned_offset, total_records)?;
    debug!("Flushed {} records (offset {:#x}, {} total)", batch.len(), scanned_offset, total_records);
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
    _mft_start_offset: u64,
    _current_fragments: &[MftFragment],
) -> Result<ResumeState> {
    if !path.exists() { anyhow::bail!("no scan file"); }

    let mut f = File::open(path).context("open scan file")?;
    let mut header = [0u8; HEADER_SIZE as usize];
    f.read_exact(&mut header).context("header too small")?;

    let is_v4 = &header[0..8] == SCAN_MAGIC;
    let is_v3 = &header[0..8] == SCAN_MAGIC_V3;
    let is_v2 = &header[0..8] == SCAN_MAGIC_V2;
    if !is_v4 && !is_v3 && !is_v2 {
        anyhow::bail!("wrong magic");
    }

    let f_ss = u16::from_le_bytes([header[8], header[9]]);
    let f_cs = u32::from_le_bytes(header[10..14].try_into().unwrap());
    let f_rs = u32::from_le_bytes(header[14..18].try_into().unwrap());
    let last_scanned = u64::from_le_bytes(header[18..26].try_into().unwrap());
    let f_ds = u64::from_le_bytes(header[26..34].try_into().unwrap());
    let total_records = u32::from_le_bytes(header[34..38].try_into().unwrap());
    let f_mft_start = u64::from_le_bytes(header[38..46].try_into().unwrap());

    if f_ds != device_size { anyhow::bail!("device size mismatch"); }
    if f_ss != sector_size || f_cs != cluster_size || f_rs != mft_record_size {
        anyhow::bail!("params mismatch");
    }

    let fragments = if is_v4 {
        read_fragment_table(&mut f)?
    } else {
        Vec::new()
    };

    let records = read_all_batches(&mut f)?;
    info!("Read {} records from scan file (header says {})", records.len(), total_records);

    Ok(ResumeState {
        sector_size: f_ss,
        cluster_size: f_cs,
        mft_record_size: f_rs,
        mft_start_offset: f_mft_start,
        mft_fragments: fragments,
        last_scanned_offset: last_scanned,
        device_size: f_ds,
        total_records,
        records,
    })
}

fn read_all_batches(f: &mut File) -> Result<Vec<ScannedRecord>> {
    let mut records: Vec<ScannedRecord> = Vec::new();
    loop {
        let mut len_buf = [0u8; 8];
        match f.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => { warn!("Truncated batch, using {} records", records.len()); break; }
        }
        let batch_len = u64::from_le_bytes(len_buf);
        if batch_len == 0 || batch_len > 1_000_000_000 {
            warn!("Invalid batch length {}, stopping", batch_len);
            break;
        }
        let mut blob = vec![0u8; batch_len as usize];
        match f.read_exact(&mut blob) {
            Ok(()) => {}
            Err(_) => { warn!("Truncated batch data, using {} records", records.len()); break; }
        }
        match bincode::deserialize::<Vec<ScannedRecord>>(&blob) {
            Ok(batch) => records.extend(batch),
            Err(e) => { warn!("Deserialize fail: {}, stopping", e); break; }
        }
    }
    Ok(records)
}

pub fn load_scan(path: &Path) -> Result<ScanResult> {
    let mut f = File::open(path).context("open scan file")?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).context("file too small")?;

    let is_v4 = &magic == SCAN_MAGIC;
    let is_v3 = &magic == SCAN_MAGIC_V3;
    let is_v2 = &magic == SCAN_MAGIC_V2;

    if is_v4 || is_v3 || is_v2 {
        f.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; HEADER_SIZE as usize];
        f.read_exact(&mut header)?;

        let sector_size = u16::from_le_bytes([header[8], header[9]]);
        let cluster_size = u32::from_le_bytes(header[10..14].try_into().unwrap());
        let mft_record_size = u32::from_le_bytes(header[14..18].try_into().unwrap());
        let last_scanned = u64::from_le_bytes(header[18..26].try_into().unwrap());
        let device_size = u64::from_le_bytes(header[26..34].try_into().unwrap());
        let mft_start_offset = u64::from_le_bytes(header[38..46].try_into().unwrap());

        let mft_fragments = if is_v4 {
            read_fragment_table(&mut f)?
        } else {
            Vec::new()
        };

        let records = read_all_batches(&mut f)?;

        let status = if device_size > 0 {
            if last_scanned >= device_size { "complete".to_string() }
            else { format!("{:.1}% scanned", last_scanned as f64 / device_size as f64 * 100.0) }
        } else { "unknown".to_string() };

        info!("Loaded scan: {} records, cluster_size={}, {} fragments, {}", records.len(), cluster_size, mft_fragments.len(), status);

        Ok(ScanResult { sector_size, cluster_size, mft_record_size, mft_start_offset, mft_fragments, records })
    } else {
        info!("Legacy scan format");
        f.seek(SeekFrom::Start(0))?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        let result: ScanResult = bincode::deserialize(&data).context("deserialize legacy")?;
        info!("Loaded legacy: {} records", result.records.len());
        Ok(result)
    }
}
