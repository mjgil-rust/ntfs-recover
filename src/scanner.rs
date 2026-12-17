use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{ensure, Context, Result};
use bincode::Options;
use indicatif::ProgressBar;
use log::{debug, info, warn};
use rayon::prelude::*;

use crate::check_volume::{geometry, open_source, Volume, UPDATE_STRIDE};
use crate::parser::boot_sector::{parse_boot_sector, BootSector};
use crate::parser::mft_record::{has_file_signature, parse_mft_record, validate_mft_record};
use crate::scan_cache::{self, Header, SourceIdentity};
use crate::types::{MftFragment, ScanResult, ScannedRecord};

const CHUNK_SIZE: usize = 64 * 1024 * 1024;
const PARALLEL_CHUNK: usize = 1024 * 1024;
const SCAN_MAGIC_V4: &[u8; 8] = b"RNTFS004";
const SCAN_MAGIC_V3: &[u8; 8] = b"RNTFS003";
const SCAN_MAGIC_V2: &[u8; 8] = b"RNTFS002";
const HEADER_SIZE: usize = 64;

pub(crate) struct LoadedScan {
    pub scan: ScanResult,
    pub source: Option<SourceIdentity>,
    pub end: u64,
}

impl LoadedScan {
    pub fn open_source(&self, path: &Path) -> Result<File> {
        let identity = self
            .source
            .as_ref()
            .context("scan source identity unavailable in legacy cache; use a new scan file")?;
        let mut file = open_source(path)?;
        identity.verify(&mut file)?;
        Ok(file)
    }

    fn from_checkpoints(checkpoints: scan_cache::Checkpoints) -> Self {
        let header = checkpoints.header;
        Self::new(header, checkpoints.end, checkpoints.records)
    }

    fn new(header: Header, end: u64, records: Vec<ScannedRecord>) -> Self {
        Self {
            scan: ScanResult {
                sector_size: header.sector_size,
                cluster_size: header.cluster_size,
                mft_record_size: header.record_size,
                mft_start_offset: header.mft_offset,
                mft_fragments: header.fragments,
                records,
            },
            source: Some(header.source),
            end,
        }
    }
}

fn read_scan_geometry(
    source: SourceIdentity,
    boot: Option<&BootSector>,
    cluster_override: Option<u32>,
) -> Result<Header> {
    let sector_size = boot.map_or(512, |boot| boot.bytes_per_sector);
    let cluster_size = cluster_override
        .or(boot.map(|boot| boot.cluster_size))
        .unwrap_or(4096);
    let record_size = boot.map_or(1024, |boot| boot.mft_record_size);
    ensure!(
        matches!(sector_size, 512 | 1024 | 2048 | 4096)
            && cluster_size.is_power_of_two()
            && cluster_size >= u32::from(sector_size)
            && record_size.is_power_of_two()
            && (512..=65536).contains(&record_size),
        "unsupported scan geometry"
    );
    let mft_offset = boot
        .map_or(Some(0), |boot| {
            boot.mft_start_cluster.checked_mul(u64::from(cluster_size))
        })
        .context("MFT offset overflow")?;
    Ok(Header {
        source,
        sector_size,
        cluster_size,
        record_size,
        mft_offset,
        fragments: Vec::new(),
    })
}

pub fn scan_device(
    device_path: &Path,
    scan_file: &Path,
    cluster_size_override: Option<u32>,
    threads: usize,
) -> Result<LoadedScan> {
    let mut device = open_source(device_path)?;
    let identity = SourceIdentity::read(&mut device)?;
    let boot = parse_boot_sector(&identity.boot);
    if let Err(error) = &boot {
        warn!("Boot sector unavailable for scanning: {error}; using recovery geometry");
    }
    let (_, block_size) = geometry(&device)?;
    let header = read_scan_geometry(identity, boot.as_ref().ok(), cluster_size_override)?;
    let (mut cache, header, mut offset, mut records) = if scan_file.try_exists()? {
        ensure!(
            scan_file.metadata()?.is_file(),
            "scan cache must be a regular file"
        );
        let mut cache = OpenOptions::new()
            .read(true)
            .write(true)
            .open(scan_file)
            .context("open scan cache for resume")?;
        cache.try_lock().context("lock scan cache")?;
        let saved = scan_cache::read(&mut cache)?;
        ensure!(
            saved.header.source == header.source,
            "scan source differs from the selected partition or image"
        );
        ensure!(
            saved.header.cluster_size == header.cluster_size,
            "scan geometry differs from the saved scan"
        );
        cache.set_len(saved.valid_bytes)?;
        cache.seek(SeekFrom::Start(saved.valid_bytes))?;
        (cache, saved.header, saved.end, saved.records)
    } else {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut cache = options.open(scan_file).context("create scan cache")?;
        cache.try_lock().context("lock scan cache")?;
        let mut header = header;
        if let Ok(volume) = Volume::open(device.try_clone()?, true) {
            if volume.boot.cluster_size == header.cluster_size {
                header.fragments = volume.scan_fragments();
            }
        }
        scan_cache::create(&mut cache, &header)?;
        (cache, header, 0, Vec::new())
    };

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()?;
    let progress = ProgressBar::new(header.source.bytes);
    progress.set_position(offset);
    info!(
        "Scan coverage starts at {offset:#x}; source length is {} bytes",
        header.source.bytes
    );
    let record_size = header.record_size as usize;
    let alignment = block_size.max(UPDATE_STRIDE as u64);
    while offset < header.source.bytes {
        let available = header.source.bytes - offset;
        let covered = available.min(CHUNK_SIZE as u64);
        // Read ahead so a FILE header just before a chunk boundary can still
        // be paired with the complete protected record.
        let read_size = (covered + record_size as u64 - 1).div_ceil(alignment) * alignment;
        let mut bytes = vec![0; read_size.min(available) as usize];
        device.seek(SeekFrom::Start(offset))?;
        device.read_exact(&mut bytes).with_context(|| {
            format!("source read failed at {offset:#x}; scan can resume at its previous checkpoint")
        })?;
        let batches: Vec<_> = pool.install(|| {
            (0..(covered as usize).div_ceil(PARALLEL_CHUNK))
                .into_par_iter()
                .map(|i| {
                    let start = i * PARALLEL_CHUNK;
                    let last = (start + PARALLEL_CHUNK).min(covered as usize);
                    let limit = (last + record_size - 1).min(bytes.len());
                    scan_chunk(
                        &bytes[start..limit],
                        offset + start as u64,
                        last - start,
                        &header,
                    )
                })
                .collect()
        });
        let batch: Vec<_> = batches.into_iter().flatten().collect();
        offset += covered;
        scan_cache::checkpoint(&mut cache, offset, &batch)?;
        records.extend(batch);
        progress.set_position(offset);
    }
    progress.finish_with_message(format!("Found {} MFT records", records.len()));
    // Verify the identity again before relying on the completed scan.
    header.source.verify(&mut device)?;
    Ok(LoadedScan::new(header, offset, records))
}

fn scan_chunk(bytes: &[u8], offset: u64, starts: usize, header: &Header) -> Vec<ScannedRecord> {
    let mut records = Vec::new();
    let record_size = header.record_size as usize;
    for pos in (0..starts).step_by(UPDATE_STRIDE) {
        let Some(slice) = bytes.get(pos..pos + record_size) else {
            break;
        };
        if !has_file_signature(slice) || !validate_mft_record(slice) {
            continue;
        }
        let mut raw = slice.to_vec();
        let disk_offset = offset + pos as u64;
        match parse_mft_record(&mut raw, UPDATE_STRIDE) {
            Ok(file) => {
                let number = header
                    .fragments
                    .iter()
                    .find_map(|fragment| {
                        let cluster = u64::from(header.cluster_size);
                        let start = fragment.cluster_start * cluster;
                        let delta = disk_offset.checked_sub(start)?;
                        (delta
                            .checked_add(record_size as u64)
                            .is_some_and(|end| end <= fragment.cluster_count * cluster)
                            && delta.is_multiple_of(record_size as u64))
                        .then_some(fragment.logical_start + delta / record_size as u64)
                    })
                    .unwrap_or_else(|| {
                        if file.usa_offset >= 48 {
                            u64::from(file.mft_record_number)
                        } else {
                            disk_offset / record_size as u64
                        }
                    });
                records.push(ScannedRecord {
                    disk_offset,
                    mft_record_number: number,
                    sequence_number: file.sequence_number,
                    flags: file.flags,
                    base_record: file.base_record_number(),
                    raw_data: raw,
                });
            }
            Err(error) => {
                debug!("FILE candidate at {disk_offset:#x} failed fixup validation: {error}")
            }
        }
    }
    records
}

pub fn load_scan(path: &Path) -> Result<LoadedScan> {
    ensure!(
        path.metadata()?.is_file(),
        "scan cache must be a regular file"
    );
    let mut file = File::open(path).context("open scan cache")?;
    let mut magic = [0; 8];
    file.read_exact(&mut magic)?;
    file.seek(SeekFrom::Start(0))?;
    if &magic != scan_cache::MAGIC {
        warn!("Legacy scan has no verified source identity; only offline listing is available");
        return Ok(LoadedScan {
            scan: load_legacy(file)?,
            source: None,
            end: 0,
        });
    }
    let saved = scan_cache::read(&mut file)?;
    info!(
        "Loaded {} saved records; verified scan coverage {} of {} bytes",
        saved.records.len(),
        saved.end,
        saved.header.source.bytes
    );
    if saved.valid_bytes != file.metadata()?.len() {
        warn!("Ignored an incomplete final scan checkpoint");
    }
    Ok(LoadedScan::from_checkpoints(saved))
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

fn read_all_batches(f: &mut File) -> Result<Vec<ScannedRecord>> {
    let mut records: Vec<ScannedRecord> = Vec::new();
    loop {
        let mut len_buf = [0u8; 8];
        match f.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => {
                warn!("Truncated batch, using {} records", records.len());
                break;
            }
        }
        let batch_len = u64::from_le_bytes(len_buf);
        if batch_len == 0 || batch_len > 1_000_000_000 {
            warn!("Invalid batch length {}, stopping", batch_len);
            break;
        }
        if batch_len > f.metadata()?.len().saturating_sub(f.stream_position()?) {
            warn!(
                "Truncated legacy scan batch, using {} records",
                records.len()
            );
            break;
        }
        let mut blob = vec![0u8; batch_len as usize];
        match f.read_exact(&mut blob) {
            Ok(()) => {}
            Err(_) => {
                warn!("Truncated batch data, using {} records", records.len());
                break;
            }
        }
        match bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(batch_len)
            .deserialize::<Vec<ScannedRecord>>(&blob)
        {
            Ok(batch) => records.extend(batch),
            Err(e) => {
                warn!("Deserialize fail: {}, stopping", e);
                break;
            }
        }
    }
    Ok(records)
}

fn load_legacy(mut f: File) -> Result<ScanResult> {
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).context("file too small")?;

    let is_v4 = &magic == SCAN_MAGIC_V4;
    let is_v3 = &magic == SCAN_MAGIC_V3;
    let is_v2 = &magic == SCAN_MAGIC_V2;

    if is_v4 || is_v3 || is_v2 {
        f.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; HEADER_SIZE];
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
            if last_scanned >= device_size {
                "complete".to_string()
            } else {
                format!(
                    "{:.1}% scanned",
                    last_scanned as f64 / device_size as f64 * 100.0
                )
            }
        } else {
            "unknown".to_string()
        };

        info!(
            "Loaded scan: {} records, cluster_size={}, {} fragments, {}",
            records.len(),
            cluster_size,
            mft_fragments.len(),
            status
        );

        Ok(ScanResult {
            sector_size,
            cluster_size,
            mft_record_size,
            mft_start_offset,
            mft_fragments,
            records,
        })
    } else {
        info!("Legacy scan format");
        f.seek(SeekFrom::Start(0))?;
        let bytes = f.metadata()?.len();
        let result: ScanResult = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(bytes)
            .deserialize_from(f)
            .context("deserialize legacy")?;
        info!("Loaded legacy: {} records", result.records.len());
        Ok(result)
    }
}
