//! Source-bound scan metadata and resumable, checksummed checkpoints.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{ensure, Context, Result};
use bincode::Options;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::check_volume::{geometry, read_source_at};
use crate::parser::boot_sector::parse_boot_sector;
use crate::types::{MftFragment, ScannedRecord};

pub(crate) const MAGIC: &[u8; 8] = b"RNTFS005";
const MAX_FRAME: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SourceIdentity {
    pub bytes: u64,
    pub boot: Vec<u8>,
    mft_copies: [Option<Vec<u8>>; 2],
}

impl SourceIdentity {
    pub fn read(file: &mut File) -> Result<Self> {
        let (bytes, block) = geometry(file)?;
        let mut boot = vec![0; block.max(512) as usize];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut boot)
            .context("read source boot sector")?;
        boot.truncate(512);
        let mft_copies = if let Ok(geometry) = parse_boot_sector(&boot) {
            [
                geometry.mft_start_cluster,
                geometry.mft_mirror_start_cluster,
            ]
            .map(|lcn| {
                let size = geometry.mft_record_size as usize;
                if !(512..=65536).contains(&size) {
                    return None;
                }
                let offset = lcn.checked_mul(u64::from(geometry.cluster_size))?;
                let mut raw = vec![0; size];
                read_source_at(file, block, bytes, offset, &mut raw).ok()?;
                Some(raw)
            })
        } else {
            [None, None]
        };
        Ok(Self {
            bytes,
            boot,
            mft_copies,
        })
    }

    pub fn verify(&self, file: &mut File) -> Result<()> {
        ensure!(
            *self == Self::read(file)?,
            "scan source differs from the selected partition or image"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Header {
    pub source: SourceIdentity,
    pub sector_size: u16,
    pub cluster_size: u32,
    pub record_size: u32,
    pub mft_offset: u64,
    pub fragments: Vec<MftFragment>,
}

#[derive(Deserialize)]
struct Batch {
    end: u64,
    records: Vec<ScannedRecord>,
}

#[derive(Serialize)]
struct BatchRef<'a> {
    end: u64,
    records: &'a [ScannedRecord],
}

pub(crate) struct Checkpoints {
    pub header: Header,
    pub end: u64,
    pub valid_bytes: u64,
    pub records: Vec<ScannedRecord>,
}

pub(crate) fn create(file: &mut File, header: &Header) -> Result<()> {
    file.write_all(MAGIC)?;
    write_frame(file, header)
}

pub(crate) fn checkpoint(file: &mut File, end: u64, records: &[ScannedRecord]) -> Result<()> {
    write_frame(file, &BatchRef { end, records })
}

pub(crate) fn read(file: &mut File) -> Result<Checkpoints> {
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    ensure!(
        &magic == MAGIC,
        "scan source identity unavailable in legacy cache; use a new scan file"
    );
    let file_bytes = file.metadata()?.len();
    let header: Header = read_frame(file, file_bytes)?.context("incomplete scan header")?;
    ensure!(
        header.source.boot.len() == 512
            && header.source.bytes >= 512
            && header.record_size.is_power_of_two()
            && (512..=65536).contains(&header.record_size)
            && header.cluster_size.is_power_of_two(),
        "invalid scan geometry"
    );
    let mut valid_bytes = file.stream_position()?;
    let mut end = 0;
    let mut records = Vec::new();
    while let Some(batch) = read_frame::<Batch>(file, file_bytes)? {
        ensure!(
            (end < batch.end && batch.end <= header.source.bytes)
                && batch
                    .records
                    .windows(2)
                    .all(|pair| pair[0].disk_offset < pair[1].disk_offset)
                && batch.records.iter().all(|record| {
                    record.disk_offset >= end
                        && record.disk_offset < batch.end
                        && record.raw_data.len() == header.record_size as usize
                        && record
                            .disk_offset
                            .checked_add(u64::from(header.record_size))
                            .is_some_and(|last| last <= header.source.bytes)
                }),
            "invalid scan checkpoint coverage or record length"
        );
        end = batch.end;
        valid_bytes = file.stream_position()?;
        records.extend(batch.records);
    }
    Ok(Checkpoints {
        header,
        end,
        valid_bytes,
        records,
    })
}

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_FRAME)
        .reject_trailing_bytes()
}

fn write_frame(file: &mut File, item: &impl Serialize) -> Result<()> {
    let bytes = codec().serialize(item).context("encode scan checkpoint")?;
    file.write_all(&(bytes.len() as u64).to_le_bytes())?;
    file.write_all(&bytes)?;
    file.write_all(&checksum(&bytes).to_le_bytes())?;
    file.sync_data().context("sync completed scan checkpoint")
}

fn read_frame<T: DeserializeOwned>(file: &mut File, file_bytes: u64) -> Result<Option<T>> {
    let start = file.stream_position()?;
    if file_bytes.saturating_sub(start) < 8 {
        return Ok(None);
    }
    let mut word = [0u8; 8];
    file.read_exact(&mut word)?;
    let len = u64::from_le_bytes(word);
    ensure!(
        (1..=MAX_FRAME).contains(&len),
        "invalid scan checkpoint length"
    );
    if file_bytes - start < len + 16 {
        return Ok(None);
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    file.read_exact(&mut word)?;
    ensure!(
        checksum(&bytes) == u64::from_le_bytes(word),
        "scan checkpoint checksum mismatch"
    );
    Ok(Some(
        codec()
            .deserialize(&bytes)
            .context("decode scan checkpoint")?,
    ))
}

// FNV-1a detects a torn or corrupted checkpoint. Source validation and repair
// checks independently compare disk metadata rather than relying on this sum.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |hash, b| {
        (hash ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory_index::TemporaryImage;

    #[test]
    fn checkpoint_offsets_above_32_tib_round_trip_without_a_large_image() {
        let path = std::env::temp_dir().join("ntfs-checkpoint-test");
        let (_temporary, mut cache) = TemporaryImage::create(&path).unwrap();
        let end = (35u64 << 40) + 4096;
        let offset = end - 1024;
        create(
            &mut cache,
            &Header {
                source: SourceIdentity {
                    bytes: end,
                    boot: vec![0; 512],
                    mft_copies: [None, None],
                },
                sector_size: 512,
                cluster_size: 4096,
                record_size: 1024,
                mft_offset: 4096,
                fragments: Vec::new(),
            },
        )
        .unwrap();
        checkpoint(
            &mut cache,
            end,
            &[ScannedRecord {
                disk_offset: offset,
                mft_record_number: 15,
                sequence_number: 1,
                flags: 1,
                base_record: 0,
                raw_data: vec![0; 1024],
            }],
        )
        .unwrap();
        let recovered = read(&mut cache).unwrap();
        assert_eq!(recovered.end, end);
        assert_eq!(recovered.records[0].disk_offset, offset);
    }
}
