//! Persistent cached reads of an NTFS volume for repeated metadata passes.
//!
//! `fsck` and `repair-all` re-read the whole MFT and every directory index on
//! each run, which dominates their time on a slow USB device. A read cache
//! stores completed reads from one source volume in a local file so a later
//! pass can serve them locally. The cache is bound to the source volume
//! identity (size, boot sector and the two MFT bootstrap records), keeps
//! disjoint compressed intervals, and records invalidations for ranges a
//! repair writes so cached bytes never override a repaired sector.
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{ensure, Context, Result};
use bincode::Options;
use serde::{Deserialize, Serialize};

use crate::scan_cache::SourceIdentity;

const MAGIC: &[u8; 8] = b"RNTFSCA1";
const HEADER_VERSION: u32 = 1;
/// Reads larger than this are served straight from the source without caching.
pub(crate) const MAX_ENTRY_BYTES: usize = 512 * 1024 * 1024;
const FLAG_RAW: u8 = 0;
const FLAG_ZSTD: u8 = 1;
const FLAG_ZERO: u8 = 2;
const KIND_DATA: u8 = 0;
const KIND_INVALIDATE: u8 = 1;
const RECORD_HEADER: u64 = 1 + 8 + 8 + 1 + 4;
const ZSTD_LEVEL: i32 = 3;

#[derive(Serialize, Deserialize)]
struct CacheHeader {
    version: u32,
    identity: SourceIdentity,
}

#[derive(Clone)]
struct Entry {
    len: u64,
    payload_offset: u64,
    stored_len: u32,
    flags: u8,
}

pub(crate) struct ReadCache {
    file: File,
    entries: BTreeMap<u64, Entry>,
    identity: SourceIdentity,
    header_len: u64,
    end: u64,
}

pub(crate) fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(64 * 1024 * 1024)
        .reject_trailing_bytes()
}

pub(crate) fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |hash, b| {
        (hash ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

/// Sidecar path for parsed metadata caches derived from a read cache path.
pub(crate) fn sidecar_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".index");
    std::path::PathBuf::from(name)
}

/// Read a cache file header frame (`magic`, length, payload, checksum).
pub(crate) fn read_header_frame(file: &mut File, magic: &[u8; 8]) -> Result<(Vec<u8>, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut found = [0u8; 8];
    file.read_exact(&mut found).context("read cache header")?;
    ensure!(
        &found == magic,
        "not a rust-ntfs-recover cache file for {}",
        String::from_utf8_lossy(magic)
    );
    let mut word = [0u8; 8];
    file.read_exact(&mut word)?;
    let len = u64::from_le_bytes(word);
    ensure!(
        (1..=64 * 1024 * 1024).contains(&len),
        "invalid cache header length"
    );
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    file.read_exact(&mut word)?;
    ensure!(
        checksum(&bytes) == u64::from_le_bytes(word),
        "cache header checksum mismatch"
    );
    Ok((bytes, 8 + 8 + len + 8))
}

/// Write a cache file header frame and return its encoded length.
pub(crate) fn write_header_frame(
    file: &mut File,
    magic: &[u8; 8],
    payload: &[u8],
) -> Result<u64> {
    let mut frame = Vec::with_capacity(payload.len() + 24);
    frame.extend_from_slice(magic);
    frame.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&checksum(payload).to_le_bytes());
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&frame)?;
    Ok(frame.len() as u64)
}

fn read_header(file: &mut File) -> Result<(CacheHeader, u64)> {
    let (bytes, header_len) = read_header_frame(file, MAGIC)?;
    let header: CacheHeader = codec()
        .deserialize(&bytes)
        .context("decode read-cache header")?;
    ensure!(
        header.version == HEADER_VERSION,
        "unsupported read-cache version {}",
        header.version
    );
    Ok((header, header_len))
}

fn encode_header(header: &CacheHeader) -> Result<Vec<u8>> {
    codec().serialize(header).context("encode read-cache header")
}

fn write_header(file: &mut File, header: &CacheHeader) -> Result<u64> {
    write_header_frame(file, MAGIC, &encode_header(header)?)
}

impl ReadCache {
    /// Open (or create) a read cache bound to `source`, refusing a cache that
    /// was recorded from a different volume identity.
    pub(crate) fn open(source: &mut File, path: &Path) -> Result<Self> {
        let identity = SourceIdentity::read(source)?;
        if !path.exists() {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| format!("create read cache {}", path.display()))?;
            let header = CacheHeader {
                version: HEADER_VERSION,
                identity: identity.clone(),
            };
            let header_len = write_header(&mut file, &header)?;
            file.sync_data()?;
            return Ok(Self {
                file,
                entries: BTreeMap::new(),
                identity,
                header_len,
                end: header_len,
            });
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("open read cache {}", path.display()))?;
        let (header, header_len) = read_header(&mut file)
            .with_context(|| format!("read cache {}", path.display()))?;
        ensure!(
            header.identity == identity,
            "read cache {} was recorded from a different source state; remove it to rebuild",
            path.display()
        );
        let mut cache = Self {
            file,
            entries: BTreeMap::new(),
            identity: header.identity,
            header_len,
            end: header_len,
        };
        cache.load_records()?;
        Ok(cache)
    }

    /// Open an existing cache without verifying the source identity, for the
    /// writer that just changed the source and will refresh the header.
    fn open_for_update(path: &Path) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("open read cache {}", path.display()))?;
        let (header, header_len) = read_header(&mut file)?;
        let mut cache = Self {
            file,
            entries: BTreeMap::new(),
            identity: header.identity,
            header_len,
            end: header_len,
        };
        cache.load_records()?;
        Ok(cache)
    }

    fn load_records(&mut self) -> Result<()> {
        let file_len = self.file.metadata()?.len();
        let mut cursor = self.header_len;
        loop {
            if file_len.saturating_sub(cursor) < RECORD_HEADER {
                break;
            }
            self.file.seek(SeekFrom::Start(cursor))?;
            let mut header = [0u8; RECORD_HEADER as usize];
            self.file.read_exact(&mut header)?;
            let kind = header[0];
            let offset = u64::from_le_bytes(header[1..9].try_into().unwrap());
            let len = u64::from_le_bytes(header[9..17].try_into().unwrap());
            let flags = header[17];
            let stored_len = u32::from_le_bytes(header[18..22].try_into().unwrap());
            let payload_start = cursor + RECORD_HEADER;
            let payload_end = payload_start
                .checked_add(u64::from(stored_len))
                .context("read-cache record overflow")?;
            let valid = matches!(kind, KIND_DATA | KIND_INVALIDATE)
                && matches!(flags, FLAG_RAW | FLAG_ZSTD | FLAG_ZERO)
                && len <= MAX_ENTRY_BYTES as u64
                && payload_end <= file_len;
            if !valid {
                break;
            }
            match kind {
                KIND_DATA => {
                    self.drop_overlaps(offset, len);
                    self.entries.insert(
                        offset,
                        Entry {
                            len,
                            payload_offset: payload_start,
                            stored_len,
                            flags,
                        },
                    );
                }
                KIND_INVALIDATE => self.drop_overlaps(offset, len),
                _ => unreachable!(),
            }
            cursor = payload_end;
        }
        // Drop a torn or incomplete tail so later appends stay well formed.
        if cursor < file_len {
            self.file.set_len(cursor)?;
        }
        self.end = cursor;
        Ok(())
    }

    fn drop_overlaps(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = offset.saturating_add(len);
        let mut remove = Vec::new();
        if let Some((&start, entry)) = self.entries.range(..offset).next_back() {
            if start + entry.len > offset {
                remove.push(start);
            }
        }
        for (&start, entry) in self.entries.range(offset..end) {
            if start < end && start + entry.len > offset {
                remove.push(start);
            }
        }
        for start in remove {
            self.entries.remove(&start);
        }
    }

    fn covers(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let end = offset.saturating_add(len);
        let mut cursor = offset;
        while cursor < end {
            let Some((&start, entry)) = self.entries.range(..=cursor).next_back() else {
                return false;
            };
            if start + entry.len <= cursor {
                return false;
            }
            cursor = end.min(start + entry.len);
        }
        true
    }

    fn fill_entry(&mut self, entry: &Entry, from: u64, dest: &mut [u8]) -> Result<()> {
        if entry.flags == FLAG_ZERO {
            dest.fill(0);
            return Ok(());
        }
        let mut payload = vec![0u8; entry.stored_len as usize];
        self.file.seek(SeekFrom::Start(entry.payload_offset))?;
        self.file.read_exact(&mut payload)?;
        if entry.flags == FLAG_RAW {
            ensure!(
                entry.stored_len as u64 == entry.len,
                "invalid raw read-cache entry"
            );
            let start = usize::try_from(from).context("read-cache offset overflow")?;
            let end = start + dest.len();
            ensure!(end <= payload.len(), "read-cache entry bounds");
            dest.copy_from_slice(&payload[start..end]);
        } else {
            let full = zstd::bulk::decompress(&payload, entry.len as usize)
                .context("decompress read-cache entry")?;
            ensure!(
                full.len() as u64 == entry.len,
                "read-cache entry length mismatch"
            );
            let start = usize::try_from(from).context("read-cache offset overflow")?;
            let end = start + dest.len();
            ensure!(end <= full.len(), "read-cache entry bounds");
            dest.copy_from_slice(&full[start..end]);
        }
        Ok(())
    }

    /// Fill `dest` from cached intervals when they cover the whole range.
    pub(crate) fn read(&mut self, offset: u64, dest: &mut [u8]) -> Result<bool> {
        let len = dest.len() as u64;
        if len == 0 {
            return Ok(true);
        }
        if !self.covers(offset, len) {
            return Ok(false);
        }
        let end = offset + len;
        let mut cursor = offset;
        while cursor < end {
            let (start, entry) = {
                let (&start, entry) = self
                    .entries
                    .range(..=cursor)
                    .next_back()
                    .context("read-cache coverage vanished")?;
                (start, entry.clone())
            };
            let take_end = end.min(start + entry.len);
            let from = cursor - start;
            let dest_start = (cursor - offset) as usize;
            let dest_end = (take_end - offset) as usize;
            self.fill_entry(&entry, from, &mut dest[dest_start..dest_end])?;
            cursor = take_end;
        }
        Ok(true)
    }

    fn append_record(
        &mut self,
        kind: u8,
        offset: u64,
        len: u64,
        flags: u8,
        payload: &[u8],
    ) -> Result<u64> {
        let mut header = [0u8; RECORD_HEADER as usize];
        header[0] = kind;
        header[1..9].copy_from_slice(&offset.to_le_bytes());
        header[9..17].copy_from_slice(&len.to_le_bytes());
        header[17] = flags;
        header[18..22].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&header)?;
        self.file.write_all(payload)?;
        let payload_offset = self.end + RECORD_HEADER;
        self.end = payload_offset + payload.len() as u64;
        Ok(payload_offset)
    }

    /// Store one completed source read, replacing any overlapping interval.
    pub(crate) fn store(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        let len = bytes.len() as u64;
        if len == 0 || len > MAX_ENTRY_BYTES as u64 {
            return Ok(());
        }
        let (flags, payload): (u8, Vec<u8>) = if bytes.iter().all(|&byte| byte == 0) {
            (FLAG_ZERO, Vec::new())
        } else {
            let compressed = zstd::bulk::compress(bytes, ZSTD_LEVEL).unwrap_or_default();
            if !compressed.is_empty() && compressed.len() < bytes.len() {
                (FLAG_ZSTD, compressed)
            } else {
                (FLAG_RAW, bytes.to_vec())
            }
        };
        self.drop_overlaps(offset, len);
        let payload_offset = self.append_record(KIND_DATA, offset, len, flags, &payload)?;
        self.entries.insert(
            offset,
            Entry {
                len,
                payload_offset,
                stored_len: payload.len() as u32,
                flags,
            },
        );
        Ok(())
    }

    /// Invalidate every cached interval that overlaps the written range.
    pub(crate) fn invalidate(&mut self, offset: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        self.drop_overlaps(offset, len);
        self.append_record(KIND_INVALIDATE, offset, len, FLAG_RAW, &[])?;
        Ok(())
    }

    /// Refresh the stored identity after the tool itself changed the source.
    pub(crate) fn refresh_identity(&mut self, source: &mut File) -> Result<()> {
        let identity = SourceIdentity::read(source)?;
        let header = CacheHeader {
            version: HEADER_VERSION,
            identity: identity.clone(),
        };
        let payload = encode_header(&header)?;
        let expected = 8 + 8 + payload.len() as u64 + 8;
        ensure!(
            expected == self.header_len,
            "read-cache header size changed; remove the cache to rebuild it"
        );
        write_header_frame(&mut self.file, MAGIC, &payload)?;
        self.identity = identity;
        Ok(())
    }

    pub(crate) fn sync(&mut self) -> Result<()> {
        self.file.sync_data().context("sync read cache")?;
        Ok(())
    }
}

impl Drop for ReadCache {
    fn drop(&mut self) {
        let _ = self.file.sync_data();
    }
}

/// Apply invalidations for in-place repair edits and refresh the cache's source
/// identity after the source was modified. Missing cache files are ignored.
pub(crate) fn update_after_edits(
    path: &Path,
    source: &mut File,
    edits: &[(u64, u64)],
) -> Result<()> {
    if path.exists() {
        let mut cache = ReadCache::open_for_update(path)?;
        for &(offset, len) in edits {
            cache.invalidate(offset, len)?;
        }
        cache.refresh_identity(source)?;
        cache.sync()?;
    }
    let sidecar = sidecar_path(path);
    if sidecar.exists() {
        crate::index_cache::invalidate_after_edits(&sidecar, source, edits)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ntfs-read-cache-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn source_file(dir: &std::path::Path) -> File {
        let path = dir.join("source.bin");
        // 1 MiB image with a recognizable boot sector for the identity.
        let mut data = vec![0u8; 1 << 20];
        data[3..11].copy_from_slice(b"NTFS    ");
        std::fs::write(&path, data).unwrap();
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
    }

    #[test]
    fn stores_serves_and_persists_compressed_and_zero_intervals() {
        let dir = scratch_dir("roundtrip");
        let cache_path = dir.join("reads.cache");
        let mut source = source_file(&dir);
        let mut cache = ReadCache::open(&mut source, &cache_path).unwrap();

        let data: Vec<u8> = (0..2048u32).flat_map(|n| n.to_le_bytes()).collect();
        cache.store(1024, &data).unwrap();
        cache.store(16384, &vec![0u8; 4096]).unwrap();
        cache.store(100_000, &data[..100]).unwrap();

        let mut got = vec![0u8; 4096];
        assert!(cache.read(1024, &mut got).unwrap());
        assert_eq!(got, data[..4096]);
        assert!(cache.read(2048, &mut got).unwrap());
        assert_eq!(got, data[1024..5120]);
        let mut zero = vec![0xffu8; 4096];
        assert!(cache.read(16384, &mut zero).unwrap());
        assert!(zero.iter().all(|&byte| byte == 0));
        let mut miss = vec![0u8; 4096];
        assert!(!cache.read(50_000, &mut miss).unwrap());
        drop(cache);

        // A fresh open replays the log and serves the same intervals.
        let mut cache = ReadCache::open(&mut source, &cache_path).unwrap();
        let mut got = vec![0u8; 4096];
        assert!(cache.read(1024, &mut got).unwrap());
        assert_eq!(got, data[..4096]);
        let mut zero = vec![0xffu8; 4096];
        assert!(cache.read(16384, &mut zero).unwrap());
        assert!(zero.iter().all(|&byte| byte == 0));
        let mut short = vec![0u8; 100];
        assert!(cache.read(100_000, &mut short).unwrap());
        assert_eq!(short, data[..100]);
    }

    #[test]
    fn invalidation_is_persisted_and_refreshes_identity() {
        let dir = scratch_dir("invalidate");
        let cache_path = dir.join("reads.cache");
        let mut source = source_file(&dir);
        let mut cache = ReadCache::open(&mut source, &cache_path).unwrap();
        cache.store(0, &vec![7u8; 4096]).unwrap();
        drop(cache);

        // Simulate an in-place repair that changed boot bytes and wrote 0..100.
        let path = dir.join("source.bin");
        {
            let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&[9u8; 64]).unwrap();
        }
        let mut source = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        update_after_edits(&cache_path, &mut source, &[(0u64, 100u64)]).unwrap();

        let mut cache = ReadCache::open(&mut source, &cache_path).unwrap();
        let mut got = vec![0u8; 4096];
        assert!(!cache.read(0, &mut got).unwrap());
    }

    #[test]
    fn refuses_a_cache_from_a_different_volume_identity() {
        let dir = scratch_dir("identity");
        let cache_path = dir.join("reads.cache");
        let mut source = source_file(&dir);
        let mut cache = ReadCache::open(&mut source, &cache_path).unwrap();
        cache.store(4096, &[1u8; 512]).unwrap();
        drop(cache);

        let path = dir.join("source.bin");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[3..11].copy_from_slice(b"DIFFEREN");
        std::fs::write(&path, bytes).unwrap();
        let mut source = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let error = ReadCache::open(&mut source, &cache_path).err().unwrap();
        assert!(format!("{error:#}").contains("different source"), "{error:#}");
    }
}
