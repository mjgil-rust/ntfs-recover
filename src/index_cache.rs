//! Persistent cache of parsed directory index entries for repeated planning.
//!
//! Parent-reference inference (`plan_parent_references` → `scan_parent_dirs`)
//! parses every live directory's `$I30` index on each run, even when the
//! underlying bytes are already in the read cache. This sidecar cache stores
//! the parsed entries per directory together with the physical source ranges
//! the parse depended on. It is bound to the same source identity as the read
//! cache, and in-place repairs invalidate entries whose ranges an edit
//! touched, so a later run re-parses only the changed directories.
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{ensure, Context, Result};
use bincode::Options;
use serde::{Deserialize, Serialize};

use crate::read_cache::{codec, read_header_frame, sidecar_path, write_header_frame};
use crate::scan_cache::SourceIdentity;

const MAGIC: &[u8; 8] = b"RNTFSIX1";
const HEADER_VERSION: u32 = 1;
const ENTRY: u8 = 0;
const REMOVE: u8 = 1;
const FLAG_RAW: u8 = 0;
const FLAG_ZSTD: u8 = 1;
const MAX_PAYLOAD: u32 = 256 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;
/// `kind(1) number(8) dep_count(2) flags(1) raw_len(4) stored_len(4)`.
const RECORD_HEADER: u64 = 1 + 8 + 2 + 1 + 4 + 4;

#[derive(Serialize, Deserialize)]
struct CacheHeader {
    version: u32,
    identity: SourceIdentity,
}

#[derive(Clone)]
struct Meta {
    payload_offset: u64,
    raw_len: u32,
    stored_len: u32,
    flags: u8,
    dep_start: u32,
    dep_len: u16,
}

pub(crate) struct IndexCache {
    file: File,
    entries: HashMap<u64, Meta>,
    /// Flat dependency ranges (`start`, `end`) referenced by `Meta`.
    deps: Vec<(u64, u64)>,
    identity: SourceIdentity,
    header_len: u64,
    end: u64,
}

fn encode_header(header: &CacheHeader) -> Result<Vec<u8>> {
    codec().serialize(header).context("encode index-cache header")
}

fn merge_ranges(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in sorted {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn overlaps(merged: &[(u64, u64)], start: u64, end: u64) -> bool {
    if start >= end || merged.is_empty() {
        return false;
    }
    let index = merged.partition_point(|&(s, _)| s <= start);
    if index > 0 {
        let (_, previous_end) = merged[index - 1];
        if previous_end > start {
            return true;
        }
    }
    index < merged.len() && merged[index].0 < end
}

impl IndexCache {
    /// Open (or create) the parsed-index sidecar for a read cache path.
    pub(crate) fn open(source: &mut File, read_cache_path: &Path) -> Result<Self> {
        let path = sidecar_path(read_cache_path);
        let identity = SourceIdentity::read(source)?;
        if !path.exists() {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .with_context(|| format!("create index cache {}", path.display()))?;
            let header = CacheHeader {
                version: HEADER_VERSION,
                identity: identity.clone(),
            };
            let header_len = write_header_frame(&mut file, MAGIC, &encode_header(&header)?)?;
            file.sync_data()?;
            return Ok(Self {
                file,
                entries: HashMap::new(),
                deps: Vec::new(),
                identity,
                header_len,
                end: header_len,
            });
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("open index cache {}", path.display()))?;
        let (bytes, header_len) = read_header_frame(&mut file, MAGIC)
            .with_context(|| format!("read index cache {}", path.display()))?;
        let header: CacheHeader = codec()
            .deserialize(&bytes)
            .context("decode index-cache header")?;
        ensure!(
            header.version == HEADER_VERSION,
            "unsupported index-cache version {}",
            header.version
        );
        ensure!(
            header.identity == identity,
            "directory index cache {} was recorded from a different source state; remove it to rebuild",
            path.display()
        );
        let mut cache = Self {
            file,
            entries: HashMap::new(),
            deps: Vec::new(),
            identity: header.identity,
            header_len,
            end: header_len,
        };
        cache.load_records()?;
        Ok(cache)
    }

    fn open_for_update(path: &Path) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("open index cache {}", path.display()))?;
        let (bytes, header_len) = read_header_frame(&mut file, MAGIC)?;
        let header: CacheHeader = codec()
            .deserialize(&bytes)
            .context("decode index-cache header")?;
        let mut cache = Self {
            file,
            entries: HashMap::new(),
            deps: Vec::new(),
            identity: header.identity,
            header_len,
            end: header_len,
        };
        cache.load_records()?;
        Ok(cache)
    }

    fn read_exact_or_eof(&mut self, buffer: &mut [u8]) -> Result<bool> {
        let mut filled = 0;
        while filled < buffer.len() {
            let read = self.file.read(&mut buffer[filled..])?;
            if read == 0 {
                return Ok(false);
            }
            filled += read;
        }
        Ok(true)
    }

    fn load_records(&mut self) -> Result<()> {
        let file_len = self.file.metadata()?.len();
        let mut cursor = self.header_len;
        loop {
            if file_len.saturating_sub(cursor) < 9 {
                break;
            }
            self.file.seek(SeekFrom::Start(cursor))?;
            let mut kind = [0u8; 1];
            self.file.read_exact(&mut kind)?;
            if kind[0] == REMOVE {
                let mut number = [0u8; 8];
                if !self.read_exact_or_eof(&mut number)? {
                    break;
                }
                self.entries.remove(&u64::from_le_bytes(number));
                cursor += 9;
                continue;
            }
            if kind[0] != ENTRY {
                break;
            }
            let mut header = [0u8; 19];
            if !self.read_exact_or_eof(&mut header)? {
                break;
            }
            let number = u64::from_le_bytes(header[..8].try_into().unwrap());
            let dep_count = u16::from_le_bytes(header[8..10].try_into().unwrap());
            let flags = header[10];
            let raw_len = u32::from_le_bytes(header[11..15].try_into().unwrap());
            let stored_len = u32::from_le_bytes(header[15..19].try_into().unwrap());
            let valid = matches!(flags, FLAG_RAW | FLAG_ZSTD)
                && raw_len <= MAX_PAYLOAD
                && stored_len <= MAX_PAYLOAD
                && (flags != FLAG_RAW || raw_len == stored_len);
            if !valid {
                break;
            }
            let deps_bytes = u64::from(dep_count) * 16;
            let payload_start = cursor + RECORD_HEADER + deps_bytes;
            let payload_end = payload_start
                .checked_add(u64::from(stored_len))
                .context("index-cache record overflow")?;
            if payload_end > file_len {
                break;
            }
            let mut deps_buffer = vec![0u8; deps_bytes as usize];
            if !self.read_exact_or_eof(&mut deps_buffer)? {
                break;
            }
            let dep_start = self.deps.len() as u32;
            for pair in deps_buffer.chunks_exact(16) {
                let start = u64::from_le_bytes(pair[..8].try_into().unwrap());
                let end = u64::from_le_bytes(pair[8..].try_into().unwrap());
                self.deps.push((start, end));
            }
            self.entries.insert(
                number,
                Meta {
                    payload_offset: payload_start,
                    raw_len,
                    stored_len,
                    flags,
                    dep_start,
                    dep_len: dep_count,
                },
            );
            cursor = payload_end;
        }
        if cursor < file_len {
            self.file.set_len(cursor)?;
        }
        self.end = cursor;
        Ok(())
    }

    /// Return the cached parsed-entry payload for one directory record.
    pub(crate) fn get(&mut self, number: u64) -> Result<Option<Vec<u8>>> {
        let Some(meta) = self.entries.get(&number).cloned() else {
            return Ok(None);
        };
        self.file.seek(SeekFrom::Start(meta.payload_offset))?;
        let mut payload = vec![0u8; meta.stored_len as usize];
        self.file.read_exact(&mut payload)?;
        if meta.flags == FLAG_RAW {
            return Ok(Some(payload));
        }
        let data = zstd::bulk::decompress(&payload, meta.raw_len as usize)
            .context("decompress index-cache entry")?;
        ensure!(
            data.len() == meta.raw_len as usize,
            "index-cache entry length mismatch"
        );
        Ok(Some(data))
    }

    fn append_entry(
        &mut self,
        number: u64,
        flags: u8,
        raw_len: u32,
        payload: &[u8],
        deps: &[(u64, u64)],
    ) -> Result<u64> {
        let mut header = [0u8; 19];
        header[..8].copy_from_slice(&number.to_le_bytes());
        header[8..10].copy_from_slice(&(deps.len() as u16).to_le_bytes());
        header[10] = flags;
        header[11..15].copy_from_slice(&raw_len.to_le_bytes());
        header[15..19].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&[ENTRY])?;
        self.file.write_all(&header)?;
        for &(start, end) in deps {
            self.file.write_all(&start.to_le_bytes())?;
            self.file.write_all(&end.to_le_bytes())?;
        }
        let payload_offset = self.file.stream_position()?;
        self.file.write_all(payload)?;
        self.end = payload_offset + payload.len() as u64;
        Ok(payload_offset)
    }

    /// Store the parsed entries for one directory and the ranges it depended on.
    pub(crate) fn put(&mut self, number: u64, payload: &[u8], deps: &[(u64, u64)]) -> Result<()> {
        ensure!(
            payload.len() <= MAX_PAYLOAD as usize,
            "directory index cache entry too large"
        );
        ensure!(
            deps.len() <= u16::MAX as usize,
            "too many dependency ranges for a directory index cache entry"
        );
        let (flags, stored) = {
            let compressed = zstd::bulk::compress(payload, ZSTD_LEVEL).unwrap_or_default();
            if !compressed.is_empty() && compressed.len() < payload.len() {
                (FLAG_ZSTD, compressed)
            } else {
                (FLAG_RAW, payload.to_vec())
            }
        };
        let dep_start = self.deps.len() as u32;
        let payload_offset =
            self.append_entry(number, flags, payload.len() as u32, &stored, deps)?;
        self.deps.extend_from_slice(deps);
        self.entries.insert(
            number,
            Meta {
                payload_offset,
                raw_len: payload.len() as u32,
                stored_len: stored.len() as u32,
                flags,
                dep_start,
                dep_len: deps.len() as u16,
            },
        );
        Ok(())
    }

    fn append_remove(&mut self, number: u64) -> Result<()> {
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&[REMOVE])?;
        self.file.write_all(&number.to_le_bytes())?;
        self.end += 9;
        Ok(())
    }

    /// Drop every entry whose dependency ranges overlap any of `ranges`.
    pub(crate) fn invalidate_ranges(&mut self, ranges: &[(u64, u64)]) -> Result<()> {
        let merged = merge_ranges(ranges);
        if merged.is_empty() {
            return Ok(());
        }
        let mut removed: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, meta)| {
                let deps = &self.deps[meta.dep_start as usize
                    ..(meta.dep_start as usize + usize::from(meta.dep_len))];
                deps.iter()
                    .any(|&(start, end)| overlaps(&merged, start, end))
            })
            .map(|(&number, _)| number)
            .collect();
        removed.sort_unstable();
        for number in removed {
            self.entries.remove(&number);
            self.append_remove(number)?;
        }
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
            "index-cache header size changed; remove the cache to rebuild it"
        );
        write_header_frame(&mut self.file, MAGIC, &payload)?;
        self.identity = identity;
        Ok(())
    }

    pub(crate) fn sync(&mut self) -> Result<()> {
        self.file.sync_data().context("sync index cache")?;
        Ok(())
    }
}

impl Drop for IndexCache {
    fn drop(&mut self) {
        let _ = self.file.sync_data();
    }
}

/// Invalidate parsed directory entries that a repair edit changed and refresh
/// the identity. The read-cache path's sidecar must already exist.
pub(crate) fn invalidate_after_edits(
    path: &Path,
    source: &mut File,
    edits: &[(u64, u64)],
) -> Result<()> {
    let mut cache = IndexCache::open_for_update(path)?;
    let ranges: Vec<(u64, u64)> = edits
        .iter()
        .map(|&(offset, len)| (offset, offset.saturating_add(len)))
        .collect();
    cache.invalidate_ranges(&ranges)?;
    cache.refresh_identity(source)?;
    cache.sync()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ntfs-index-cache-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn source_file(dir: &std::path::Path) -> File {
        let path = dir.join("source.bin");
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
    fn stores_serves_and_persists_parsed_entries() {
        let dir = scratch_dir("roundtrip");
        let reads = dir.join("reads.cache");
        let sidecar = sidecar_path(&reads);
        let mut source = source_file(&dir);
        let mut cache = IndexCache::open(&mut source, &reads).unwrap();
        let payload: Vec<u8> = (0..4096u32).flat_map(|n| n.to_le_bytes()).collect();
        cache.put(5, &payload, &[(1024, 2048), (4096, 5120)]).unwrap();
        cache.put(8, b"short", &[(8192, 9000)]).unwrap();
        drop(cache);
        assert!(sidecar.exists());

        let mut cache = IndexCache::open(&mut source, &reads).unwrap();
        assert_eq!(cache.get(5).unwrap(), Some(payload));
        assert_eq!(cache.get(8).unwrap(), Some(b"short".to_vec()));
        assert_eq!(cache.get(9).unwrap(), None);
    }

    #[test]
    fn invalidates_entries_whose_ranges_overlap_and_persists() {
        let dir = scratch_dir("invalidate");
        let reads = dir.join("reads.cache");
        let sidecar = sidecar_path(&reads);
        let mut source = source_file(&dir);
        let mut cache = IndexCache::open(&mut source, &reads).unwrap();
        cache.put(5, b"root", &[(1024, 2048)]).unwrap();
        cache.put(8, b"file", &[(8192, 9000), (12000, 13000)]).unwrap();
        cache.put(10, b"other", &[(30000, 31000)]).unwrap();
        drop(cache);

        let mut cache = IndexCache::open_for_update(&sidecar).unwrap();
        cache.invalidate_ranges(&[(8100, 8300), (12500, 12600)]).unwrap();
        cache.sync().unwrap();
        drop(cache);

        let mut cache = IndexCache::open(&mut source, &reads).unwrap();
        assert_eq!(cache.get(5).unwrap(), Some(b"root".to_vec()));
        assert_eq!(cache.get(8).unwrap(), None);
        assert_eq!(cache.get(10).unwrap(), Some(b"other".to_vec()));
    }

    #[test]
    fn refuses_entries_from_a_different_source_identity() {
        let dir = scratch_dir("identity");
        let reads = dir.join("reads.cache");
        let mut source = source_file(&dir);
        let mut cache = IndexCache::open(&mut source, &reads).unwrap();
        cache.put(5, b"root", &[(0, 1024)]).unwrap();
        drop(cache);

        let path = dir.join("source.bin");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[3..11].copy_from_slice(b"DIFFEREN");
        std::fs::write(&path, bytes).unwrap();
        let mut source = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let error = IndexCache::open(&mut source, &reads).err().unwrap();
        assert!(format!("{error:#}").contains("different source"), "{error:#}");
    }
}
