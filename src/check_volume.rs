//! Strict metadata reads for checking. The recovery scanner may salvage partial records.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{ensure, Context, Result};

use crate::parser::attribute_list::{parse_attribute_list_strict, AttrListEntry};
use crate::parser::attributes::{
    parse_attribute, Attribute, ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_END,
};
use crate::parser::boot_sector::{parse_boot_sector, BootSector};
use crate::parser::data_runs::{decode_data_runs_strict, DataRun};
use crate::parser::error::{read_u16_le, read_u32_le};
use crate::parser::fixup::apply_fixup_array;
use crate::parser::mft_record::{parse_mft_record_header, MftRecordHeader};

pub const ATTR_BITMAP: u32 = 0xb0;
pub const RECORD_MASK: u64 = (1 << 48) - 1;
// NTFS protects each 512-byte transfer unit, even on 4 KiB logical sectors.
pub(crate) const UPDATE_STRIDE: usize = 512;
const MFT_BITMAP_LIMIT: u64 = 64 * 1024 * 1024;
const ATTRIBUTE_LIST_LIMIT: u64 = 16 * 1024 * 1024;

pub struct Volume {
    file: File,
    device_block: u64,
    bytes: u64,
    pub boot: BootSector,
    mft: Stream,
    allocation: Result<Vec<u8>>,
    mft_extents: Vec<(u64, u16)>,
    overlay: Vec<(u64, Vec<u8>)>,
    cache: Option<crate::read_cache::ReadCache>,
    index_cache: Option<crate::index_cache::IndexCache>,
    tracked_reads: Option<Vec<(u64, u64)>>,
    upcase: Option<Vec<u16>>,
    upcase_loaded: bool,
}

#[derive(Clone, Default)]
pub struct Stream {
    runs: Vec<DataRun>,
    mapped: u64,
    initialized: u64,
}

pub struct Record {
    pub bytes: Vec<u8>,
    pub header: MftRecordHeader,
    pub attrs: Vec<Attribute>,
}

impl Record {
    pub(crate) fn parse(mut bytes: Vec<u8>) -> Result<Self> {
        let header = parse_mft_record_header(&bytes)?;
        let (first, used) = Self::bounds(&bytes, &header)?;
        // Reused FILE records can retain the pre-3.1 header even on a newer volume.
        let fixup_start = if header.usa_offset == 42 { 42 } else { 48 };
        strict_fixups(&mut bytes, fixup_start, first)?;
        let attrs = Self::attributes_at(&bytes, first, used)?;
        Ok(Self {
            bytes,
            header,
            attrs,
        })
    }

    /// Validate attributes whose update-sequence fixups have already been applied.
    pub(crate) fn decoded_attributes(bytes: &[u8]) -> Result<Vec<Attribute>> {
        let header = parse_mft_record_header(bytes)?;
        let (first, used) = Self::bounds(bytes, &header)?;
        Self::attributes_at(bytes, first, used)
    }

    fn bounds(bytes: &[u8], header: &MftRecordHeader) -> Result<(usize, usize)> {
        let first = usize::from(header.first_attribute_offset);
        let used = header.real_size as usize;
        ensure!(
            first >= 48 && first.is_multiple_of(8) && first < used && used <= bytes.len(),
            "invalid FILE record bounds"
        );
        ensure!(
            header.allocated_size as usize == bytes.len(),
            "invalid FILE record allocation"
        );
        Ok((first, used))
    }

    fn attributes_at(bytes: &[u8], first: usize, used: usize) -> Result<Vec<Attribute>> {
        let mut offset = first;
        let mut attrs = Vec::new();
        loop {
            if read_u32_le(&bytes[..used], offset)? == ATTR_END {
                break;
            }
            let attr = parse_attribute(&bytes[..used], offset)?;
            let length = attr.header.length as usize;
            let end = offset + length;
            let minimum = if attr.header.non_resident { 64 } else { 24 };
            ensure!(
                length >= minimum && length.is_multiple_of(8) && end <= used,
                "invalid attribute bounds at {offset:#x}"
            );
            if attr.header.name_length != 0 {
                let name_offset = usize::from(attr.header.name_offset);
                ensure!(
                    name_offset >= minimum
                        && name_offset + usize::from(attr.header.name_length) * 2 <= length,
                    "invalid attribute name bounds"
                );
            }
            if let Some(resident) = &attr.resident {
                let start = usize::from(resident.content_offset);
                ensure!(
                    start >= minimum && start + resident.content_length as usize <= length,
                    "invalid resident attribute bounds"
                );
            }
            attrs.push(attr);
            offset = end;
        }
        Ok(attrs)
    }

    pub fn named<'a>(&'a self, kind: u32, name: &str) -> Result<Option<&'a Attribute>> {
        let mut matches = self.attrs.iter().filter(|a| {
            a.header.attr_type == kind
                && usize::from(a.header.name_length) == name.len()
                && name.bytes().enumerate().all(|(i, ch)| {
                    let pos = a.header.record_offset + usize::from(a.header.name_offset) + i * 2;
                    self.bytes[pos..pos + 2] == [ch, 0]
                })
        });
        let first = matches.next();
        ensure!(
            matches.next().is_none(),
            "duplicate {name} attribute {kind:#x}"
        );
        Ok(first)
    }

    pub fn resident<'a>(&'a self, attr: &Attribute) -> Result<&'a [u8]> {
        attr.resident_content(&self.bytes)
            .context("expected resident attribute")
    }

    pub fn reference(&self, number: u64) -> u64 {
        number | (u64::from(self.header.sequence_number) << 48)
    }
}

/// Validate the protection array before using the recovery parser's fixup routine.
pub fn strict_fixups(bytes: &mut [u8], minimum: usize, limit: usize) -> Result<()> {
    let sector = UPDATE_STRIDE;
    let offset = usize::from(read_u16_le(bytes, 4)?);
    let count = usize::from(read_u16_le(bytes, 6)?);
    ensure!(
        bytes.len().is_multiple_of(sector)
            && count == bytes.len() / sector + 1
            && offset >= minimum
            && offset.is_multiple_of(2)
            && offset + count * 2 <= limit.min(sector - 2),
        "invalid update sequence (fixup) bounds"
    );
    apply_fixup_array(bytes, offset, count, sector)?;
    Ok(())
}

/// Grow an attribute in place inside an MFT record buffer by `delta` bytes,
/// shifting its following attributes and the end marker toward the record tail.
/// `resident_content` also advances the resident content length field.
pub(crate) fn grow_attribute_in_record(
    bytes: &mut [u8],
    attr_offset: usize,
    delta: usize,
    resident_content: bool,
) -> Result<()> {
    if delta == 0 {
        return Ok(());
    }
    ensure!(
        delta.is_multiple_of(8),
        "attribute growth must be 8-byte aligned"
    );
    ensure!(bytes.len() >= 48, "short MFT record");
    let used = u32::from_le_bytes(bytes[0x18..0x1C].try_into().unwrap()) as usize;
    ensure!(
        used <= bytes.len() && used + delta <= bytes.len(),
        "no room in MFT record to grow attribute"
    );
    ensure!(
        attr_offset + 8 <= used,
        "attribute offset outside record used size"
    );
    let attr_len = u32::from_le_bytes(bytes[attr_offset + 4..attr_offset + 8].try_into().unwrap())
        as usize;
    let attr_end = attr_offset
        .checked_add(attr_len)
        .context("attribute offset overflow")?;
    ensure!(attr_end <= used, "attribute exceeds record used size");
    bytes.copy_within(attr_end..used, attr_end + delta);
    bytes[attr_end..attr_end + delta].fill(0);
    bytes[attr_offset + 4..attr_offset + 8]
        .copy_from_slice(&((attr_len + delta) as u32).to_le_bytes());
    if resident_content {
        ensure!(
            attr_offset + 20 <= used,
            "resident attribute header outside record"
        );
        let content_len =
            u32::from_le_bytes(bytes[attr_offset + 16..attr_offset + 20].try_into().unwrap())
                as usize;
        bytes[attr_offset + 16..attr_offset + 20]
            .copy_from_slice(&((content_len + delta) as u32).to_le_bytes());
    }
    bytes[0x18..0x1C].copy_from_slice(&((used + delta) as u32).to_le_bytes());
    Ok(())
}

/// Restore the update sequence trailers after editing a validated record.
pub fn protect_record(bytes: &mut [u8]) -> Result<()> {
    let sector = UPDATE_STRIDE;
    let offset = usize::from(read_u16_le(bytes, 4)?);
    let count = usize::from(read_u16_le(bytes, 6)?);
    let sequence = match read_u16_le(bytes, offset)?.wrapping_add(1) {
        0 | 0xffff => 1,
        value => value,
    };
    bytes[offset..offset + 2].copy_from_slice(&sequence.to_le_bytes());
    for n in 1..count {
        let tail = n * sector - 2;
        let word = read_u16_le(bytes, tail)?;
        let pos = offset + n * 2;
        bytes[pos..pos + 2].copy_from_slice(&word.to_le_bytes());
        bytes[tail..tail + 2].copy_from_slice(&sequence.to_le_bytes());
    }
    Ok(())
}

impl Stream {
    pub(crate) fn append(
        &mut self,
        record: &Record,
        attr: &Attribute,
        boot: &BootSector,
    ) -> Result<()> {
        self.append_extent(record, attr, boot, false)
    }

    /// Append a non-resident metadata extent continuation.
    ///
    /// Some INDEX_ALLOCATION continuation extents were left behind by the
    /// journal-only recovery with a non-zero attribute flag set and zero
    /// allocated/real/initialized sizes. Their run lists and VCN ranges are
    /// still intact, so the extent is accepted as long as it is not marked
    /// sparse, encrypted or compressed and continues the mapped VCN stream.
    pub(crate) fn append_metadata_extent(
        &mut self,
        record: &Record,
        attr: &Attribute,
        boot: &BootSector,
    ) -> Result<()> {
        self.append_extent(record, attr, boot, true)
    }

    fn append_extent(
        &mut self,
        record: &Record,
        attr: &Attribute,
        boot: &BootSector,
        allow_flag_bits: bool,
    ) -> Result<()> {
        let desc = attr
            .non_resident
            .as_ref()
            .context("expected nonresident stream")?;
        let cluster = u64::from(boot.cluster_size);
        // Continuation extents from journal-only recovery can carry arbitrary
        // stale flag bits (observed 0x49: sparse/0x40/0x08 bits) with zero
        // sizes while their run lists stay fully physical and valid; the run
        // validation below still rejects sparse/out-of-range runs. Base
        // extents and ordinary streams must have flags == 0.
        let flags_ok = if allow_flag_bits && desc.start_vcn > 0 {
            true
        } else {
            attr.header.flags == 0
        };
        ensure!(
            flags_ok
                && desc.compression_unit == 0
                && desc.start_vcn == self.mapped / cluster,
            "unsupported stream flags or noncontiguous extent"
        );
        let minimum = if attr.header.name_length == 0 {
            64
        } else {
            usize::from(attr.header.name_offset) + usize::from(attr.header.name_length) * 2
        };
        ensure!(
            usize::from(desc.data_runs_offset) >= minimum,
            "invalid run list offset"
        );
        let runs = decode_data_runs_strict(
            attr.data_run_bytes(&record.bytes)
                .context("missing run list")?,
        )?;
        let max_clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
        let mut count = 0u64;
        for run in &runs {
            ensure!(
                !run.is_sparse
                    && run.cluster_offset != 0
                    && run.cluster_offset <= max_clusters
                    && run.cluster_count <= max_clusters - run.cluster_offset,
                "invalid or sparse metadata run"
            );
            count = count
                .checked_add(run.cluster_count)
                .context("stream size overflow")?;
        }
        ensure!(
            count != 0
                && desc
                    .end_vcn
                    .checked_sub(desc.start_vcn)
                    .and_then(|n| n.checked_add(1))
                    == Some(count),
            "run list does not cover its declared VCN range"
        );
        if desc.start_vcn == 0 {
            ensure!(
                desc.initialized_size <= desc.real_size
                    && desc.real_size <= desc.allocated_size
                    && desc.allocated_size <= max_clusters * cluster,
                "invalid stream sizes"
            );
            self.initialized = desc.initialized_size;
        }
        self.mapped = self
            .mapped
            .checked_add(count * cluster)
            .context("stream size overflow")?;
        ensure!(
            self.mapped <= max_clusters * cluster,
            "metadata stream exceeds the volume"
        );
        self.runs.extend(runs);
        Ok(())
    }

    pub fn single(record: &Record, attr: &Attribute, boot: &BootSector) -> Result<Self> {
        let mut result = Self::default();
        result.append(record, attr, boot)?;
        result.complete()?;
        Ok(result)
    }

    pub(crate) fn complete(&self) -> Result<()> {
        ensure!(
            self.initialized <= self.mapped,
            "missing nonresident stream extents"
        );
        let mut physical: Vec<_> = self.runs.iter().collect();
        physical.sort_unstable_by_key(|run| run.cluster_offset);
        ensure!(
            !physical.windows(2).any(|pair| {
                pair[0].cluster_offset + pair[0].cluster_count > pair[1].cluster_offset
            }),
            "overlapping metadata runs"
        );
        Ok(())
    }

    pub fn len(&self) -> u64 {
        self.initialized
    }

    fn ranges(&self, cluster: u64, mut offset: u64, len: usize) -> Result<Vec<(u64, usize)>> {
        ensure!(
            offset
                .checked_add(len as u64)
                .is_some_and(|end| { end <= self.initialized.min(self.mapped) }),
            "metadata read beyond the mapped and initialized stream"
        );
        let mut remaining = len;
        let mut ranges = Vec::new();
        for run in &self.runs {
            let run_size = run.cluster_count * cluster;
            if offset >= run_size {
                offset -= run_size;
                continue;
            }
            let count = remaining.min((run_size - offset).try_into().unwrap_or(usize::MAX));
            ranges.push((run.cluster_offset * cluster + offset, count));
            remaining -= count;
            if remaining == 0 {
                break;
            }
            offset = 0;
        }
        ensure!(remaining == 0, "metadata stream has missing runs");
        Ok(ranges)
    }
}

const UPCASE_RECORD: u64 = 10;
const UPCASE_BYTES: usize = 2 * (1 << 16);

fn read_upcase_table(volume: &mut Volume) -> Option<Vec<u16>> {
    let record = volume.file_record(UPCASE_RECORD).ok()?;
    if !record.header.is_in_use() {
        return None;
    }
    let attr = record.named(ATTR_DATA, "").ok()??;
    let bytes = volume
        .attribute_bytes(&record, attr, UPCASE_BYTES as u64)
        .ok()?;
    if bytes.len() != UPCASE_BYTES {
        return None;
    }
    let table: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let ascii_ok = (0u16..=127).all(|unit| {
        table[usize::from(unit)] == u16::from((unit as u8).to_ascii_uppercase())
    });
    ascii_ok.then_some(table)
}

impl Volume {
    pub fn open(file: File, forward_only: bool) -> Result<Self> {
        Self::open_with_overlay(file, forward_only, Vec::new())
    }

    /// Open a volume whose repeated reads are served from, and recorded in, a
    /// persistent read cache bound to the source identity.
    pub(crate) fn open_cached(
        mut file: File,
        forward_only: bool,
        cache: Option<&Path>,
    ) -> Result<Self> {
        let (cache, index_cache) = match cache {
            Some(path) => {
                let cache = crate::read_cache::ReadCache::open(&mut file, path)?;
                let index_cache = crate::index_cache::IndexCache::open(&mut file, path)?;
                (Some(cache), Some(index_cache))
            }
            None => (None, None),
        };
        Self::open_with(file, forward_only, Vec::new(), cache, index_cache)
    }

    pub(crate) fn open_with_overlay(
        file: File,
        forward_only: bool,
        overlay: Vec<(u64, Vec<u8>)>,
    ) -> Result<Self> {
        Self::open_with(file, forward_only, overlay, None, None)
    }

    fn open_with(
        mut file: File,
        forward_only: bool,
        overlay: Vec<(u64, Vec<u8>)>,
        cache: Option<crate::read_cache::ReadCache>,
        index_cache: Option<crate::index_cache::IndexCache>,
    ) -> Result<Self> {
        let (bytes, device_block) = geometry(&file)?;
        let mut boot_bytes = vec![0; device_block.max(512) as usize];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut boot_bytes)
            .context("read NTFS boot sector")?;
        let boot = parse_boot_sector(&boot_bytes)?;
        let sector = u64::from(boot.bytes_per_sector);
        let cluster = u64::from(boot.cluster_size);
        let volume_bytes = boot
            .total_sectors
            .checked_mul(sector)
            .context("volume size overflow")?;
        ensure!(
            matches!(sector, 512 | 1024 | 2048 | 4096)
                && cluster.is_power_of_two()
                && cluster >= sector
                && cluster <= 2 * 1024 * 1024
                && volume_bytes <= bytes
                && boot.mft_start_cluster != 0
                && boot.mft_start_cluster < volume_bytes / cluster
                && boot.mft_mirror_start_cluster != 0
                && boot.mft_mirror_start_cluster < volume_bytes / cluster
                && boot.mft_start_cluster != boot.mft_mirror_start_cluster,
            "invalid NTFS volume geometry"
        );
        for record in [boot.mft_record_size, boot.index_record_size] {
            ensure!(
                record.is_power_of_two() && record >= UPDATE_STRIDE as u32 && record <= 65536,
                "unsupported NTFS record geometry"
            );
        }
        let start = boot.mft_start_cluster * cluster;
        let record_size = boot.mft_record_size as usize;
        let mut volume = Self {
            file,
            device_block,
            bytes,
            boot,
            mft: Stream::default(),
            allocation: Ok(Vec::new()),
            mft_extents: Vec::new(),
            overlay,
            cache,
            index_cache,
            tracked_reads: None,
            upcase: None,
            upcase_loaded: false,
        };
        let mut bytes = vec![0; record_size];
        volume.read_at(start, &mut bytes)?;
        let base = Record::parse(bytes).context("invalid MFT record 0")?;
        ensure!(
            base.header.is_in_use() && base.header.base_record_reference == 0,
            "invalid MFT base record"
        );
        let data = base
            .named(ATTR_DATA, "")?
            .context("MFT DATA stream missing")?;
        let mut mft = Stream::default();
        mft.append(&base, data, &volume.boot)?;
        volume.mft_extents.push((0, data.header.attribute_id));
        let entries = volume.read_mft_attribute_list(&base);
        if mft.initialized > mft.mapped {
            let mut data_extents: Vec<_> = entries
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{error:#}"))?
                .iter()
                .filter(|entry| {
                    entry.attr_type == ATTR_DATA && entry.name_length == 0 && entry.start_vcn != 0
                })
                .collect();
            data_extents.sort_unstable_by_key(|entry| entry.start_vcn);
            for entry in data_extents {
                let extension = volume.read_mft_extension(&mft, &base, entry)?;
                let attr = listed_attribute(&extension, entry)?;
                mft.append(&extension, attr, &volume.boot)?;
                volume
                    .mft_extents
                    .push((entry.mft_record_number, attr.header.attribute_id));
            }
        }
        mft.complete()?;
        ensure!(
            mft.len().is_multiple_of(record_size as u64),
            "partial initialized MFT record"
        );
        ensure!(
            mft.ranges(cluster, 0, record_size)? == [(start, record_size)],
            "MFT mapping does not match the boot sector"
        );
        let allocation = entries.and_then(|entries| volume.read_mft_bitmap(&mft, &base, &entries));
        volume.allocation = if forward_only {
            allocation
        } else {
            Ok(allocation?)
        };
        volume.mft = mft;
        Ok(volume)
    }

    fn read_mft_attribute_list(&mut self, base: &Record) -> Result<Vec<AttrListEntry>> {
        let Some(attr) = base.named(ATTR_ATTRIBUTE_LIST, "")? else {
            return Ok(Vec::new());
        };
        let bytes = self
            .attribute_bytes(base, attr, ATTRIBUTE_LIST_LIMIT)
            .context("read MFT attribute list")?;
        parse_attribute_list_strict(&bytes).context("parse MFT attribute list")
    }

    fn read_mft_extension(
        &mut self,
        mft: &Stream,
        base: &Record,
        entry: &AttrListEntry,
    ) -> Result<Record> {
        let number = entry.mft_record_number;
        let size = u64::from(self.boot.mft_record_size);
        let offset = number
            .checked_mul(size)
            .context("MFT extension offset overflow")?;
        let mut bytes = vec![0; size as usize];
        self.read_stream(mft, offset, &mut bytes)
            .with_context(|| format!("read MFT extension record {number}"))?;
        let extension =
            Record::parse(bytes).with_context(|| format!("parse MFT extension record {number}"))?;
        ensure!(
            number != 0
                && extension.header.is_in_use()
                && extension.header.base_record_reference == base.reference(0)
                && extension.reference(number) == entry.mft_reference,
            "incorrect MFT extension reference for record {number}"
        );
        Ok(extension)
    }

    fn read_mft_bitmap(
        &mut self,
        mft: &Stream,
        base: &Record,
        entries: &[AttrListEntry],
    ) -> Result<Vec<u8>> {
        let base_attr = base.named(ATTR_BITMAP, "")?;
        let mut extents: Vec<_> = entries
            .iter()
            .filter(|entry| entry.attr_type == ATTR_BITMAP && entry.name_length == 0)
            .collect();
        extents.sort_unstable_by_key(|entry| entry.start_vcn);
        ensure!(
            !extents
                .windows(2)
                .any(|pair| pair[0].start_vcn == pair[1].start_vcn),
            "duplicate MFT allocation bitmap extent"
        );
        if let Some(entry) = extents.first().filter(|entry| entry.mft_record_number == 0) {
            ensure!(
                entry.start_vcn == 0
                    && entry.mft_reference == base.reference(0)
                    && base_attr.is_some_and(|attr| attr.header.attribute_id == entry.attribute_id),
                "incorrect base MFT allocation bitmap reference"
            );
            extents.remove(0);
        }
        let allocation = match (base_attr, extents.as_slice()) {
            (Some(attr), []) => self.attribute_bytes(base, attr, MFT_BITMAP_LIMIT)?,
            (None, []) => anyhow::bail!("MFT allocation bitmap missing"),
            (base_attr, extents) => self.read_extended_mft_bitmap(mft, base, base_attr, extents)?,
        };
        ensure!(
            allocation.len() as u64 * 8 >= mft.len() / u64::from(self.boot.mft_record_size)
                && bit(&allocation, 0)
                && extents
                    .iter()
                    .all(|entry| bit(&allocation, entry.mft_record_number)),
            "invalid MFT allocation bitmap"
        );
        Ok(allocation)
    }

    fn read_extended_mft_bitmap(
        &mut self,
        mft: &Stream,
        base: &Record,
        base_attr: Option<&Attribute>,
        extents: &[&AttrListEntry],
    ) -> Result<Vec<u8>> {
        let mut bitmap = Stream::default();
        if let Some(attr) = base_attr {
            bitmap.append(base, attr, &self.boot)?;
        }
        for entry in extents {
            let extension = self.read_mft_extension(mft, base, entry)?;
            let attr = listed_attribute(&extension, entry)?;
            if !attr.header.non_resident {
                ensure!(
                    base_attr.is_none() && extents.len() == 1,
                    "resident MFT allocation bitmap with additional extents"
                );
                return self.attribute_bytes(&extension, attr, MFT_BITMAP_LIMIT);
            }
            bitmap.append(&extension, attr, &self.boot)?;
        }
        bitmap.complete()?;
        self.stream_bytes(&bitmap, MFT_BITMAP_LIMIT)
    }

    pub fn allocation_issue(&self) -> Option<&anyhow::Error> {
        self.allocation.as_ref().err()
    }

    pub(crate) fn scan_fragments(&self) -> Vec<crate::types::MftFragment> {
        let cluster = u64::from(self.boot.cluster_size);
        let record = u64::from(self.boot.mft_record_size);
        let mut logical = 0u64;
        let mut fragments = Vec::new();
        for run in &self.mft.runs {
            let bytes = run.cluster_count * cluster;
            // A partial FILE at an extent edge cannot be inferred by the
            // physical scanner. Its header remains a separate candidate.
            if logical.is_multiple_of(record) {
                fragments.push(crate::types::MftFragment {
                    logical_start: logical / record,
                    cluster_start: run.cluster_offset,
                    cluster_count: run.cluster_count,
                });
            }
            logical += bytes;
        }
        fragments
    }

    pub fn occupied(&self, number: u64) -> Option<bool> {
        self.allocation
            .as_ref()
            .ok()
            .map(|allocated| bit(allocated, number))
    }

    pub fn record_count(&self) -> u64 {
        self.mft.len() / u64::from(self.boot.mft_record_size)
    }

    pub fn record_ranges(&self, number: u64) -> Result<Vec<(u64, usize)>> {
        ensure!(
            number < self.record_count(),
            "MFT record {number} outside initialized table"
        );
        let size = self.boot.mft_record_size as usize;
        self.mft.ranges(
            u64::from(self.boot.cluster_size),
            number * size as u64,
            size,
        )
    }

    pub fn raw_record(&mut self, number: u64) -> Result<Vec<u8>> {
        let mut bytes = vec![0; self.boot.mft_record_size as usize];
        let mut cursor = 0;
        for (physical, count) in self.record_ranges(number)? {
            self.read_at(physical, &mut bytes[cursor..cursor + count])?;
            cursor += count;
        }
        Ok(bytes)
    }

    pub fn file_record(&mut self, number: u64) -> Result<Record> {
        let bytes = self
            .raw_record(number)
            .with_context(|| format!("read MFT record {number}"))?;
        Record::parse(bytes).with_context(|| format!("parse MFT record {number}"))
    }

    pub fn record(&mut self, number: u64) -> Result<Record> {
        let record = self.file_record(number)?;
        if let Some(occupied) = self.occupied(number) {
            ensure!(
                record.header.is_in_use() == occupied,
                "MFT bitmap and record {number} disagree"
            );
        }
        Ok(record)
    }

    pub fn stream_ranges(
        &self,
        stream: &Stream,
        offset: u64,
        len: usize,
    ) -> Result<Vec<(u64, usize)>> {
        stream.ranges(u64::from(self.boot.cluster_size), offset, len)
    }

    pub fn verify_free(&mut self, number: u64) -> Result<()> {
        ensure!(
            self.occupied(number) == Some(false),
            "MFT record is not confirmed free"
        );
        let bytes = self.raw_record(number)?;
        if !bytes.iter().all(|byte| *byte == 0) {
            let record = Record::parse(bytes)?;
            ensure!(!record.header.is_in_use(), "MFT bitmap and record disagree");
        }
        Ok(())
    }

    /// Visit bitmap-allocated FILE records, even when their headers say they are unused.
    pub fn visit_records(
        &mut self,
        mut visit: impl FnMut(&mut Self, u64, Result<Record>),
    ) -> Result<()> {
        ensure!(
            self.allocation_issue().is_none(),
            "MFT scan requires a valid allocation bitmap"
        );
        self.visit_mft_slots(true, |volume, number, result| {
            visit(
                volume,
                number,
                result.and_then(|slot| slot.context("empty allocated FILE slot")),
            );
            Ok(())
        })
    }

    /// Read every initialized slot, including those the MFT bitmap marks free.
    pub fn visit_slots(
        &mut self,
        mut visit: impl FnMut(&mut Self, u64, Result<Option<Record>>),
    ) -> Result<()> {
        self.try_visit_slots(|volume, number, result| {
            visit(volume, number, result);
            Ok(())
        })
    }

    pub(crate) fn try_visit_slots(
        &mut self,
        visit: impl FnMut(&mut Self, u64, Result<Option<Record>>) -> Result<()>,
    ) -> Result<()> {
        self.visit_mft_slots(false, visit)
    }

    fn visit_mft_slots(
        &mut self,
        allocated_only: bool,
        mut visit: impl FnMut(&mut Self, u64, Result<Option<Record>>) -> Result<()>,
    ) -> Result<()> {
        let size = self.boot.mft_record_size as usize;
        let batch = (1024 * 1024 / size) as u64;
        let mut buffer = vec![0; batch as usize * size];
        for first in (0..self.record_count()).step_by(batch as usize) {
            let end = (first + batch).min(self.record_count());
            if allocated_only && !(first..end).any(|number| self.occupied(number) == Some(true)) {
                continue;
            }
            let bytes = &mut buffer[..(end - first) as usize * size];
            let mut position = 0;
            let ranges = self.stream_ranges(&self.mft, first * size as u64, bytes.len())?;
            let complete = ranges.into_iter().all(|(offset, count)| {
                let result = self.read_at(offset, &mut bytes[position..position + count]);
                position += count;
                result.is_ok()
            });
            for number in first..end {
                if allocated_only && self.occupied(number) != Some(true) {
                    continue;
                }
                let parse = |bytes: &[u8]| {
                    if bytes.iter().all(|&byte| byte == 0) {
                        Ok(None)
                    } else {
                        Record::parse(bytes.to_vec()).map(Some)
                    }
                };
                let result = if complete {
                    let offset = (number - first) as usize * size;
                    parse(&bytes[offset..offset + size])
                } else {
                    // Isolate read failures so a bad sector does not hide adjacent records.
                    self.raw_record(number).and_then(|bytes| parse(&bytes))
                };
                visit(self, number, result)?;
            }
        }
        Ok(())
    }

    pub fn read_stream(&mut self, stream: &Stream, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let mut cursor = 0;
        for (physical, count) in
            stream.ranges(u64::from(self.boot.cluster_size), offset, bytes.len())?
        {
            self.read_at(physical, &mut bytes[cursor..cursor + count])?;
            cursor += count;
        }
        Ok(())
    }

    pub fn attribute_bytes(
        &mut self,
        record: &Record,
        attr: &Attribute,
        limit: u64,
    ) -> Result<Vec<u8>> {
        if !attr.header.non_resident {
            return Ok(record.resident(attr)?.to_vec());
        }
        let stream = Stream::single(record, attr, &self.boot)?;
        self.stream_bytes(&stream, limit)
    }

    fn stream_bytes(&mut self, stream: &Stream, limit: u64) -> Result<Vec<u8>> {
        ensure!(
            stream.len() <= limit,
            "metadata stream exceeds the {limit}-byte inspection limit"
        );
        let mut bytes = vec![0; stream.len() as usize];
        self.read_stream(stream, 0, &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn mft_bitmap_bytes(&self) -> Result<Vec<u8>> {
        self.allocation
            .as_ref()
            .map(|bytes| bytes.clone())
            .map_err(|error| anyhow::anyhow!("{error:#}"))
    }

    fn split_metadata_edits(
        ranges: &[(u64, usize)],
        original: &[u8],
        replacement: &[u8],
    ) -> Result<Vec<(u64, Vec<u8>, Vec<u8>)>> {
        ensure!(
            original.len() == replacement.len(),
            "metadata rewrite length mismatch"
        );
        let mut cursor = 0usize;
        let mut edits = Vec::new();
        for &(offset, length) in ranges {
            let end = cursor + length;
            ensure!(end <= original.len(), "metadata range exceeds bytes");
            if original[cursor..end] != replacement[cursor..end] {
                edits.push((
                    offset,
                    original[cursor..end].to_vec(),
                    replacement[cursor..end].to_vec(),
                ));
            }
            cursor = end;
        }
        ensure!(
            cursor == original.len(),
            "metadata ranges do not cover bytes"
        );
        Ok(edits)
    }

    /// Plan byte edits for one named attribute stream of an MFT record.
    pub(crate) fn plan_attr_bytes_edits(
        &mut self,
        record_number: u64,
        attr_type: u32,
        attr_name: &str,
        new_bytes: &[u8],
    ) -> Result<Vec<(u64, Vec<u8>, Vec<u8>)>> {
        let record = self.file_record(record_number)?;
        let attr = record
            .named(attr_type, attr_name)?
            .with_context(|| format!("attribute {attr_type:#x} '{attr_name}' missing"))?;
        if !attr.header.non_resident {
            let old = record.resident(attr)?.to_vec();
            ensure!(
                old.len() == new_bytes.len(),
                "attribute rewrite length changed"
            );
            if old == new_bytes {
                return Ok(Vec::new());
            }
            let resident = attr.resident.as_ref().context("resident header missing")?;
            let start = attr.header.record_offset + usize::from(resident.content_offset);
            let original_record = self.raw_record(record_number)?;
            let mut decoded = record.bytes.clone();
            decoded[start..start + old.len()].copy_from_slice(new_bytes);
            protect_record(&mut decoded)?;
            let ranges = self.record_ranges(record_number)?;
            return Self::split_metadata_edits(&ranges, &original_record, &decoded);
        }
        let stream = Stream::single(&record, attr, &self.boot)?;
        ensure!(
            stream.len() == new_bytes.len() as u64,
            "attribute rewrite length changed"
        );
        let mut old = vec![0; new_bytes.len()];
        self.read_stream(&stream, 0, &mut old)?;
        if old == new_bytes {
            return Ok(Vec::new());
        }
        let ranges = stream.ranges(u64::from(self.boot.cluster_size), 0, new_bytes.len())?;
        Self::split_metadata_edits(&ranges, &old, new_bytes)
    }

    /// Plan edits to the MFT allocation bitmap, including attribute-list extents.
    pub(crate) fn plan_mft_bitmap_edits(
        &mut self,
        new_bytes: &[u8],
    ) -> Result<Vec<(u64, Vec<u8>, Vec<u8>)>> {
        let mft = self.mft.clone();
        let base = self.file_record(0)?;
        let entries = self.read_mft_attribute_list(&base)?;
        let base_attr = base.named(ATTR_BITMAP, "")?;
        let mut extents: Vec<_> = entries
            .iter()
            .filter(|entry| entry.attr_type == ATTR_BITMAP && entry.name_length == 0)
            .collect();
        extents.sort_unstable_by_key(|entry| entry.start_vcn);
        ensure!(
            !extents
                .windows(2)
                .any(|pair| pair[0].start_vcn == pair[1].start_vcn),
            "duplicate MFT allocation bitmap extent"
        );
        if let Some(entry) = extents.first().filter(|entry| entry.mft_record_number == 0) {
            ensure!(
                entry.start_vcn == 0
                    && entry.mft_reference == base.reference(0)
                    && base_attr.is_some_and(|attr| attr.header.attribute_id == entry.attribute_id),
                "incorrect base MFT allocation bitmap reference"
            );
            extents.remove(0);
        }
        match (base_attr, extents.as_slice()) {
            (Some(_), []) => self.plan_attr_bytes_edits(0, ATTR_BITMAP, "", new_bytes),
            (None, [entry]) => {
                let extension = self.read_mft_extension(&mft, &base, entry)?;
                let attr = listed_attribute(&extension, entry)?;
                if !attr.header.non_resident {
                    return self.plan_attr_bytes_edits(
                        entry.mft_record_number,
                        ATTR_BITMAP,
                        "",
                        new_bytes,
                    );
                }
                let mut stream = Stream::default();
                stream.append(&extension, attr, &self.boot)?;
                stream.complete()?;
                let old = self.mft_bitmap_bytes()?;
                ensure!(old.len() == new_bytes.len(), "MFT bitmap length changed");
                if old == new_bytes {
                    return Ok(Vec::new());
                }
                let ranges =
                    stream.ranges(u64::from(self.boot.cluster_size), 0, new_bytes.len())?;
                Self::split_metadata_edits(&ranges, &old, new_bytes)
            }
            (base_attr, extents) => {
                let mut stream = Stream::default();
                if let Some(attr) = base_attr {
                    stream.append(&base, attr, &self.boot)?;
                }
                for entry in extents {
                    let extension = self.read_mft_extension(&mft, &base, entry)?;
                    let attr = listed_attribute(&extension, entry)?;
                    ensure!(
                        attr.header.non_resident,
                        "resident MFT bitmap extent in a multi-extent bitmap"
                    );
                    stream.append(&extension, attr, &self.boot)?;
                }
                stream.complete()?;
                let old = self.mft_bitmap_bytes()?;
                ensure!(old.len() == new_bytes.len(), "MFT bitmap length changed");
                if old == new_bytes {
                    return Ok(Vec::new());
                }
                let ranges =
                    stream.ranges(u64::from(self.boot.cluster_size), 0, new_bytes.len())?;
                Self::split_metadata_edits(&ranges, &old, new_bytes)
            }
        }
    }

    pub(crate) fn is_mft_extent(&self, number: u64, attr: &Attribute) -> bool {
        attr.header.attr_type == ATTR_DATA
            && attr.header.name_length == 0
            && self
                .mft_extents
                .contains(&(number, attr.header.attribute_id))
    }

    pub(crate) fn size(&self) -> u64 {
        self.bytes
    }

    pub(crate) fn device_block(&self) -> u64 {
        self.device_block
    }

    pub(crate) fn overlay(&mut self, patch: Option<(u64, Vec<u8>)>) {
        self.overlay = patch.into_iter().collect();
    }

    /// Start recording the source ranges that later reads depend on.
    pub(crate) fn begin_read_tracking(&mut self) {
        self.tracked_reads = Some(Vec::new());
    }

    /// Stop recording and return the merged dependency ranges (`start`, `end`).
    pub(crate) fn end_read_tracking(&mut self) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = self
            .tracked_reads
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|(offset, len)| (offset, offset.saturating_add(len)))
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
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

    pub(crate) fn cached_index_entries(&mut self, number: u64) -> Result<Option<Vec<u8>>> {
        match self.index_cache.as_mut() {
            Some(cache) => cache.get(number),
            None => Ok(None),
        }
    }

    pub(crate) fn store_index_entries(
        &mut self,
        number: u64,
        payload: &[u8],
        deps: &[(u64, u64)],
    ) -> Result<()> {
        if let Some(cache) = self.index_cache.as_mut() {
            cache.put(number, payload, deps)?;
        }
        Ok(())
    }

    /// Load and cache the volume's `$UpCase` mapping (record 10, unnamed DATA).
    pub(crate) fn upcase_table(&mut self) -> Option<&[u16]> {
        if !self.upcase_loaded {
            self.upcase = read_upcase_table(self);
            self.upcase_loaded = true;
        }
        self.upcase.as_deref()
    }

    /// Read source bytes directly, bypassing the persistent read cache and overlays.
    pub(crate) fn read_raw_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .context("disk offset overflow")?;
        ensure!(end <= self.bytes, "disk read outside the partition");
        read_source_at(&mut self.file, self.device_block, self.bytes, offset, bytes)?;
        Ok(())
    }

    pub(crate) fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .context("disk offset overflow")?;
        ensure!(end <= self.bytes, "disk read outside the partition");
        let cached = match self.cache.as_mut() {
            Some(cache) if bytes.len() <= crate::read_cache::MAX_ENTRY_BYTES => {
                cache.read(offset, bytes)?
            }
            _ => false,
        };
        if !cached {
            read_source_at(&mut self.file, self.device_block, self.bytes, offset, bytes)?;
            if let Some(cache) = self.cache.as_mut() {
                cache.store(offset, bytes)?;
            }
        }
        if let Some(tracked) = self.tracked_reads.as_mut() {
            tracked.push((offset, bytes.len() as u64));
        }
        for (start, replacement) in &self.overlay {
            let first = offset.max(*start);
            let last = end.min(start + replacement.len() as u64);
            if first < last {
                bytes[(first - offset) as usize..(last - offset) as usize].copy_from_slice(
                    &replacement[(first - start) as usize..(last - start) as usize],
                );
            }
        }
        Ok(())
    }
}

/// Bounded, device-aligned reads, including from a volume whose MFT cannot open.
pub(crate) fn read_source_at(
    file: &mut File,
    block: u64,
    size: u64,
    offset: u64,
    bytes: &mut [u8],
) -> Result<()> {
    let end = offset
        .checked_add(bytes.len() as u64)
        .context("disk offset overflow")?;
    ensure!(end <= size, "disk read outside the partition");
    if offset.is_multiple_of(block) && end.is_multiple_of(block) {
        file.seek(SeekFrom::Start(offset))
            .with_context(|| format!("seek source to offset {offset}"))?;
        file.read_exact(bytes)
            .with_context(|| format!("read {} bytes at offset {offset}", bytes.len()))?;
    } else {
        let start = offset / block * block;
        let rounded_end = end.div_ceil(block) * block;
        let mut buffer = vec![0; (rounded_end - start) as usize];
        file.seek(SeekFrom::Start(start))
            .with_context(|| format!("seek source to aligned offset {start}"))?;
        file.read_exact(&mut buffer)
            .with_context(|| format!("read {} aligned bytes at offset {start}", buffer.len()))?;
        let prefix = (offset - start) as usize;
        bytes.copy_from_slice(&buffer[prefix..prefix + bytes.len()]);
    }
    Ok(())
}

fn listed_attribute<'a>(record: &'a Record, entry: &AttrListEntry) -> Result<&'a Attribute> {
    record
        .attrs
        .iter()
        .find(|attr| {
            attr.header.attr_type == entry.attr_type
                && attr.header.name_length == 0
                && attr.header.attribute_id == entry.attribute_id
                && attr
                    .non_resident
                    .as_ref()
                    .map_or(0, |extent| extent.start_vcn)
                    == entry.start_vcn
        })
        .with_context(|| {
            format!(
                "listed attribute {:#x} missing from MFT record {}",
                entry.attr_type, entry.mft_record_number
            )
        })
}

pub fn bit(bitmap: &[u8], number: u64) -> bool {
    usize::try_from(number / 8)
        .ok()
        .and_then(|i| bitmap.get(i))
        .is_some_and(|byte| byte & (1 << (number % 8)) != 0)
}

pub fn open_source(path: &Path) -> Result<File> {
    Ok(File::open(source_path(path)?)?)
}

pub(crate) fn source_path(path: &Path) -> Result<std::path::PathBuf> {
    let meta = path
        .metadata()
        .with_context(|| format!("inspect {}", path.display()))?;
    // Avoid opening a FIFO or another special file that cannot be used as a volume.
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::FileTypeExt;
        if meta.file_type().is_char_device() || meta.file_type().is_block_device() {
            let canonical = path.canonicalize()?;
            let name = canonical
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            let partition = name
                .strip_prefix("rdisk")
                .or_else(|| name.strip_prefix("disk"))
                .and_then(|suffix| suffix.split_once('s'));
            ensure!(
                canonical.parent() == Some(Path::new("/dev"))
                    && partition.is_some_and(|(disk, slice)| {
                        !disk.is_empty()
                            && !slice.is_empty()
                            && disk
                                .bytes()
                                .chain(slice.bytes())
                                .all(|b| b.is_ascii_digit())
                    }),
                "specify an NTFS partition device, such as /dev/rdiskNsM"
            );
            return Ok(canonical);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        if meta.file_type().is_block_device() {
            return Ok(path.canonicalize()?);
        }
    }
    ensure!(meta.is_file(), "specify a regular NTFS partition image");
    Ok(path.canonicalize()?)
}

pub(crate) fn geometry(file: &File) -> Result<(u64, u64)> {
    let meta = file.metadata()?;
    if meta.is_file() {
        return Ok((meta.len(), 1));
    }
    #[cfg(target_os = "macos")]
    return macos_geometry(file);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        extern "C" {
            fn ioctl(fd: std::ffi::c_int, request: std::ffi::c_ulong, ...) -> std::ffi::c_int;
        }
        let mut block = 0u32;
        // Linux BLKSSZGET. Query the device's logical I/O block, independently
        // of the boot sector, then obtain the size from the open block device.
        if unsafe { ioctl(file.as_raw_fd(), 0x1268, &mut block as *mut u32) } == -1 {
            return Err(std::io::Error::last_os_error()).context("read Linux device block size");
        }
        ensure!(
            matches!(block, 512 | 1024 | 2048 | 4096),
            "unsupported device block size {block}"
        );
        return Ok((file.try_clone()?.seek(SeekFrom::End(0))?, u64::from(block)));
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    anyhow::bail!("physical partition checks are supported on macOS and Linux")
}

#[cfg(target_os = "macos")]
fn macos_geometry(file: &File) -> Result<(u64, u64)> {
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_int, c_ulong};

    extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    // Darwin sys/disk.h DKIOCGETBLOCKSIZE and DKIOCGETBLOCKCOUNT.
    const BLOCK_SIZE: c_ulong = 0x40046418;
    const BLOCK_COUNT: c_ulong = 0x40086419;
    let mut size = 0u32;
    let mut count = 0u64;
    // The kernel writes a u32/u64 respectively to these writable pointers.
    if unsafe { ioctl(file.as_raw_fd(), BLOCK_SIZE, &mut size as *mut u32) } == -1
        || unsafe { ioctl(file.as_raw_fd(), BLOCK_COUNT, &mut count as *mut u64) } == -1
    {
        return Err(std::io::Error::last_os_error()).context("read macOS device geometry");
    }
    ensure!(
        matches!(size, 512 | 1024 | 2048 | 4096),
        "unsupported device block size {size}"
    );
    let bytes = count
        .checked_mul(u64::from(size))
        .context("device size overflow")?;
    Ok((bytes, u64::from(size)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::attributes::{AttributeHeader, NonResidentData};

    fn boot() -> BootSector {
        BootSector {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            cluster_size: 4096,
            total_sectors: 64 * 8,
            mft_start_cluster: 1,
            mft_mirror_start_cluster: 5,
            mft_record_size: 1024,
            index_record_size: 4096,
            volume_serial: 0x0123_4567_89ab_cdef,
        }
    }

    fn record_with_runs(run_bytes: &[u8]) -> Record {
        let header = crate::parser::mft_record::MftRecordHeader {
            usa_offset: 48,
            usa_size: 3,
            lsn: 0,
            sequence_number: 1,
            hard_link_count: 1,
            first_attribute_offset: 48,
            flags: 1,
            real_size: 1024,
            allocated_size: 1024,
            base_record_reference: 0,
            next_attribute_id: 1,
            mft_record_number: 0,
        };
        let mut bytes = vec![0u8; 1024];
        bytes[48 + 64..48 + 64 + run_bytes.len()].copy_from_slice(run_bytes);
        Record {
            bytes,
            header,
            attrs: Vec::new(),
        }
    }

    fn extent(
        flags: u16,
        start_vcn: u64,
        end_vcn: u64,
        sizes: (u64, u64, u64),
    ) -> Attribute {
        Attribute {
            header: AttributeHeader {
                record_offset: 48,
                attr_type: 0xa0,
                length: 72,
                non_resident: true,
                name_length: 0,
                name_offset: 0,
                flags,
                attribute_id: 1,
            },
            resident: None,
            non_resident: Some(NonResidentData {
                start_vcn,
                end_vcn,
                data_runs_offset: 64,
                compression_unit: 0,
                allocated_size: sizes.0,
                real_size: sizes.1,
                initialized_size: sizes.2,
            }),
        }
    }

    #[test]
    fn continuation_metadata_extent_accepts_stale_flag_bits() {
        let boot = boot();
        let base = record_with_runs(&[0x11, 1, 10, 0]);
        let base_attr = extent(0, 0, 0, (4096, 368, 368));
        let cont = record_with_runs(&[0x11, 1, 20, 0]);
        let cont_attr = extent(0x49, 1, 1, (0, 0, 0));
        let mut stream = Stream::default();
        stream.append(&base, &base_attr, &boot).unwrap();
        stream
            .append_metadata_extent(&cont, &cont_attr, &boot)
            .unwrap();
        stream.complete().unwrap();
        assert_eq!(stream.len(), 368);
        assert_eq!(stream.mapped, 8192);
    }

    #[test]
    fn base_extent_still_rejects_flag_bits() {
        let boot = boot();
        let base = record_with_runs(&[0x11, 1, 10, 0]);
        let base_attr = extent(0x49, 0, 0, (4096, 4096, 4096));
        let mut stream = Stream::default();
        let error = stream.append(&base, &base_attr, &boot).unwrap_err();
        assert!(
            format!("{error:#}").contains("unsupported stream flags"),
            "{error:#}"
        );
    }
}
