//! Reconstruct leaf entries from independent live FILE_NAME attributes.
use std::collections::{HashMap, HashSet};
use std::io::{Seek, Write};
use std::ops::Range;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use super::{
    collect_file_name_keys, Link, Node, ATTR_ATTRIBUTE_LIST, ATTR_BITMAP, ATTR_DATA,
    ATTR_FILE_NAME, INDEX_ALLOCATION, INDEX_NAME, INDEX_ROOT,
};
use crate::check_volume::{bit, protect_record, Stream, Volume, UPDATE_STRIDE};
use crate::parser::attribute_list::parse_attribute_list_strict;
use crate::parser::error::read_u32_le;
use crate::repair_plan::{split_ranges, SectorEdit};
use crate::{fsck, image_repair};

const UPCASE_RECORD: u64 = 10;
const UPCASE_BYTES: usize = 2 * (1 << 16);
const INDEX_HEADER: usize = 24;

#[derive(Clone)]
pub(crate) struct Key {
    link: Link,
    raw: Vec<u8>,
    folded: Vec<u16>,
}

pub(crate) fn rebuild_copy(source: &Path, number: u64, output: &Path) -> Result<()> {
    let (temporary, mut copy) = image_repair::stage(source, output)?;
    let mut volume = Volume::open(copy.try_clone()?, false)?;
    let (report, claims) = fsck::inspect(&mut volume)?;
    report.require_index_rebuild_evidence(number)?;
    let all_keys = collect_all_keys(&mut volume)?;
    let key_count = all_keys
        .get(&number)
        .map(|keys| {
            let parent = volume
                .file_record(number)
                .map(|record| record.reference(number))
                .unwrap_or(0);
            keys.iter()
                .filter(|key| key.link.parent() == parent)
                .count()
        })
        .unwrap_or(0);
    let edits = plan_rebuild_index(&mut volume, number, &all_keys)?;
    for edit in &edits {
        copy.seek(std::io::SeekFrom::Start(edit.offset))?;
        copy.write_all(&edit.replacement)?;
    }
    copy.sync_all()?;
    let (after, verified_claims) = fsck::inspect(&mut Volume::open(copy, false)?)?;
    ensure!(
        !after.has_findings() && verified_claims == claims,
        "rebuilt directory failed the volume consistency check"
    );
    image_repair::publish(&temporary, output)?;
    println!(
        "Verified {} directory keys in {}",
        key_count,
        output.display()
    );
    Ok(())
}

pub(crate) fn leaf_ranges(key_count: usize, separators: &[usize]) -> Option<Vec<Range<usize>>> {
    if separators.last().is_some_and(|&last| last >= key_count)
        || separators.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return None;
    }
    let starts = std::iter::once(0).chain(separators.iter().map(|index| index + 1));
    let ends = separators.iter().copied().chain(std::iter::once(key_count));
    Some(starts.zip(ends).map(|(start, end)| start..end).collect())
}

pub(crate) fn collect_all_keys(volume: &mut Volume) -> Result<HashMap<u64, Vec<Key>>> {
    let upcase = {
        let record = volume.file_record(UPCASE_RECORD)?;
        let attr = record
            .named(ATTR_DATA, "")?
            .context("missing $UpCase DATA")?;
        volume.attribute_bytes(&record, attr, UPCASE_BYTES as u64)?
    };
    ensure!(upcase.len() == UPCASE_BYTES, "invalid $UpCase table length");
    let fold = |unit: u16| -> u16 {
        let index = usize::from(unit) * 2;
        u16::from_le_bytes([upcase[index], upcase[index + 1]])
    };
    ensure!(
        (0u16..=127).all(|unit| fold(unit) == u16::from((unit as u8).to_ascii_uppercase())),
        "invalid ASCII mapping in $UpCase"
    );
    let mut by_parent: HashMap<u64, Vec<Key>> = HashMap::new();
    volume.try_visit_slots(|volume, child, record| {
        // One corrupt record must not prevent rebuilding unrelated directories.
        let parsed = match record {
            Ok(Some(record)) => record,
            _ => return Ok(()),
        };
        if !parsed.header.is_in_use() {
            return Ok(());
        }
        let result: Result<()> = (|| {
            if let Some(attr) = parsed.named(ATTR_ATTRIBUTE_LIST, "")? {
                let list = volume.attribute_bytes(&parsed, attr, super::BITMAP_LIMIT)?;
                for entry in parse_attribute_list_strict(&list)? {
                    let target = volume.record(entry.mft_record_number)?;
                    ensure!(
                        target.header.is_in_use()
                            && target.reference(entry.mft_record_number) == entry.mft_reference
                            && (entry.mft_record_number == child
                                || target.header.base_record_reference == parsed.reference(child))
                            && target
                                .attrs
                                .iter()
                                .filter(|attr| attr.header.attr_type == entry.attr_type
                                    && attr.header.name_length == entry.name_length
                                    && attr.header.attribute_id == entry.attribute_id
                                    && attr
                                        .non_resident
                                        .as_ref()
                                        .map_or(0, |extent| extent.start_vcn)
                                        == entry.start_vcn)
                                .count()
                                == 1,
                        "unverified attribute extent in MFT record {child}"
                    );
                }
            }
            collect_file_name_keys(volume, child, &parsed, None, |link, raw| {
                let folded = link.name.utf16.iter().copied().map(fold).collect();
                by_parent
                    .entry(link.parent() & crate::check_volume::RECORD_MASK)
                    .or_default()
                    .push(Key {
                        link,
                        raw: raw.to_vec(),
                        folded,
                    });
            })
        })();
        let _ = result;
        Ok(())
    })?;
    Ok(by_parent)
}

/// Plan the directory-index rebuild edits for one live directory without writing.
pub(crate) fn plan_rebuild_index(
    volume: &mut Volume,
    number: u64,
    all_keys: &HashMap<u64, Vec<Key>>,
) -> Result<Vec<SectorEdit>> {
    let mut directory = volume.record(number)?;
    ensure!(
        directory.header.is_in_use()
            && directory.header.is_base_record()
            && directory.header.is_directory(),
        "select a live directory record"
    );
    ensure!(
        directory.named(ATTR_ATTRIBUTE_LIST, "")?.is_none(),
        "directory index extents in an attribute list are unsupported"
    );
    let root = directory
        .named(INDEX_ROOT, INDEX_NAME)?
        .context("missing $I30 INDEX_ROOT")?;
    let root_data = directory.resident(root)?;
    let block_size = volume.boot.index_record_size as usize;
    ensure!(
        read_u32_le(root_data, 0)? == ATTR_FILE_NAME
            && read_u32_le(root_data, 4)? == 1
            && read_u32_le(root_data, 8)? as usize == block_size,
        "invalid $I30 root geometry"
    );
    let parent = directory.reference(number);
    let mut keys = all_keys.get(&number).cloned().unwrap_or_default();
    keys.retain(|key| key.link.parent() == parent);
    ensure!(
        keys.iter()
            .all(|key| key.link.reference >> 48 != 0 && !key.folded.contains(&0)),
        "invalid FILE_NAME directory key"
    );
    keys.sort_unstable_by(|a, b| a.folded.cmp(&b.folded));
    ensure!(
        keys.windows(2).all(|pair| pair[0].folded != pair[1].folded),
        "directory contains names with ambiguous NTFS collation"
    );

    let original_record = volume.raw_record(number)?;
    let mut edits = Vec::new();
    match (
        directory.named(INDEX_ALLOCATION, INDEX_NAME)?,
        directory.named(ATTR_BITMAP, INDEX_NAME)?,
    ) {
        (None, None) => {
            let resident = root.resident.as_ref().context("nonresident INDEX_ROOT")?;
            let start = root.header.record_offset + usize::from(resident.content_offset) + 16;
            let end = start
                + root_data
                    .len()
                    .checked_sub(16)
                    .context("short INDEX_ROOT")?;
            encode_leaf(&mut directory.bytes[start..end], 16, &keys)?;
            protect_record(&mut directory.bytes)?;
            let ranges = volume.record_ranges(number)?;
            let description = format!("rebuild resident index for directory MFT {number}");
            edits.extend(split_ranges(
                &ranges,
                &original_record,
                &directory.bytes,
                "directory-index",
                &description,
            ));
        }
        (Some(attr), Some(bitmap)) => {
            let root = Node::parse(&root_data[16..]).context("unreadable $I30 root separators")?;
            let stream = Stream::single(&directory, attr, &volume.boot)?;
            let bitmap = volume.attribute_bytes(&directory, bitmap, super::BITMAP_LIMIT)?;
            let count: usize = bitmap.iter().map(|byte| byte.count_ones() as usize).sum();
            ensure!(count == root.children.len() && count != 0,
                "only directory trees whose root directly references every allocated leaf are supported");
            let vcn_size = u64::from(if block_size as u32 >= volume.boot.cluster_size {
                volume.boot.cluster_size
            } else {
                u32::from(volume.boot.bytes_per_sector)
            });
            let positions: HashMap<_, _> = keys
                .iter()
                .enumerate()
                .map(|(i, key)| (&key.link, i))
                .collect();
            let separators = root
                .entries
                .iter()
                .map(|entry| {
                    positions
                        .get(&entry.link)
                        .copied()
                        .context("root separator does not match a live FILE_NAME")
                })
                .collect::<Result<Vec<_>>>()?;
            let ranges = leaf_ranges(keys.len(), &separators)
                .context("root separators are out of index order")?;
            let mut slots = HashSet::new();
            for (&vcn, range) in root.children.iter().zip(ranges) {
                let offset = vcn.checked_mul(vcn_size).context("index VCN overflow")?;
                let slot = offset / block_size as u64;
                ensure!(
                    offset.is_multiple_of(block_size as u64)
                        && bit(&bitmap, slot)
                        && slots.insert(slot),
                    "invalid or duplicate allocated index leaf"
                );
                let replacement = index_block(block_size, vcn, &keys[range])?;
                let mut original = vec![0; replacement.len()];
                let physical = volume.stream_ranges(&stream, offset, replacement.len())?;
                volume.read_stream(&stream, offset, &mut original)?;
                let description =
                    format!("rebuild index leaf VCN {vcn} for directory MFT {number}");
                edits.extend(split_ranges(
                    &physical,
                    &original,
                    &replacement,
                    "directory-index",
                    &description,
                ));
            }
        }
        _ => anyhow::bail!("directory index allocation and bitmap must both be present"),
    }
    Ok(edits)
}

fn index_block(size: usize, vcn: u64, keys: &[Key]) -> Result<Vec<u8>> {
    let mut block = vec![0; size];
    let usa = INDEX_HEADER + 16;
    let count = size / UPDATE_STRIDE + 1;
    let first = (usa + 2 * count).next_multiple_of(8);
    ensure!(
        size.is_multiple_of(UPDATE_STRIDE) && first < size && usa + 2 * count <= UPDATE_STRIDE - 2,
        "unsupported INDX update sequence geometry"
    );
    block[..4].copy_from_slice(b"INDX");
    block[4..6].copy_from_slice(&(usa as u16).to_le_bytes());
    block[6..8].copy_from_slice(&(count as u16).to_le_bytes());
    block[16..24].copy_from_slice(&vcn.to_le_bytes());
    encode_leaf(&mut block[INDEX_HEADER..], first - INDEX_HEADER, keys)?;
    protect_record(&mut block)?;
    Ok(block)
}

fn encode_leaf(node: &mut [u8], first: usize, keys: &[Key]) -> Result<()> {
    ensure!(
        first + 16 <= node.len(),
        "directory leaf has no room for a terminal entry"
    );
    node.fill(0);
    let mut cursor = first;
    for key in keys {
        let length = (16 + key.raw.len()).next_multiple_of(8);
        let end = cursor + length;
        ensure!(
            end + 16 <= node.len(),
            "live names do not fit the existing directory leaf"
        );
        node[cursor..cursor + 8].copy_from_slice(&key.link.reference.to_le_bytes());
        node[cursor + 8..cursor + 10].copy_from_slice(&(length as u16).to_le_bytes());
        node[cursor + 10..cursor + 12].copy_from_slice(&(key.raw.len() as u16).to_le_bytes());
        node[cursor + 16..cursor + 16 + key.raw.len()].copy_from_slice(&key.raw);
        cursor = end;
    }
    node[cursor + 8..cursor + 10].copy_from_slice(&16u16.to_le_bytes());
    node[cursor + 12..cursor + 14].copy_from_slice(&2u16.to_le_bytes());
    node[..4].copy_from_slice(&(first as u32).to_le_bytes());
    node[4..8].copy_from_slice(&((cursor + 16) as u32).to_le_bytes());
    let capacity = node.len() as u32;
    node[8..12].copy_from_slice(&capacity.to_le_bytes());
    Ok(())
}
