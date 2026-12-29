//! Reconstruct leaf entries from independent live FILE_NAME attributes.
use std::collections::HashMap;
use std::io::{Seek, Write};
use std::ops::Range;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use super::{
    collect_file_name_keys, resolve_index_attributes, Link, ResolvedIndex, ATTR_ATTRIBUTE_LIST,
    ATTR_DATA, ATTR_FILE_NAME,
};
use crate::check_volume::{protect_record, Volume, UPDATE_STRIDE};
use crate::parser::attribute_list::parse_attribute_list_strict;
use crate::parser::error::read_u32_le;
use crate::repair_plan::{split_ranges, SectorEdit};
use crate::{fsck, image_repair};

const UPCASE_RECORD: u64 = 10;
const UPCASE_BYTES: usize = 2 * (1 << 16);
const INDEX_HEADER: usize = 24;
const NODE_HEADER: usize = 16;

#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) link: Link,
    pub(crate) raw: Vec<u8>,
    pub(crate) folded: Vec<u16>,
}

impl Key {
    fn entry_bytes(&self) -> usize {
        (NODE_HEADER + self.raw.len()).next_multiple_of(8)
    }
}

/// One block of a rebuilt `$I30` tree: a set of leaf keys, or the separator
/// keys and child VCNs of an internal node.
struct TreeNode {
    vcn: u64,
    leaf: Option<Vec<Key>>,
    internal: Option<(Vec<(usize, u64)>, u64)>,
    /// Index into the sorted key list of this node's largest key.
    last_key: Option<usize>,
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

/// Partition `key_count` ordered keys into leaves whose separators are the
/// given key indices (each separator is the last key of a leaf except the
/// final leaf, which ends at the last key).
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

/// First entry offset (relative to the node start) for a fixed node size.
fn node_first(size: usize) -> Result<usize> {
    let usa = INDEX_HEADER + NODE_HEADER;
    let count = size / UPDATE_STRIDE + 1;
    let first = (usa + 2 * count).next_multiple_of(8);
    ensure!(
        size.is_multiple_of(UPDATE_STRIDE) && first < size && usa + 2 * count <= UPDATE_STRIDE - 2,
        "unsupported INDX update sequence geometry"
    );
    Ok(first - INDEX_HEADER)
}

/// Bytes a node may use for its entries (terminal entry excluded).
fn node_entry_capacity(size: usize) -> Result<usize> {
    let first = node_first(size)?;
    Ok(size
        .checked_sub(INDEX_HEADER + first + NODE_HEADER)
        .context("directory node has no room for entries")?)
}

fn key_last_with_child(key: &Key) -> usize {
    key.entry_bytes() + 8
}

/// Greedy packing of ordered key ranges into blocks of `capacity` bytes.
fn pack_leaves(keys: &[Key], capacity: usize) -> Result<Vec<Range<usize>>> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut used = 0usize;
    for (index, key) in keys.iter().enumerate() {
        let size = key.entry_bytes();
        ensure!(
            size <= capacity,
            "live directory name does not fit in one index block"
        );
        if index > start && used + size > capacity {
            ranges.push(start..index);
            start = index;
            used = 0;
        }
        used += size;
    }
    if start < keys.len() {
        ranges.push(start..keys.len());
    }
    Ok(ranges)
}

fn pack_children(children: &[(Option<usize>, u64)], keys: &[Key], capacity: usize) -> Result<Vec<Vec<(Option<usize>, u64)>>> {
    // A child entry duplicates its largest key in the parent; the last child
    // of a node is represented only by the terminal entry.
    let mut groups: Vec<Vec<(Option<usize>, u64)>> = Vec::new();
    let mut current: Vec<(Option<usize>, u64)> = Vec::new();
    let mut used = 0usize;
    for (key_index, vcn) in children {
        let size = match key_index {
            Some(index) => {
                let key = &keys[*index];
                key_last_with_child(key)
            }
            None => NODE_HEADER + 8,
        };
        if !current.is_empty() && used + size > capacity {
            groups.push(std::mem::take(&mut current));
            used = 0;
        }
        current.push((*key_index, *vcn));
        used += size;
    }
    if !current.is_empty() {
        groups.push(current);
    }
    Ok(groups)
}

/// Build a tree from the allocated blocks, deepest level first.
///
/// NTFS keeps every level sorted by separator key, so leaf VCNs must ascend
/// with the key range they cover. The rebuilding starts from the minimum
/// number of leaves needed for the live names and grows the tree (by splitting
/// leaves or adding a level) until every allocated block is used, assigning
/// the lowest free VCNs to the deepest level and the higher VCNs to the
/// internal nodes above it.
fn build_levels(keys: &[Key], vcns: &[u64], block_size: usize) -> Result<Vec<Vec<TreeNode>>> {
    let capacity = node_entry_capacity(block_size)?;
    let mut sorted = vcns.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    ensure!(
        sorted.len() == vcns.len(),
        "duplicate allocated index VCN"
    );
    let base = pack_leaves(keys, capacity)?;
    // Try successively larger leaf counts until the tree fits the blocks.
    let mut ranges: Option<Vec<Range<usize>>> = None;
    for leaf_count in base.len()..=sorted.len() {
        let candidate = split_ranges_to(keys, &base, leaf_count, capacity)?;
        if candidate.len() != leaf_count {
            continue;
        }
        if tree_blocks_needed(&candidate, keys, capacity)? <= sorted.len() {
            ranges = Some(candidate);
            break;
        }
    }
    let ranges = ranges.context("index allocation is too small for the rebuilt directory tree")?;
    // Every block must be reachable: grow the leaf count to use leftovers too.
    let mut grown = ranges;
    while grown.len() < sorted.len() {
        let before = tree_blocks_needed(&grown, keys, capacity)?;
        if before == sorted.len() {
            break;
        }
        match grow_once(&grown, keys, capacity)? {
            Some(next) => {
                if tree_blocks_needed(&next, keys, capacity)? > sorted.len() {
                    break;
                }
                grown = next;
            }
            None => break,
        }
    }
    let needed = tree_blocks_needed(&grown, keys, capacity)?;
    ensure!(
        needed == sorted.len(),
        "index allocation has more blocks than a rebuilt tree can use"
    );
    let leaf_ranges = grown;
    let mut remaining = sorted;
    let mut levels: Vec<Vec<TreeNode>> = Vec::new();
    let leaf_vcns: Vec<u64> = remaining
        .drain(..leaf_ranges.len())
        .collect();
    let mut level = Vec::new();
    for (index, range) in leaf_ranges.iter().enumerate() {
        level.push(TreeNode {
            vcn: leaf_vcns[index],
            leaf: Some(keys[range.clone()].to_vec()),
            internal: None,
            last_key: if range.end > range.start {
                Some(range.end - 1)
            } else {
                None
            },
        });
    }
    levels.push(level);
    loop {
        if levels.last().unwrap().len() <= 1 {
            break;
        }
        let top = levels.last().unwrap();
        let children: Vec<(Option<usize>, u64)> = top
            .iter()
            .map(|node| (node.last_key, node.vcn))
            .collect();
        let groups = pack_children(&children, keys, capacity)?;
        ensure!(
            remaining.len() >= groups.len(),
            "index allocation has too few blocks for the directory tree"
        );
        ensure!(
            groups.len() < top.len() || level_is_internal(top),
            "internal node cannot be split further"
        );
        let mut parent_level = Vec::new();
        for group in groups {
            let vcn = remaining.remove(0);
            let last_key = group.last().and_then(|(key, _)| *key);
            // The last child of a node is represented by the terminal entry.
            let separators: Vec<(usize, u64)> = group[..group.len().saturating_sub(1)]
                .iter()
                .filter_map(|(key, vcn)| key.map(|index| (index, *vcn)))
                .collect();
            let terminal = group.last().map(|(_, vcn)| *vcn).unwrap_or(0);
            parent_level.push(TreeNode {
                vcn,
                leaf: None,
                internal: Some((separators, terminal)),
                last_key,
            });
        }
        levels.push(parent_level);
        if remaining.is_empty() {
            break;
        }
    }
    ensure!(
        remaining.is_empty(),
        "index allocation has more blocks than a rebuilt tree can use"
    );
    Ok(levels)
}

fn level_is_internal(level: &[TreeNode]) -> bool {
    level.iter().all(|node| node.leaf.is_none())
}

/// Split leaves until `count` leaves remain (at most).
fn split_ranges_to(
    keys: &[Key],
    base: &[Range<usize>],
    count: usize,
    capacity: usize,
) -> Result<Vec<Range<usize>>> {
    let mut ranges = base.to_vec();
    while ranges.len() < count {
        let Some(next) = grow_once(&ranges, keys, capacity)? else {
            break;
        };
        ranges = next;
    }
    Ok(ranges)
}

/// Split the widest leaf in half; returns `None` when all leaves hold one key.
fn grow_once(
    ranges: &[Range<usize>],
    keys: &[Key],
    capacity: usize,
) -> Result<Option<Vec<Range<usize>>>> {
    let Some(index) = ranges
        .iter()
        .enumerate()
        .filter(|(_, range)| range.end - range.start > 1)
        .max_by_key(|(_, range)| range.end - range.start)
        .map(|(index, _)| index)
    else {
        return Ok(None);
    };
    let range = ranges[index].clone();
    // Split at the largest key boundary so the left half stays within capacity.
    let mut used = 0usize;
    let mut cut = range.start + 1;
    for index in range.clone() {
        let size = keys[index].entry_bytes();
        if used + size > capacity && index > range.start {
            cut = index;
            break;
        }
        used += size;
        cut = index + 1;
    }
    if cut >= range.end {
        cut = range.start + (range.end - range.start) / 2;
    }
    if cut <= range.start || cut >= range.end {
        return Ok(None);
    }
    let mut next = ranges.to_vec();
    let split = Range {
        start: cut,
        end: ranges[index].end,
    };
    next[index] = Range {
        start: ranges[index].start,
        end: cut,
    };
    next.insert(index + 1, split);
    Ok(Some(next))
}

/// Number of index blocks a tree with these leaves needs (leaves + internal).
fn tree_blocks_needed(
    leaves: &[Range<usize>],
    keys: &[Key],
    capacity: usize,
) -> Result<usize> {
    let mut count = leaves.len();
    let mut children: Vec<(Option<usize>, u64)> = leaves
        .iter()
        .enumerate()
        .map(|(index, range)| {
            let last = if range.end > range.start {
                Some(range.end - 1)
            } else {
                None
            };
            (last, index as u64)
        })
        .collect();
    while children.len() > 1 {
        let groups = pack_children(&children, keys, capacity)?;
        count += groups.len();
        let mut next = Vec::with_capacity(groups.len());
        for (index, group) in groups.iter().enumerate() {
            next.push((group.last().and_then(|(key, _)| *key), index as u64));
        }
        children = next;
    }
    Ok(count)
}

/// Plan the directory-index rebuild edits for one live directory without writing.
pub(crate) fn plan_rebuild_index(
    volume: &mut Volume,
    number: u64,
    all_keys: &HashMap<u64, Vec<Key>>,
) -> Result<Vec<SectorEdit>> {
    let directory = volume.record(number)?;
    ensure!(
        directory.header.is_in_use()
            && directory.header.is_base_record()
            && directory.header.is_directory(),
        "select a live directory record"
    );
    let resolved = resolve_index_attributes(volume, &directory, number)?;
    let root_data = &resolved.root_data;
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

    let mut edits = Vec::new();
    match (resolved.allocation.as_ref(), resolved.bitmap.as_ref()) {
        (None, None) => {
            let root_record = resolved.root_record;
            let mut target = volume.file_record(root_record)?;
            let start = resolved.root_attr_offset + resolved.root_content_offset + NODE_HEADER;
            let end = start
                + root_data
                    .len()
                    .checked_sub(NODE_HEADER)
                    .context("short INDEX_ROOT")?;
            encode_leaf(&mut target.bytes[start..end], NODE_HEADER, &keys)?;
            protect_record(&mut target.bytes)?;
            let original_record = volume.raw_record(root_record)?;
            let ranges = volume.record_ranges(root_record)?;
            let description = format!("rebuild resident index for directory MFT {number}");
            edits.extend(split_ranges(
                &ranges,
                &original_record,
                &target.bytes,
                "directory-index",
                &description,
            ));
        }
        (Some(stream), Some(bitmap)) => {
            // Rebuild the whole `$I30` tree from the live FILE_NAME keys: every
            // allocated block (bitmap bit set) is placed in the tree so that no
            // allocated block is left unreachable.
            let vcn_size = u64::from(if block_size as u32 >= volume.boot.cluster_size {
                volume.boot.cluster_size
            } else {
                u32::from(volume.boot.bytes_per_sector)
            });
            let mut vcns = Vec::new();
            for index in 0..bitmap.len() * 8 {
                if bitmap[index / 8] & (1 << (index % 8)) == 0 {
                    continue;
                }
                let offset = (index as u64)
                    .checked_mul(block_size as u64)
                    .context("index VCN overflow")?;
                ensure!(
                    offset.is_multiple_of(vcn_size),
                    "allocated index slot does not align to a VCN"
                );
                vcns.push(offset / vcn_size);
            }
            ensure!(!vcns.is_empty(), "index bitmap has no allocated blocks");
            if vcns.len() == 1 {
                let vcn = vcns[0];
                let offset = vcn
                    .checked_mul(vcn_size)
                    .context("index VCN overflow")?;
                let replacement = index_block(block_size, vcn, &keys, None)?;
                edits.extend(block_edit(
                    volume,
                    stream,
                    offset,
                    &replacement,
                    format!("rebuild index leaf VCN {vcn} for directory MFT {number}"),
                )?);
                edits.extend(root_child_edit(
                    volume,
                    &resolved,
                    number,
                    &keys,
                    vcn,
                    &None,
                )?);
            } else {
                let levels = build_levels(&keys, &vcns, block_size)?;
                let mut top_group: Vec<(Option<usize>, u64)> = Vec::new();
                for level in &levels {
                    for node in level {
                        let offset = node
                            .vcn
                            .checked_mul(vcn_size)
                            .context("index VCN overflow")?;
                        let replacement = if let Some(leaf) = &node.leaf {
                            index_block(block_size, node.vcn, leaf, None)?
                        } else if let Some((separators, terminal)) = &node.internal {
                            index_block(
                                block_size,
                                node.vcn,
                                &keys,
                                Some((separators.as_slice(), *terminal)),
                            )?
                        } else {
                            anyhow::bail!("empty index tree node")
                        };
                        edits.extend(block_edit(
                            volume,
                            stream,
                            offset,
                            &replacement,
                            format!(
                                "rebuild index block VCN {} for directory MFT {number}",
                                node.vcn
                            ),
                        )?);
                    }
                    if std::ptr::eq(level, levels.last().unwrap()) {
                        top_group = level
                            .iter()
                            .map(|node| (node.last_key, node.vcn))
                            .collect();
                    }
                }
                let (separators, terminal) = root_children(&top_group);
                edits.extend(root_entries_edit(
                    volume,
                    &resolved,
                    number,
                    &keys,
                    &separators,
                    terminal,
                )?);
            }
        }
        _ => anyhow::bail!("directory index allocation and bitmap must both be present"),
    }
    Ok(edits)
}

fn root_children(top: &[(Option<usize>, u64)]) -> (Vec<(usize, u64)>, u64) {
    let terminal = top.last().map(|(_, vcn)| *vcn).unwrap_or(0);
    let separators: Vec<(usize, u64)> = top[..top.len().saturating_sub(1)]
        .iter()
        .filter_map(|(key, vcn)| key.map(|index| (index, *vcn)))
        .collect();
    (separators, terminal)
}

fn block_edit(
    volume: &mut Volume,
    stream: &crate::check_volume::Stream,
    offset: u64,
    replacement: &[u8],
    description: String,
) -> Result<Vec<SectorEdit>> {
    let mut original = vec![0; replacement.len()];
    let physical = volume.stream_ranges(stream, offset, replacement.len())?;
    volume.read_stream(stream, offset, &mut original)?;
    Ok(split_ranges(
        &physical,
        &original,
        replacement,
        "directory-index",
        &description,
    ))
}

/// Rewrite the INDEX_ROOT node with one child leaf (single-block allocation).
fn root_child_edit(
    volume: &mut Volume,
    resolved: &ResolvedIndex,
    number: u64,
    keys: &[Key],
    vcn: u64,
    separator: &Option<usize>,
) -> Result<Vec<SectorEdit>> {
    let separators: Vec<(usize, u64)> = separator.iter().map(|&index| (index, vcn)).collect();
    root_entries_edit(volume, resolved, number, keys, &separators, vcn)
}

/// Rewrite the INDEX_ROOT node with explicit child pointers.
fn root_entries_edit(
    volume: &mut Volume,
    resolved: &ResolvedIndex,
    number: u64,
    keys: &[Key],
    separators: &[(usize, u64)],
    terminal: u64,
) -> Result<Vec<SectorEdit>> {
    let root_data = &resolved.root_data;
    let node = &root_data[NODE_HEADER..];
    let first = read_u32_le(root_data, 16)? as usize;
    let mut block = node.to_vec();
    encode_children(&mut block, first, keys, separators, terminal)?;
    let root_record = resolved.root_record;
    let mut target = volume.file_record(root_record)?;
    let start = resolved.root_attr_offset + resolved.root_content_offset + NODE_HEADER;
    let end = start + node.len();
    target.bytes[start..end].copy_from_slice(&block);
    protect_record(&mut target.bytes)?;
    let original_record = volume.raw_record(root_record)?;
    let ranges = volume.record_ranges(root_record)?;
    let description = format!("rebuild index root for directory MFT {number}");
    Ok(split_ranges(
        &ranges,
        &original_record,
        &target.bytes,
        "directory-index",
        &description,
    ))
}

fn index_block(
    size: usize,
    vcn: u64,
    keys: &[Key],
    internal: Option<(&[(usize, u64)], u64)>,
) -> Result<Vec<u8>> {
    let mut block = vec![0; size];
    let usa = INDEX_HEADER + NODE_HEADER;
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
    match internal {
        Some((separators, terminal)) => encode_children(
            &mut block[INDEX_HEADER..],
            first - INDEX_HEADER,
            keys,
            separators,
            terminal,
        )?,
        None => encode_leaf(&mut block[INDEX_HEADER..], first - INDEX_HEADER, keys)?,
    }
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
        let length = key.entry_bytes();
        let end = cursor + length;
        ensure!(
            end + 16 <= node.len(),
            "live names do not fit the existing directory leaf (cursor {cursor} end {end} len {})",
            node.len()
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

/// Encode an internal `$I30` node: every entry has a child VCN and the
/// terminal entry points at the right-most child.
fn encode_children(
    node: &mut [u8],
    first: usize,
    keys: &[Key],
    separators: &[(usize, u64)],
    terminal: u64,
) -> Result<()> {
    node.fill(0);
    let mut cursor = first;
    for &(index, vcn) in separators {
        let key = keys.get(index).context("bridging separator index out of range")?;
        let payload = NODE_HEADER + key.raw.len();
        let length = (payload + 8).next_multiple_of(8);
        let end = cursor + length;
        ensure!(
            end + NODE_HEADER + 8 <= node.len(),
            "live names do not fit the existing directory leaf"
        );
        node[cursor..cursor + 8].copy_from_slice(&key.link.reference.to_le_bytes());
        node[cursor + 8..cursor + 10].copy_from_slice(&(length as u16).to_le_bytes());
        node[cursor + 10..cursor + 12].copy_from_slice(&(key.raw.len() as u16).to_le_bytes());
        node[cursor + 12..cursor + 14].copy_from_slice(&1u16.to_le_bytes());
        node[cursor + 16..cursor + 16 + key.raw.len()].copy_from_slice(&key.raw);
        node[cursor + length - 8..cursor + length].copy_from_slice(&vcn.to_le_bytes());
        cursor = end;
    }
    let terminal_size = NODE_HEADER + 8;
    ensure!(
        cursor + terminal_size <= node.len(),
        "directory node has no room for a terminal child entry"
    );
    node[cursor + 8..cursor + 10].copy_from_slice(&(terminal_size as u16).to_le_bytes());
    node[cursor + 12..cursor + 14].copy_from_slice(&3u16.to_le_bytes());
    node[cursor + terminal_size - 8..cursor + terminal_size]
        .copy_from_slice(&terminal.to_le_bytes());
    node[..4].copy_from_slice(&(first as u32).to_le_bytes());
    node[4..8].copy_from_slice(&((cursor + terminal_size) as u32).to_le_bytes());
    let capacity = node.len() as u32;
    node[8..12].copy_from_slice(&capacity.to_le_bytes());
    node[12] = 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Key {
        let raw: Vec<u8> = {
            let mut r = vec![0u8; 66 + name.len() * 2];
            r[64] = name.len() as u8;
            r[65] = 1;
            for (i, unit) in name.encode_utf16().enumerate() {
                r[66 + i * 2..68 + i * 2].copy_from_slice(&unit.to_le_bytes());
            }
            r
        };
        Key {
            link: Link {
                reference: 0x0005_0000_0000_0001,
                name: super::super::Name::parse(&raw).unwrap(),
            },
            raw,
            folded: name.to_uppercase().encode_utf16().collect(),
        }
    }

    #[test]
    fn single_leaf_tree_uses_all_blocks() {
        let keys: Vec<Key> = (0..30).map(|i| key(&format!("name-{i:02}.txt"))).collect();
        let levels = build_levels(&keys, &[0, 1, 2], 4096).unwrap();
        let total: usize = levels.iter().map(|level| level.len()).sum();
        assert_eq!(total, 3, "every allocated block must be used");
    }

    #[test]
    fn multi_level_tree_uses_every_block_and_key_in_order() {
        let keys: Vec<Key> = (0..500).map(|i| key(&format!("name-{i:03}.txt"))).collect();
        let vcns: Vec<u64> = (0..16).collect();
        let levels = build_levels(&keys, &vcns, 4096).unwrap();
        assert_eq!(levels.len(), 2, "expected a leaf and one internal level");
        let total: usize = levels.iter().map(|level| level.len()).sum();
        assert_eq!(total, vcns.len(), "every allocated block must be used");
        assert_eq!(levels[1].len(), 1, "top level must be a single node");
        let mut assigned: Vec<u64> = levels
            .iter()
            .flatten()
            .map(|node| node.vcn)
            .collect();
        assigned.sort_unstable();
        assert_eq!(assigned, vcns);
        let mut previous: Option<&Vec<u16>> = None;
        for leaf in &levels[0] {
            let keys = leaf.leaf.as_ref().expect("bottom level holds leaves");
            assert!(!keys.is_empty());
            for key in keys {
                if let Some(previous) = &previous {
                    assert!(previous.as_slice() < key.folded.as_slice(), "keys must stay sorted");
                }
                previous = Some(&key.folded);
            }
        }
        assert_eq!(previous, Some(&keys.last().unwrap().folded));
    }
}
