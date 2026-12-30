//! Reconstruct leaf entries from independent live FILE_NAME attributes.
use std::collections::HashMap;
use std::io::{Seek, Write};
use std::ops::Range;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use super::{
    collect_file_name_keys, resolve_index_attributes, Link, Node, ResolvedIndex,
    ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME, INDEX_NAME,
};
use crate::check_volume::{
    grow_attribute_in_record, protect_record, Volume, ATTR_BITMAP, UPDATE_STRIDE,
};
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

/// One block of a rebuilt `$I30` tree: a set of leaf keys, or an internal
/// node holding real separator keys between its child subtrees.
///
/// NTFS stores every key exactly once in the tree: a parent entry carries the
/// key that separates two adjacent children and points at the child to its
/// left; the terminal entry points at the right-most child. Separator keys are
/// therefore removed from the leaf ranges, never duplicated from a leaf.
struct TreeNode {
    vcn: u64,
    leaf: Option<Vec<Key>>,
    internal: Option<(Vec<(usize, u64)>, u64)>,
    /// Index into the sorted key list of this node's largest key.
    last_key: Option<usize>,
}

struct BuiltTree {
    levels: Vec<Vec<TreeNode>>,
    root_separators: Vec<(usize, u64)>,
    root_terminal: u64,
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
        "rebuilt directory failed the volume consistency check: findings {:?}, claims {} vs {}",
        after.finding_counts,
        verified_claims.len(),
        claims.len()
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

/// Partition the ordered keys into `leaves` leaves, removing one separator key
/// between adjacent leaves (owned by their parent node).
fn partition_leaves(keys: &[Key], capacity: usize, leaves: usize) -> Option<Vec<Range<usize>>> {
    if keys.is_empty() {
        return (leaves == 1).then(|| vec![0..0]);
    }
    if leaves == 0 || keys.len() < leaves * 2 - 1 {
        return None;
    }
    let mut ranges = Vec::with_capacity(leaves);
    let mut pos = 0usize;
    for index in 0..leaves {
        let remaining = leaves - 1 - index;
        // Keys still needed after this leaf: one boundary plus at least one key
        // for every remaining leaf.
        let limit = keys.len().saturating_sub(2 * remaining);
        let mut end = pos;
        let mut used = 0usize;
        while end < limit {
            let size = keys[end].entry_bytes();
            if used + size > capacity {
                break;
            }
            used += size;
            end += 1;
        }
        if end == pos {
            return None;
        }
        ranges.push(pos..end);
        if remaining == 0 {
            if end != keys.len() {
                return None;
            }
        } else {
            // keys[end] becomes the separator owned by the parent.
            pos = end + 1;
        }
    }
    Some(ranges)
}

fn boundaries_fit(keys: &[Key], boundaries: &[usize], capacity: usize) -> bool {
    boundaries
        .iter()
        .try_fold(0usize, |used, &index| {
            used.checked_add(key_last_with_child(&keys[index]))
        })
        .is_some_and(|used| used <= capacity)
}

/// Greedily group adjacent nodes into one parent while the parent's separator
/// entries fit `internal_capacity`. A trailing single-child group shares a
/// child with its sibling when that group fits the moved separator.
fn group_level(
    nodes: &[u64],
    boundaries: &[usize],
    keys: &[Key],
    internal_capacity: usize,
) -> Vec<Range<usize>> {
    let mut groups = Vec::new();
    let mut start = 0usize;
    while start < nodes.len() {
        let mut end = start + 1;
        let mut used = 0usize;
        while end < nodes.len() {
            let size = key_last_with_child(&keys[boundaries[end - 1]]);
            if used + size > internal_capacity {
                break;
            }
            used += size;
            end += 1;
        }
        groups.push(start..end);
        start = end;
    }
    if groups.len() >= 2 {
        let last = groups.len() - 1;
        if groups[last].len() == 1 && groups[last - 1].len() >= 3 {
            let moved = groups[last - 1].end - 1;
            if key_last_with_child(&keys[boundaries[moved]]) <= internal_capacity {
                groups[last - 1].end = moved;
                groups[last].start = moved;
            }
        }
    }
    groups
}

/// Build a valid `$I30` tree from the allocated blocks, using every block and
/// every key exactly once.
///
/// Leaves hold contiguous key runs; each boundary key between adjacent leaves
/// is owned by the lowest internal node whose children include both leaves.
/// The rebuilding tries each leaf count until the number of internal blocks
/// matches the allocated block count and the resident root holds the top-level
/// separators.
fn build_levels(
    keys: &[Key],
    vcns: &[u64],
    block_size: usize,
    root_capacity: usize,
) -> Result<BuiltTree> {
    let leaf_capacity = node_entry_capacity(block_size)?;
    let internal_capacity = leaf_capacity
        .checked_sub(8)
        .context("directory index block has no room for internal entries")?;
    let mut sorted = vcns.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    ensure!(sorted.len() == vcns.len(), "duplicate allocated index VCN");
    let total_blocks = sorted.len();
    ensure!(total_blocks >= 2, "multi-block tree needs two blocks");
    for allow_unary in [false, true] {
        for leaf_count in 1..=total_blocks {
            if !allow_unary && leaf_count < 2 {
                continue;
            }
            let Some(leaf_ranges) = partition_leaves(keys, leaf_capacity, leaf_count) else {
                continue;
            };
            if let Some(tree) = build_tree_for_leaves(
                keys,
                &sorted,
                &leaf_ranges,
                total_blocks,
                internal_capacity,
                root_capacity,
                allow_unary,
            )? {
                return Ok(tree);
            }
        }
    }
    anyhow::bail!("index allocation is too small or too large for the rebuilt directory tree")
}

fn build_tree_for_leaves(
    keys: &[Key],
    sorted: &[u64],
    leaf_ranges: &[Range<usize>],
    total_blocks: usize,
    internal_capacity: usize,
    root_capacity: usize,
    allow_unary: bool,
) -> Result<Option<BuiltTree>> {
    let leaf_count = leaf_ranges.len();
    let mut remaining_blocks = total_blocks - leaf_count;
    let mut boundaries: Vec<usize> = leaf_ranges
        .iter()
        .take(leaf_count - 1)
        .map(|range| range.end)
        .collect();
    let mut level_vcns: Vec<u64> = sorted[..leaf_count].to_vec();
    let mut levels: Vec<Vec<TreeNode>> = Vec::new();
    let mut leaf_nodes = Vec::with_capacity(leaf_count);
    for (index, range) in leaf_ranges.iter().enumerate() {
        leaf_nodes.push(TreeNode {
            vcn: level_vcns[index],
            leaf: Some(keys[range.clone()].to_vec()),
            internal: None,
            last_key: range.end.checked_sub(1),
        });
    }
    levels.push(leaf_nodes);
    let mut next_vcn = leaf_count;
    loop {
        if level_vcns.len() > 1 {
            if remaining_blocks == 0 {
                if !boundaries_fit(keys, &boundaries, root_capacity) {
                    return Ok(None);
                }
                let top = levels.last().unwrap();
                let separators: Vec<(usize, u64)> = (0..top.len() - 1)
                    .map(|index| (boundaries[index], top[index].vcn))
                    .collect();
                let terminal = top.last().unwrap().vcn;
                return Ok(Some(BuiltTree {
                    levels,
                    root_separators: separators,
                    root_terminal: terminal,
                }));
            }
        } else if remaining_blocks == 0 {
            // A root whose only entry is the terminal entry needs no separator
            // capacity (root_capacity may be zero).
            let terminal = levels.last().unwrap()[0].vcn;
            return Ok(Some(BuiltTree {
                levels,
                root_separators: Vec::new(),
                root_terminal: terminal,
            }));
        }
        let groups = if level_vcns.len() == 1 {
            if !allow_unary {
                return Ok(None);
            }
            // A single child can be wrapped in unary internal nodes to place
            // surplus allocated blocks in the tree.
            vec![0..1]
        } else {
            let groups = group_level(&level_vcns, &boundaries, keys, internal_capacity);
            if groups.len() >= level_vcns.len() {
                return Ok(None);
            }
            groups
        };
        if remaining_blocks < groups.len() {
            return Ok(None);
        }
        let mut parent_vcns = Vec::with_capacity(groups.len());
        let mut parent_nodes = Vec::with_capacity(groups.len());
        let mut parent_boundaries = Vec::new();
        for (group_index, group) in groups.iter().enumerate() {
            let vcn = sorted[next_vcn];
            next_vcn += 1;
            parent_vcns.push(vcn);
            let separators: Vec<(usize, u64)> = (group.start..group.end - 1)
                .map(|index| (boundaries[index], level_vcns[index]))
                .collect();
            let terminal = level_vcns[group.end - 1];
            let last_key = levels.last().unwrap()[group.end - 1].last_key;
            parent_nodes.push(TreeNode {
                vcn,
                leaf: None,
                internal: Some((separators, terminal)),
                last_key,
            });
            if group_index + 1 < groups.len() {
                parent_boundaries.push(boundaries[group.end - 1]);
            }
        }
        remaining_blocks -= groups.len();
        levels.push(parent_nodes);
        level_vcns = parent_vcns;
        boundaries = parent_boundaries;
    }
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
    keys.sort_unstable_by(|a, b| {
        a.folded
            .cmp(&b.folded)
            .then_with(|| a.link.name_utf16().cmp(b.link.name_utf16()))
            .then_with(|| a.link.target().cmp(&b.link.target()))
    });
    ensure!(
        keys.windows(2).all(|pair| {
            !(pair[0].folded == pair[1].folded
                && pair[0].link.name_utf16() == pair[1].link.name_utf16()
                && pair[0].link.target() == pair[1].link.target())
        }),
        "duplicate directory index key"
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
            let mut bitmap_was_empty = false;
            if vcns.is_empty() {
                // A damaged $I30 bitmap sometimes has no bits set while the
                // resident root still references the allocated leaf block(s).
                let root_node =
                    Node::parse(root_data.get(16..).context("truncated INDEX_ROOT")?)?;
                ensure!(
                    !root_node.children.is_empty(),
                    "index bitmap has no allocated blocks"
                );
                vcns = root_node.children.clone();
                bitmap_was_empty = true;
            }
            vcns.sort_unstable();
            vcns.dedup();
            let original_vcns = vcns.clone();
            // Blocks already mapped by the INDEX_ALLOCATION stream may be used
            // by adding them to the $I30 bitmap (e.g. a second leaf that was
            // preallocated but never marked, or extra blocks to absorb keys).
            let stream_blocks = (stream.len() as usize) / block_size;
            let mut available: Vec<u64> = Vec::new();
            for slot in 0..stream_blocks {
                let offset = (slot as u64)
                    .checked_mul(block_size as u64)
                    .context("index VCN overflow")?;
                if offset.is_multiple_of(vcn_size) {
                    available.push(offset / vcn_size);
                }
            }
            available.sort_unstable();
            available.dedup();
            let mut active = vcns.clone();
            let mut tree_edits = loop {
                match plan_index_tree(
                    volume,
                    &resolved,
                    number,
                    &keys,
                    stream,
                    &active,
                    block_size,
                    vcn_size,
                ) {
                    Ok(tree_edits) => break tree_edits,
                    Err(error) => {
                        let Some(next) =
                            available.iter().copied().find(|vcn| !active.contains(vcn))
                        else {
                            return Err(error).with_context(|| {
                                format!("rebuilding directory index for MFT {number}")
                            });
                        };
                        active.push(next);
                        active.sort_unstable();
                    }
                }
            };
            let mut slots_to_set: Vec<u64> = Vec::new();
            if bitmap_was_empty {
                slots_to_set.extend_from_slice(&active);
            } else {
                for vcn in &active {
                    if !original_vcns.contains(vcn) {
                        slots_to_set.push(*vcn);
                    }
                }
            }
            for vcn in slots_to_set {
                tree_edits.extend(bitmap_set_slot_edit(
                    volume,
                    &resolved,
                    number,
                    block_size,
                    vcn,
                    vcn_size,
                )?);
            }
            edits.extend(merge_edits(tree_edits)?);
        }
        _ => anyhow::bail!("directory index allocation and bitmap must both be present"),
    }
    Ok(edits)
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

/// Set the `$I30` bitmap bit for one index slot (used when the bitmap was
/// zero while the root still referenced the block).
fn bitmap_set_slot_edit(
    volume: &mut Volume,
    resolved: &ResolvedIndex,
    number: u64,
    block_size: usize,
    vcn: u64,
    vcn_size: u64,
) -> Result<Vec<SectorEdit>> {
    let Some((owner, _, _, _)) = resolved.bitmap_resident else {
        anyhow::bail!("nonresident $I30 bitmap has no allocated blocks");
    };
    let bitmap = resolved
        .bitmap
        .as_ref()
        .context("index bitmap attribute missing")?;
    let offset = vcn.checked_mul(vcn_size).context("index VCN overflow")?;
    let slot = (offset / block_size as u64) as usize;
    let mut updated = bitmap.clone();
    ensure!(
        slot / 8 < updated.len(),
        "index bitmap is too short for slot {slot}"
    );
    updated[slot / 8] |= 1 << (slot % 8);
    let edits = volume.plan_attr_bytes_edits(owner, ATTR_BITMAP, INDEX_NAME, &updated)?;
    Ok(edits
        .into_iter()
        .map(|(offset, original, replacement)| {
            SectorEdit::new(
                offset,
                original,
                replacement,
                "directory-index",
                format!("set $I30 index bitmap slot {slot} for directory MFT {number}"),
            )
        })
        .collect())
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

/// Rewrite the INDEX_ROOT node with explicit child pointers, growing the
/// resident attribute into record slack when the new separators need more room.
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
    let mut entries_bytes = 0usize;
    for &(index, _vcn) in separators {
        let key = keys
            .get(index)
            .context("bridging separator index out of range")?;
        entries_bytes = entries_bytes
            .checked_add(key_last_with_child(key))
            .context("INDEX_ROOT size overflow")?;
    }
    let required_node_len = first
        .checked_add(entries_bytes)
        .and_then(|value| value.checked_add(NODE_HEADER + 8))
        .context("INDEX_ROOT size overflow")?;
    let node_len = node.len().max(required_node_len);
    let mut block = vec![0u8; node_len];
    encode_children(&mut block, first, keys, separators, terminal)?;
    let new_root_len = NODE_HEADER + node_len;
    let delta = new_root_len.saturating_sub(root_data.len());
    let root_record = resolved.root_record;
    let mut target = volume.file_record(root_record)?;
    if delta > 0 {
        grow_attribute_in_record(
            &mut target.bytes,
            resolved.root_attr_offset,
            delta,
            true,
        )
        .context("growing INDEX_ROOT for separator entries")?;
    }
    let start = resolved.root_attr_offset + resolved.root_content_offset;
    target.bytes[start..start + NODE_HEADER]
        .copy_from_slice(&root_data[..NODE_HEADER]);
    target.bytes[start + NODE_HEADER..start + new_root_len].copy_from_slice(&block);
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

/// Merge overlapping edits that share the same range and original bytes,
/// combining disjoint byte changes (for example a root rewrite and a bitmap
/// bit set in the same MFT record).
fn merge_edits(edits: Vec<SectorEdit>) -> Result<Vec<SectorEdit>> {
    let mut merged: Vec<SectorEdit> = Vec::new();
    for edit in edits {
        if let Some(existing) = merged.iter_mut().find(|candidate| {
            candidate.offset == edit.offset
                && candidate.original == edit.original
                && candidate.replacement.len() == edit.replacement.len()
        }) {
            for index in 0..existing.replacement.len() {
                if edit.replacement[index] != edit.original[index] {
                    if existing.replacement[index] != edit.original[index]
                        && existing.replacement[index] != edit.replacement[index]
                    {
                        anyhow::bail!(
                            "conflicting directory index edits at offset {:#x}",
                            existing.offset + index as u64
                        );
                    }
                    existing.replacement[index] = edit.replacement[index];
                }
            }
        } else {
            merged.push(edit);
        }
    }
    Ok(merged)
}

fn root_capacity_with_growth(volume: &mut Volume, resolved: &ResolvedIndex) -> Result<usize> {
    let root_node_len = resolved
        .root_data
        .len()
        .checked_sub(NODE_HEADER)
        .context("short INDEX_ROOT")?;
    let root_first = read_u32_le(&resolved.root_data, 16)? as usize;
    let current = root_node_len
        .saturating_sub(root_first)
        .saturating_sub(NODE_HEADER + 8);
    let record = volume.file_record(resolved.root_record)?;
    let used = u32::from_le_bytes(record.bytes[0x18..0x1C].try_into().unwrap()) as usize;
    if used > record.bytes.len() {
        return Ok(current);
    }
    Ok(current + (record.bytes.len() - used))
}

fn plan_index_tree(
    volume: &mut Volume,
    resolved: &ResolvedIndex,
    number: u64,
    keys: &[Key],
    stream: &crate::check_volume::Stream,
    vcns: &[u64],
    block_size: usize,
    vcn_size: u64,
) -> Result<Vec<SectorEdit>> {
    let root_data = &resolved.root_data;
    let mut edits = Vec::new();
    if vcns.len() == 1 {
        let vcn = vcns[0];
        let offset = vcn.checked_mul(vcn_size).context("index VCN overflow")?;
        let replacement = index_block(block_size, vcn, keys, None)?;
        edits.extend(block_edit(
            volume,
            stream,
            offset,
            &replacement,
            format!("rebuild index leaf VCN {vcn} for directory MFT {number}"),
        )?);
        let root_node = Node::parse(root_data.get(16..).context("truncated INDEX_ROOT")?)?;
        if !(root_node.entries.is_empty() && root_node.children == vec![vcn]) {
            edits.extend(root_child_edit(
                volume,
                resolved,
                number,
                keys,
                vcn,
                &None,
            )?);
        }
        return Ok(edits);
    }
    let root_capacity = root_capacity_with_growth(volume, resolved)?;
    let built = build_levels(keys, vcns, block_size, root_capacity)?;
    for level in &built.levels {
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
                    keys,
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
    }
    edits.extend(root_entries_edit(
        volume,
        resolved,
        number,
        keys,
        &built.root_separators,
        built.root_terminal,
    )?);
    Ok(edits)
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

    fn tree_key_indices(built: &BuiltTree, keys: &[Key]) -> Vec<usize> {
        let mut indices = Vec::new();
        for level in &built.levels {
            for node in level {
                if let Some(leaf) = &node.leaf {
                    for key in leaf {
                        indices.push(
                            keys.iter()
                                .position(|candidate| {
                                    candidate.raw == key.raw
                                        && candidate.link.reference == key.link.reference
                                })
                                .expect("leaf key belongs to the source key list"),
                        );
                    }
                } else if let Some((separators, _)) = &node.internal {
                    indices.extend(separators.iter().map(|(index, _)| *index));
                }
            }
        }
        indices
    }

    #[test]
    fn single_leaf_tree_uses_all_blocks() {
        let keys: Vec<Key> = (0..30).map(|i| key(&format!("name-{i:02}.txt"))).collect();
        let built = build_levels(&keys, &[0, 1, 2], 4096, 4096).unwrap();
        let total: usize = built.levels.iter().map(|level| level.len()).sum();
        assert_eq!(total, 3, "every allocated block must be used");
        let mut indices = tree_key_indices(&built, &keys);
        indices.sort_unstable();
        assert_eq!(indices, (0..keys.len()).collect::<Vec<_>>());
    }

    #[test]
    fn surplus_blocks_are_absorbed_by_unary_internal_nodes() {
        let keys: Vec<Key> = (0..5).map(|i| key(&format!("name-{i:02}.txt"))).collect();
        let built = build_levels(&keys, &[0, 1, 2], 4096, 0).unwrap();
        let total: usize = built.levels.iter().map(|level| level.len()).sum();
        assert_eq!(total, 3, "every allocated block must be used");
        assert!(built.root_separators.is_empty());
        let mut indices = tree_key_indices(&built, &keys);
        indices.sort_unstable();
        assert_eq!(indices, (0..keys.len()).collect::<Vec<_>>());
    }

    #[test]
    fn empty_directory_with_blocks_builds_a_unary_chain() {
        let keys: Vec<Key> = Vec::new();
        let built = build_levels(&keys, &[0, 1, 2], 4096, 0).unwrap();
        let total: usize = built.levels.iter().map(|level| level.len()).sum();
        assert_eq!(total, 3, "every allocated block must be used");
        assert!(built.root_separators.is_empty());
    }

    #[test]
    fn terminal_only_root_needs_no_separator_capacity() {
        let keys: Vec<Key> = (0..60).map(|i| key(&format!("name-{i:02}.txt"))).collect();
        let vcns: Vec<u64> = (0..4).collect();
        let built = build_levels(&keys, &vcns, 4096, 0).unwrap();
        let total: usize = built.levels.iter().map(|level| level.len()).sum();
        assert_eq!(total, 4, "every allocated block must be used");
        assert!(built.root_separators.is_empty());
        let mut indices = tree_key_indices(&built, &keys);
        indices.sort_unstable();
        assert_eq!(indices, (0..keys.len()).collect::<Vec<_>>());
    }

    #[test]
    fn multi_level_tree_uses_every_block_and_key_in_order() {
        let keys: Vec<Key> = (0..500).map(|i| key(&format!("name-{i:03}.txt"))).collect();
        let vcns: Vec<u64> = (0..16).collect();
        let built = build_levels(&keys, &vcns, 4096, 4096).unwrap();
        let levels = &built.levels;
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
        // Every key appears exactly once across all levels, in sorted order.
        let mut indices = tree_key_indices(&built, &keys);
        indices.sort_unstable();
        assert_eq!(indices, (0..keys.len()).collect::<Vec<_>>());
        let mut previous: Option<&Vec<u16>> = None;
        for leaf in &levels[0] {
            let leaf_keys = leaf.leaf.as_ref().expect("bottom level holds leaves");
            assert!(!leaf_keys.is_empty());
            for key in leaf_keys {
                if let Some(previous) = &previous {
                    assert!(previous.as_slice() < key.folded.as_slice(), "keys must stay sorted");
                }
                previous = Some(&key.folded);
            }
        }
    }
}
