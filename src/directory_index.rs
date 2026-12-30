//! Check NTFS directory names against the live MFT. Repair an isolated resident leaf on a copy.
use std::cmp::Ordering as CmpOrdering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::check_volume::{
    bit, open_source, protect_record, strict_fixups, Record, Stream, Volume, ATTR_BITMAP,
    RECORD_MASK,
};
use crate::parser::attribute_list::{
    parse_attribute_list, parse_attribute_list_strict, AttrListEntry,
};
use crate::parser::attributes::{Attribute, ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME};
use crate::parser::data_runs::decode_data_runs_strict;
use crate::parser::error::{read_u16_le, read_u32_le, read_u64_le};

const INDEX_ROOT: u32 = 0x90;
pub(crate) const INDEX_ALLOCATION: u32 = 0xa0;
const INDEX_NAME: &str = "$I30";
const BITMAP_LIMIT: u64 = 16 * 1024 * 1024;

/// Unit in bytes of `$I30` index child VCNs (NTFS_BLOCK_SIZE when an index
/// block is smaller than a cluster, otherwise the cluster size).
pub(crate) fn index_vcn_size(cluster_size: u32, index_block_size: u32) -> u64 {
    if cluster_size <= index_block_size {
        u64::from(cluster_size)
    } else {
        crate::check_volume::UPDATE_STRIDE as u64
    }
}

mod rebuild;
#[cfg(test)]
pub(crate) use rebuild::leaf_ranges;
pub(crate) use rebuild::{collect_all_keys, plan_rebuild_index, rebuild_copy};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct Name {
    parent: u64,
    namespace: u8,
    utf16: Vec<u16>,
}

impl Name {
    fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= 66, "truncated FILE_NAME key");
        let length = usize::from(bytes[64]);
        ensure!(
            length > 0 && bytes[65] <= 3 && 66 + length * 2 <= bytes.len(),
            "invalid FILE_NAME key"
        );
        Ok(Self {
            parent: read_u64_le(bytes, 0)?,
            namespace: bytes[65],
            utf16: bytes[66..66 + length * 2]
                .chunks_exact(2)
                .map(|word| u16::from_le_bytes([word[0], word[1]]))
                .collect(),
        })
    }

    fn display(&self) -> String {
        String::from_utf16_lossy(&self.utf16)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Link {
    reference: u64,
    name: Name,
}

impl Link {
    pub(crate) fn parent(&self) -> u64 {
        self.name.parent
    }

    pub(crate) fn target(&self) -> u64 {
        self.reference
    }

    pub(crate) fn display_name(&self) -> String {
        self.name.display()
    }

    pub(crate) fn name_utf16(&self) -> &[u16] {
        &self.name.utf16
    }
}

struct Entry {
    link: Link,
    span: Range<usize>,
}

struct Node {
    entries: Vec<Entry>,
    children: Vec<u64>,
    end: usize,
}

impl Node {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut cursor = read_u32_le(bytes, 0)? as usize;
        let end = read_u32_le(bytes, 4)? as usize;
        let allocated = read_u32_le(bytes, 8)? as usize;
        let flags = *bytes.get(12).context("truncated index node header")?;
        ensure!(
            cursor >= 16
                && cursor.is_multiple_of(8)
                && cursor <= end
                && end <= allocated
                && allocated <= bytes.len()
                && flags <= 1,
            "invalid index node bounds or flags"
        );
        let mut entries = Vec::new();
        let mut children = Vec::new();
        while cursor < end {
            let rest = &bytes[cursor..end];
            let size = usize::from(read_u16_le(rest, 8)?);
            let key_size = usize::from(read_u16_le(rest, 10)?);
            let entry_flags = read_u16_le(rest, 12)?;
            let has_child = entry_flags & 1 != 0;
            let last = entry_flags & 2 != 0;
            let child_size = if has_child { 8 } else { 0 };
            ensure!(
                size.is_multiple_of(8)
                    && size >= 16 + child_size
                    && size <= rest.len()
                    && key_size <= size - 16 - child_size
                    && entry_flags & !3 == 0
                    && has_child == (flags == 1),
                "invalid index entry bounds or flags at {cursor:#x}"
            );
            if has_child {
                children.push(read_u64_le(rest, size - 8)?);
            }
            if last {
                ensure!(
                    key_size == 0 && cursor + size == end,
                    "invalid terminal index entry"
                );
                return Ok(Self {
                    entries,
                    children,
                    end,
                });
            }
            entries.push(Entry {
                link: Link {
                    reference: read_u64_le(rest, 0)?,
                    name: Name::parse(&rest[16..16 + key_size])?,
                },
                span: cursor..cursor + size,
            });
            cursor += size;
        }
        bail!("index node has no terminal entry");
    }
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub kind: &'static str,
    pub name: Option<String>,
    pub reference: Option<u64>,
    pub detail: String,
}

impl Finding {
    fn link(kind: &'static str, link: &Link, detail: impl Into<String>) -> Self {
        Self {
            kind,
            name: Some(link.name.display()),
            reference: Some(link.reference),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub record: u64,
    pub volume_serial: u64,
    pub entries: usize,
    pub index_blocks: usize,
    pub checked_backlinks: bool,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn print(&self, json: bool) -> Result<()> {
        if json {
            println!("{}", serde_json::to_string_pretty(self)?);
        } else {
            println!("NTFS volume {:016x}, directory MFT {}, {} index entries, {} allocated index blocks",
                self.volume_serial, self.record, self.entries, self.index_blocks);
            for finding in &self.findings {
                println!(
                    "{} {} {}",
                    finding.kind,
                    finding.name.as_deref().unwrap_or(""),
                    finding.detail
                );
            }
            if self.findings.is_empty() {
                let scope = if self.checked_backlinks {
                    "directory index"
                } else {
                    "forward references"
                };
                println!("{scope} clean");
            }
        }
        Ok(())
    }
}

struct Inspection {
    report: Report,
    edits: Vec<LeafEdit>,
    reserved: HashSet<u64>,
}

struct LeafEdit {
    node_offset: usize,
    node_end: usize,
    stale: Vec<Range<usize>>,
    original: Vec<u8>,
    decoded: Vec<u8>,
    physical_ranges: Vec<(u64, usize)>,
    allocation_owner: Option<(u64, u16)>,
    collapse: Option<CollapseLeaf>,
}

struct CollapseLeaf {
    terminal: usize,
    bitmap_byte: usize,
    bitmap_mask: u8,
}

pub(crate) struct ResolvedIndex {
    pub root_data: Vec<u8>,
    pub root_record: u64,
    pub root_attr_offset: usize,
    pub root_content_offset: usize,
    pub allocation: Option<Stream>,
    pub allocation_owner: Option<(u64, u16)>,
    pub bitmap: Option<Vec<u8>>,
    pub bitmap_resident: Option<(u64, usize, usize, usize)>,
}

fn attr_name_matches(record: &Record, attr: &Attribute, name: &str) -> bool {
    let length = usize::from(attr.header.name_length);
    if name.len() != length {
        return false;
    }
    if length == 0 {
        return true;
    }
    let start = attr.header.record_offset + usize::from(attr.header.name_offset);
    if start + length * 2 > record.bytes.len() {
        return false;
    }
    name.encode_utf16().enumerate().all(|(i, unit)| {
        let pos = start + i * 2;
        u16::from_le_bytes([record.bytes[pos], record.bytes[pos + 1]]) == unit
    })
}

fn attr_start_vcn(attr: &Attribute) -> u64 {
    attr.non_resident
        .as_ref()
        .map(|nonresident| nonresident.start_vcn)
        .unwrap_or(0)
}

fn fetch_listed_attribute(
    volume: &mut Volume,
    directory: &Record,
    number: u64,
    entry: &AttrListEntry,
) -> Result<(Record, Attribute)> {
    let target_number = entry.mft_record_number;
    let record = volume
        .file_record(target_number)
        .with_context(|| format!("read attribute-list target MFT {target_number}"))?;
    ensure!(
        record.header.is_in_use() && record.reference(target_number) == entry.mft_reference,
        "attribute-list target MFT {target_number} reference mismatch"
    );
    if target_number != number {
        ensure!(
            record.header.base_record_reference == directory.reference(number),
            "attribute-list target MFT {target_number} has wrong base reference"
        );
    }
    let matches: Vec<Attribute> = record
        .attrs
        .iter()
        .filter(|attr| {
            attr.header.attr_type == entry.attr_type
                && attr.header.attribute_id == entry.attribute_id
                && usize::from(attr.header.name_length) == usize::from(entry.name_length)
                && attr_start_vcn(attr) == entry.start_vcn
                && attr_name_matches(&record, attr, INDEX_NAME)
        })
        .cloned()
        .collect();
    ensure!(
        matches.len() == 1,
        "attribute-list extent for type {:#x} ID {} in MFT {target_number} is missing or ambiguous",
        entry.attr_type,
        entry.attribute_id
    );
    Ok((record, matches.into_iter().next().unwrap()))
}

/// Resolve a directory's `$I30` root, allocation stream, and bitmap, following
/// `$ATTRIBUTE_LIST` extents when present.
pub(crate) fn resolve_index_attributes(
    volume: &mut Volume,
    directory: &Record,
    number: u64,
) -> Result<ResolvedIndex> {
    let entries = if let Some(list_attr) = directory.named(ATTR_ATTRIBUTE_LIST, "")? {
        let bytes = volume.attribute_bytes(directory, list_attr, BITMAP_LIMIT)?;
        parse_attribute_list_strict(&bytes).context("parse directory attribute list")?
    } else {
        Vec::new()
    };

    let (root_data, root_record, root_attr_offset, root_content_offset, _root_content_len) =
        if let Some(attr) = directory.named(INDEX_ROOT, INDEX_NAME)? {
            let resident = attr.resident.as_ref().context("nonresident INDEX_ROOT")?;
            (
                directory.resident(attr)?.to_vec(),
                number,
                attr.header.record_offset,
                usize::from(resident.content_offset),
                resident.content_length as usize,
            )
        } else {
            let entry = entries
                .iter()
                .find(|entry| {
                    entry.attr_type == INDEX_ROOT && entry.name_length as usize == INDEX_NAME.len()
                })
                .context("directory has no resident $I30 INDEX_ROOT")?;
            let (record, attr) = fetch_listed_attribute(volume, directory, number, entry)?;
            let resident = attr.resident.as_ref().context("nonresident INDEX_ROOT")?;
            (
                record.resident(&attr)?.to_vec(),
                entry.mft_record_number,
                attr.header.record_offset,
                usize::from(resident.content_offset),
                resident.content_length as usize,
            )
        };

    let mut allocation_extents: std::collections::BTreeMap<u64, (u64, u16, Record, Attribute)> =
        std::collections::BTreeMap::new();
    if let Some(attr) = directory.named(INDEX_ALLOCATION, INDEX_NAME)? {
        ensure!(attr.header.non_resident, "resident INDEX_ALLOCATION");
        let base = volume.file_record(number)?;
        allocation_extents.insert(
            attr_start_vcn(attr),
            (number, attr.header.attribute_id, base, attr.clone()),
        );
    }
    for entry in entries.iter().filter(|entry| {
        entry.attr_type == INDEX_ALLOCATION && entry.name_length as usize == INDEX_NAME.len()
    }) {
        let (record, attr) = fetch_listed_attribute(volume, directory, number, entry)?;
        ensure!(attr.header.non_resident, "resident INDEX_ALLOCATION extent");
        let start = attr_start_vcn(&attr);
        if let Some(existing) = allocation_extents.get(&start) {
            ensure!(
                existing.0 == entry.mft_record_number && existing.1 == attr.header.attribute_id,
                "duplicate INDEX_ALLOCATION extent at VCN {start}"
            );
        } else {
            allocation_extents.insert(
                start,
                (
                    entry.mft_record_number,
                    attr.header.attribute_id,
                    record,
                    attr,
                ),
            );
        }
    }
    let mut allocation = None;
    let mut allocation_owner = None;
    if !allocation_extents.is_empty() {
        let mut stream = Stream::default();
        for (index, (start_vcn, (record_number, attr_id, record, attr))) in
            allocation_extents.iter().enumerate()
        {
            let _ = start_vcn;
            // Continuation extents of `$I30` INDEX_ALLOCATION may carry legacy
            // attribute flag bits with zero sizes after journal-only recovery;
            // their run lists and VCN ranges still describe the stream.
            if index == 0 {
                stream.append(record, attr, &volume.boot)?;
            } else {
                stream.append_metadata_extent(record, attr, &volume.boot)?;
            }
            if allocation_owner.is_none() {
                allocation_owner = Some((*record_number, *attr_id));
            }
        }
        stream.complete()?;
        allocation = Some(stream);
    }

    let mut bitmap = None;
    let mut bitmap_resident = None;
    if let Some(attr) = directory.named(ATTR_BITMAP, INDEX_NAME)? {
        bitmap = Some(volume.attribute_bytes(directory, attr, BITMAP_LIMIT)?);
        if let Some(resident) = &attr.resident {
            bitmap_resident = Some((
                number,
                attr.header.record_offset,
                usize::from(resident.content_offset),
                resident.content_length as usize,
            ));
        }
    } else if let Some(entry) = entries.iter().find(|entry| {
        entry.attr_type == ATTR_BITMAP && entry.name_length as usize == INDEX_NAME.len()
    }) {
        let (record, attr) = fetch_listed_attribute(volume, directory, number, entry)?;
        bitmap = Some(volume.attribute_bytes(&record, &attr, BITMAP_LIMIT)?);
        if let Some(resident) = &attr.resident {
            bitmap_resident = Some((
                entry.mft_record_number,
                attr.header.record_offset,
                usize::from(resident.content_offset),
                resident.content_length as usize,
            ));
        }
    }

    Ok(ResolvedIndex {
        root_data,
        root_record,
        root_attr_offset,
        root_content_offset,
        allocation,
        allocation_owner,
        bitmap,
        bitmap_resident,
    })
}

pub fn check(path: &Path, number: u64, forward_only: bool) -> Result<Report> {
    let mut volume = Volume::open(open_source(path)?, forward_only)?;
    Ok(inspect(&mut volume, number, forward_only, None, None)?.report)
}

fn inspect(
    volume: &mut Volume,
    number: u64,
    forward_only: bool,
    repair_reserved: Option<&HashSet<u64>>,
    expected: Option<&HashSet<Link>>,
) -> Result<Inspection> {
    let directory = if expected.is_some() {
        volume.file_record(number)?
    } else {
        volume.record(number)?
    };
    ensure!(
        directory.header.is_in_use()
            && directory.header.is_directory()
            && directory.header.is_base_record(),
        "MFT record {number} is not a live directory"
    );
    let resolved = resolve_index_attributes(volume, &directory, number)?;
    let root_data = &resolved.root_data;
    let index_size = volume.boot.index_record_size;
    ensure!(
        read_u32_le(root_data, 0)? == ATTR_FILE_NAME
            && read_u32_le(root_data, 4)? == 1
            && read_u32_le(root_data, 8)? == index_size,
        "invalid $I30 INDEX_ROOT type or geometry"
    );
    let root_offset = resolved.root_attr_offset + resolved.root_content_offset + 16;
    let root_editable = resolved.root_record == number;
    let mut root = Node::parse(root_data.get(16..).context("truncated INDEX_ROOT")?)
        .context("invalid $I30 INDEX_ROOT")?;
    let mut inspection = Inspection {
        report: Report {
            record: number,
            volume_serial: volume.boot.volume_serial,
            entries: 0,
            index_blocks: 0,
            checked_backlinks: !forward_only || expected.is_some(),
            findings: Vec::new(),
        },
        edits: Vec::new(),
        reserved: repair_reserved.cloned().unwrap_or_default(),
    };
    if let Some(error) = volume.allocation_issue().filter(|_| expected.is_none()) {
        inspection.report.findings.push(Finding {
            kind: "MFT allocation bitmap unavailable",
            name: None,
            reference: None,
            detail: format!("{error:#}. Forward checks use FILE headers only"),
        });
    }
    let parent = directory.reference(number);
    let mut indexed = HashSet::new();
    let root_stale = check_node(
        volume,
        &root,
        parent,
        &mut indexed,
        &mut inspection.report,
        expected,
        repair_reserved
            .is_some()
            .then_some(&mut inspection.reserved),
    )?;
    let sole_root_child = root.entries.is_empty() && root.children.len() == 1;
    let root_first = read_u32_le(root_data, 16)? as usize;
    let allocation = resolved.allocation;
    let bitmap = resolved.bitmap;
    let allocation_owner = resolved.allocation_owner;
    let bitmap_resident = resolved.bitmap_resident;
    if repair_reserved.is_some()
        && root_editable
        && root.children.is_empty()
        && !root_stale.is_empty()
    {
        inspection.edits.push(LeafEdit {
            node_offset: root_offset,
            node_end: root.end,
            stale: root_stale,
            original: volume.raw_record(number)?,
            decoded: directory.bytes.clone(),
            physical_ranges: volume.record_ranges(number)?,
            allocation_owner: None,
            collapse: None,
        });
    }
    let root_links: Vec<Link> = root.entries.iter().map(|entry| entry.link.clone()).collect();
    let root_children = root.children.clone();
    let mut order_nodes: HashMap<u64, (Vec<Link>, Vec<u64>)> = HashMap::new();
    match (allocation, bitmap) {
        (Some(blocks), Some(bitmap)) => {
            let allocated = bitmap
                .iter()
                .map(|byte| byte.count_ones() as usize)
                .sum::<usize>();
            let block_size = u64::from(index_size);
            ensure!(
                blocks.len().is_multiple_of(block_size)
                    && bitmap.len() as u64 * 8 >= blocks.len() / block_size,
                "index allocation and bitmap lengths disagree"
            );
            let vcn_size = index_vcn_size(volume.boot.cluster_size, index_size);
            let mut seen = HashSet::new();
            while let Some(vcn) = root.children.pop() {
                let offset = vcn.checked_mul(vcn_size).context("index VCN overflow")?;
                let slot = offset / block_size;
                ensure!(
                    offset.is_multiple_of(block_size)
                        && offset < blocks.len()
                        && bit(&bitmap, slot),
                    "index child VCN {vcn} points outside allocated blocks"
                );
                ensure!(
                    seen.insert(slot),
                    "repeated child VCN {vcn} in directory index"
                );
                let mut bytes = vec![0; index_size as usize];
                volume
                    .read_stream(&blocks, offset, &mut bytes)
                    .with_context(|| format!("read INDX VCN {vcn}"))?;
                ensure!(
                    &bytes[..4] == b"INDX",
                    "invalid INDX signature at VCN {vcn}"
                );
                ensure!(
                    read_u64_le(&bytes, 16)? == vcn,
                    "incorrect INDX block VCN {vcn}"
                );
                let original = repair_reserved.map(|_| bytes.clone());
                let header = 24;
                let first = read_u32_le(&bytes, header)? as usize;
                strict_fixups(&mut bytes, 40, header + first)
                    .with_context(|| format!("invalid INDX fixup at VCN {vcn}"))?;
                let node = Node::parse(&bytes[header..])
                    .with_context(|| format!("invalid INDX node at VCN {vcn}"))?;
                let stale = check_node(
                    volume,
                    &node,
                    parent,
                    &mut indexed,
                    &mut inspection.report,
                    expected,
                    repair_reserved
                        .is_some()
                        .then_some(&mut inspection.reserved),
                )?;
                if let Some(original) =
                    original.filter(|_| node.children.is_empty() && !stale.is_empty())
                {
                    if stale.len() < node.entries.len() {
                        inspection.edits.push(LeafEdit {
                            node_offset: header,
                            node_end: node.end,
                            stale,
                            original,
                            decoded: bytes,
                            physical_ranges: volume.stream_ranges(
                                &blocks,
                                offset,
                                index_size as usize,
                            )?,
                            allocation_owner,
                            collapse: None,
                        });
                    } else if sole_root_child
                        && root_editable
                        && root_first + 24 == root.end
                        && allocated == 1
                    {
                        if let Some((bitmap_record, attr_offset, content_offset, _)) =
                            bitmap_resident
                        {
                            if bitmap_record == number {
                                inspection.edits.push(LeafEdit {
                                    node_offset: root_offset,
                                    node_end: root.end,
                                    stale,
                                    original: volume.raw_record(number)?,
                                    decoded: directory.bytes.clone(),
                                    physical_ranges: volume.record_ranges(number)?,
                                    allocation_owner: None,
                                    collapse: Some(CollapseLeaf {
                                        terminal: root_first,
                                        bitmap_byte: attr_offset
                                            + content_offset
                                            + (slot / 8) as usize,
                                        bitmap_mask: 1 << (slot % 8),
                                    }),
                                });
                            }
                        }
                    }
                }
                order_nodes.insert(
                    vcn,
                    (
                        node.entries
                            .iter()
                            .map(|entry| entry.link.clone())
                            .collect(),
                        node.children.clone(),
                    ),
                );
                root.children.extend(node.children);
            }
            ensure!(
                allocated == seen.len(),
                "index bitmap contains unreachable allocated blocks"
            );
            inspection.report.index_blocks = seen.len();
        }
        (None, None) => ensure!(
            root.children.is_empty(),
            "index child without allocation and bitmap"
        ),
        _ => bail!("index allocation and bitmap must be present together"),
    }

    {
        let upcase = volume.upcase_table();
        check_index_order(
            &root_links,
            &root_children,
            &order_nodes,
            upcase,
            &mut inspection.report,
        )?;
    }
    if let Some(expected) = expected {
        compare_backlinks(expected, &indexed, &mut inspection.report);
    } else if !forward_only {
        verify_backlinks(
            volume,
            parent,
            &indexed,
            &inspection.reserved,
            &mut inspection.report,
        )?;
    }
    Ok(inspection)
}

fn fold_unit(unit: u16, upcase: Option<&[u16]>) -> u16 {
    match upcase {
        Some(table) => table.get(usize::from(unit)).copied().unwrap_or(unit),
        None if (b'a' as u16..=b'z' as u16).contains(&unit) => unit - 32,
        None => unit,
    }
}

fn collate_names(a: &Name, b: &Name, upcase: Option<&[u16]>) -> CmpOrdering {
    let a_folded: Vec<u16> = a
        .utf16
        .iter()
        .map(|unit| fold_unit(*unit, upcase))
        .collect();
    let b_folded: Vec<u16> = b
        .utf16
        .iter()
        .map(|unit| fold_unit(*unit, upcase))
        .collect();
    a_folded
        .cmp(&b_folded)
        .then_with(|| a.utf16.cmp(&b.utf16))
}

fn check_index_order(
    root_links: &[Link],
    root_children: &[u64],
    nodes: &HashMap<u64, (Vec<Link>, Vec<u64>)>,
    upcase: Option<&[u16]>,
    report: &mut Report,
) -> Result<()> {
    enum Action {
        Node(u64),
        Key(Link),
    }
    fn push(stack: &mut Vec<Action>, entries: &[Link], children: &[u64]) -> Result<()> {
        if children.is_empty() {
            for entry in entries.iter().rev() {
                stack.push(Action::Key(entry.clone()));
            }
            return Ok(());
        }
        ensure!(
            children.len() == entries.len() + 1,
            "index children disagree with entries"
        );
        stack.push(Action::Node(*children.last().unwrap()));
        for index in (0..entries.len()).rev() {
            stack.push(Action::Key(entries[index].clone()));
            stack.push(Action::Node(children[index]));
        }
        Ok(())
    }
    let mut stack = Vec::new();
    push(&mut stack, root_links, root_children)?;
    let mut previous: Option<Link> = None;
    while let Some(action) = stack.pop() {
        match action {
            Action::Node(vcn) => {
                let (entries, children) = nodes
                    .get(&vcn)
                    .with_context(|| format!("index node VCN {vcn} missing during order check"))?;
                push(&mut stack, entries, children)?;
            }
            Action::Key(link) => {
                if let Some(previous) = &previous {
                    if collate_names(&previous.name, &link.name, upcase) == CmpOrdering::Greater {
                        report.findings.push(Finding::link(
                            "unordered_index_entry",
                            &link,
                            format!("collation order after {}", previous.display_name()),
                        ));
                    }
                }
                previous = Some(link);
            }
        }
    }
    Ok(())
}

fn check_node(
    volume: &mut Volume,
    node: &Node,
    parent: u64,
    indexed: &mut HashSet<Link>,
    report: &mut Report,
    expected: Option<&HashSet<Link>>,
    mut reserved: Option<&mut HashSet<u64>>,
) -> Result<Vec<Range<usize>>> {
    let mut stale = Vec::new();
    for entry in &node.entries {
        if verify_entry(
            volume,
            &entry.link,
            parent,
            indexed,
            report,
            expected,
            reserved.as_deref_mut(),
        )? {
            stale.push(entry.span.clone());
        }
    }
    Ok(stale)
}

// The return value permits removing this entry only if the referenced file is definitively stale.
fn verify_entry(
    volume: &mut Volume,
    link: &Link,
    parent: u64,
    indexed: &mut HashSet<Link>,
    report: &mut Report,
    expected: Option<&HashSet<Link>>,
    reserved: Option<&mut HashSet<u64>>,
) -> Result<bool> {
    report.entries += 1;
    if !indexed.insert(link.clone()) {
        report
            .findings
            .push(Finding::link("duplicate index entry", link, ""));
        return Ok(false);
    }
    if link.name.parent != parent || link.reference >> 48 == 0 {
        report.findings.push(Finding::link(
            "invalid index reference",
            link,
            "wrong parent or zero sequence",
        ));
        return Ok(false);
    }
    if expected.is_some_and(|links| links.contains(link)) {
        return Ok(false);
    }
    let number = link.reference & RECORD_MASK;
    if number >= volume.record_count() {
        report.findings.push(Finding::link(
            "invalid index reference",
            link,
            "outside initialized MFT",
        ));
        return Ok(false);
    }

    let occupied = volume.occupied(number);
    if occupied == Some(false) {
        match volume.verify_free(number) {
            Ok(()) => {
                report.findings.push(Finding::link(
                    "stale reference",
                    link,
                    format!("MFT record {number} is free"),
                ));
                return Ok(true);
            }
            Err(error) => {
                report.findings.push(Finding::link(
                    "unverified free index target",
                    link,
                    format!("{error:#}"),
                ));
                return Ok(false);
            }
        }
    }

    let record = match volume.file_record(number) {
        Ok(record) => record,
        Err(error) => {
            report.findings.push(Finding::link(
                "unreadable index target",
                link,
                format!("{error:#}"),
            ));
            return Ok(false);
        }
    };
    if occupied == Some(true) && !record.header.is_in_use() {
        // A different nonzero generation proves the index link is stale independently
        // of the allocation conflict. This repair never frees the underlying record.
        if let Some(reserved) = reserved {
            if record.header.is_base_record()
                && record.header.hard_link_count == 0
                && record.header.sequence_number != 0
                && record.reference(number) != link.reference
            {
                reserved.insert(number);
                report.findings.push(Finding::link(
                    "stale reference",
                    link,
                    format!("MFT record {number} remains reserved"),
                ));
                return Ok(true);
            }
        }

        let names = record
            .attrs
            .iter()
            .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME)
            .count();
        let nonresident = record
            .attrs
            .iter()
            .filter(|attr| attr.header.non_resident)
            .count();
        report.findings.push(Finding::link(
            "MFT allocation mismatch",
            link,
            format!(
                "MFT record {number} is allocated in the bitmap and unused in its FILE header (sequence {}, index sequence {}, {} hard links, {names} filename attributes, {nonresident} nonresident attributes, base reference {})",
                record.header.sequence_number, link.reference >> 48, record.header.hard_link_count,
                record.header.base_record_reference
            ),
        ));
        return Ok(false);
    }
    if !record.header.is_in_use() {
        report.findings.push(Finding::link(
            "index target marked unused",
            link,
            format!("MFT record {number}; allocation is unverified"),
        ));
        return Ok(false);
    }
    if record.reference(number) != link.reference {
        let kind = if occupied == Some(true) {
            "stale reference"
        } else {
            "index target sequence mismatch"
        };
        report.findings.push(Finding::link(
            kind,
            link,
            format!(
                "MFT record {number} now has sequence {}",
                record.header.sequence_number
            ),
        ));
        return Ok(occupied == Some(true));
    }
    if !record.header.is_base_record() {
        report.findings.push(Finding::link(
            "invalid index reference",
            link,
            "points to an MFT extension record",
        ));
    } else {
        match matches_file_name(volume, &record, link) {
            Ok(true) => {}
            Ok(false) => {
                report
                    .findings
                    .push(Finding::link("index target has no matching name", link, ""))
            }
            Err(error) => report.findings.push(Finding::link(
                "unreadable index target names",
                link,
                format!("{error:#}"),
            )),
        }
    }
    Ok(false)
}

fn matches_file_name(volume: &mut Volume, record: &Record, link: &Link) -> Result<bool> {
    if has_name(record, &link.name, None)? {
        return Ok(true);
    }
    for entry in name_extensions(volume, record)? {
        if entry.mft_reference == link.reference {
            continue;
        }
        let extension = volume.record(entry.mft_record_number)?;
        ensure!(
            extension.header.is_in_use()
                && extension.reference(entry.mft_record_number) == entry.mft_reference
                && extension.header.base_record_reference == link.reference,
            "incorrect FILE_NAME extension reference"
        );
        if has_name(&extension, &link.name, Some(entry.attribute_id))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_name(record: &Record, name: &Name, attribute_id: Option<u16>) -> Result<bool> {
    for attr in record.attrs.iter().filter(|a| {
        a.header.attr_type == ATTR_FILE_NAME
            && attribute_id.is_none_or(|id| a.header.attribute_id == id)
    }) {
        if Name::parse(record.resident(attr)?)? == *name {
            return Ok(true);
        }
    }
    Ok(false)
}

fn name_extensions(
    volume: &mut Volume,
    record: &Record,
) -> Result<Vec<crate::parser::attribute_list::AttrListEntry>> {
    let Some(list) = record.named(ATTR_ATTRIBUTE_LIST, "")? else {
        return Ok(Vec::new());
    };
    let bytes = volume.attribute_bytes(record, list, BITMAP_LIMIT)?;
    let mut entries = parse_attribute_list(&bytes)?;
    entries.retain(|entry| {
        entry.attr_type == ATTR_FILE_NAME && entry.name_length == 0 && entry.start_vcn == 0
    });
    Ok(entries)
}

fn verify_backlinks(
    volume: &mut Volume,
    parent: u64,
    indexed: &HashSet<Link>,
    reserved: &HashSet<u64>,
    report: &mut Report,
) -> Result<()> {
    let mut live = HashSet::new();
    let mut unreadable = 0u64;
    let mut first_error = None;
    volume.visit_records(|volume, child, result| {
        let result = result.and_then(|record| {
            if !record.header.is_in_use() {
                ensure!(reserved.contains(&child), "MFT bitmap and record disagree");
                return Ok(());
            }
            read_backlinks(volume, child, parent, &record, &mut live)
        });
        if let Err(error) = result {
            unreadable += 1;
            first_error.get_or_insert_with(|| format!("MFT {child}: {error:#}"));
        }
    })?;
    if let Some(first_error) = first_error {
        report.findings.push(Finding {
            kind: "incomplete backlink scan",
            name: None,
            reference: None,
            detail: format!("{unreadable} unreadable or invalid MFT records. First: {first_error}"),
        });
    }
    compare_backlinks(&live, indexed, report);
    Ok(())
}

fn compare_backlinks(live: &HashSet<Link>, indexed: &HashSet<Link>, report: &mut Report) {
    // The report preserves a stable ordering for command-line and JSON callers.
    let mut missing: Vec<_> = live.difference(indexed).collect();
    missing.sort_unstable_by(|a, b| {
        (&a.name.utf16, a.name.namespace, a.reference).cmp(&(
            &b.name.utf16,
            b.name.namespace,
            b.reference,
        ))
    });
    for link in missing {
        report
            .findings
            .push(Finding::link("missing index entry", link, ""));
    }
}

fn read_backlinks(
    volume: &mut Volume,
    child: u64,
    parent: u64,
    record: &Record,
    live: &mut HashSet<Link>,
) -> Result<()> {
    collect_file_names(volume, child, record, Some(parent), |link| {
        live.insert(link);
    })
}

pub(crate) fn check_with_backlinks(
    volume: &mut Volume,
    number: u64,
    links: &HashSet<Link>,
) -> Result<Report> {
    Ok(inspect(volume, number, true, None, Some(links))?.report)
}

pub(crate) fn collect_file_names(
    volume: &mut Volume,
    child: u64,
    record: &Record,
    parent: Option<u64>,
    mut visit: impl FnMut(Link),
) -> Result<()> {
    collect_file_name_keys(volume, child, record, parent, |link, _| visit(link))
}

fn collect_file_name_keys(
    volume: &mut Volume,
    child: u64,
    record: &Record,
    parent: Option<u64>,
    mut visit: impl FnMut(Link, &[u8]),
) -> Result<()> {
    for attr in record
        .attrs
        .iter()
        .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME)
    {
        let key = record.resident(attr)?;
        let name = Name::parse(key)?;
        if parent.is_some_and(|parent| name.parent != parent)
            || (child == name.parent & RECORD_MASK && name.utf16 == [u16::from(b'.')])
        {
            continue;
        }
        let reference = if record.header.is_base_record() {
            record.reference(child)
        } else {
            let base_reference = record.header.base_record_reference;
            let base = volume.record(base_reference & RECORD_MASK)?;
            ensure!(
                base.header.is_base_record()
                    && base.header.is_in_use()
                    && base.reference(base_reference & RECORD_MASK) == base_reference,
                "stale base reference in MFT extension {child}"
            );
            let valid = name_extensions(volume, &base)?.into_iter().any(|entry| {
                entry.mft_reference == record.reference(child)
                    && entry.attribute_id == attr.header.attribute_id
            });
            ensure!(
                valid,
                "FILE_NAME extension {child} missing from its base attribute list"
            );
            base_reference
        };
        let size = 66 + name.utf16.len() * 2;
        visit(Link { reference, name }, &key[..size]);
    }
    Ok(())
}


/// Read every live index entry of one directory without validating backlinks.
/// Used to prove a missing FILE_NAME parent from the live directory indexes.
/// Parse one live directory's `$I30` index entries, serving repeated passes
/// from the parsed-index cache and recording this directory's dependencies.
pub(crate) fn index_entries(volume: &mut Volume, number: u64) -> Result<Vec<Link>> {
    if let Some(bytes) = volume.cached_index_entries(number)? {
        return bincode::deserialize(&bytes).context("decode cached directory index");
    }
    volume.begin_read_tracking();
    let result = compute_index_entries(volume, number);
    let deps = volume.end_read_tracking();
    let links = result?;
    let payload = bincode::serialize(&links).context("encode directory index entries")?;
    volume.store_index_entries(number, &payload, &deps)?;
    Ok(links)
}

fn compute_index_entries(volume: &mut Volume, number: u64) -> Result<Vec<Link>> {
    let directory = volume.file_record(number)?;
    ensure!(
        directory.header.is_in_use()
            && directory.header.is_directory()
            && directory.header.is_base_record(),
        "MFT record {number} is not a live directory"
    );
    let resolved = resolve_index_attributes(volume, &directory, number)?;
    let root = Node::parse(
        resolved
            .root_data
            .get(16..)
            .context("truncated INDEX_ROOT")?,
    )
    .context("invalid $I30 INDEX_ROOT")?;
    let mut links: Vec<Link> = root.entries.into_iter().map(|entry| entry.link).collect();
    let Some(blocks) = resolved.allocation else {
        return Ok(links);
    };
    let index_size = volume.boot.index_record_size as usize;
    let block_size = u64::from(volume.boot.index_record_size);
    let vcn_size = index_vcn_size(volume.boot.cluster_size, volume.boot.index_record_size);
    let mut seen = HashSet::new();
    let mut pending = root.children;
    while let Some(vcn) = pending.pop() {
        let offset = vcn.checked_mul(vcn_size).context("index VCN overflow")?;
        let slot = offset / block_size;
        ensure!(
            offset.is_multiple_of(block_size) && offset < blocks.len() && seen.insert(slot),
            "index child VCN {vcn} points outside allocated blocks"
        );
        let mut bytes = vec![0; index_size];
        volume
            .read_stream(&blocks, offset, &mut bytes)
            .with_context(|| format!("read INDX VCN {vcn}"))?;
        ensure!(&bytes[..4] == b"INDX", "invalid INDX signature at VCN {vcn}");
        ensure!(
            read_u64_le(&bytes, 16)? == vcn,
            "incorrect INDX block VCN {vcn}"
        );
        let header = 24;
        let first = read_u32_le(&bytes, header)? as usize;
        strict_fixups(&mut bytes, 40, header + first)
            .with_context(|| format!("invalid INDX fixup at VCN {vcn}"))?;
        let node = Node::parse(&bytes[header..])
            .with_context(|| format!("invalid INDX node at VCN {vcn}"))?;
        links.extend(node.entries.into_iter().map(|entry| entry.link));
        pending.extend(node.children);
    }
    Ok(links)
}

pub fn repair_copy(source: &Path, number: u64, output: Option<&Path>) -> Result<()> {
    let mut file = open_source(source)?;
    ensure!(
        output.is_none() || file.metadata()?.is_file(),
        "writing a repaired copy requires a regular partition image"
    );
    let mut volume = Volume::open(file.try_clone()?, false)?;
    let plan = repair_plan(&mut volume, number)?;
    println!(
        "Remove {} stale index entr{} from MFT record {number}",
        plan.names.len(),
        if plan.names.len() == 1 { "y" } else { "ies" }
    );
    for name in &plan.names {
        println!("  {name}");
    }
    for (record, _) in &plan.reserved {
        println!("  MFT record {record} remains reserved");
    }
    for &(offset, len) in &plan.ranges {
        println!("  Rewrite {len} bytes at image offset {offset:#x}");
    }
    let Some(output) = output else {
        return Ok(());
    };
    // Stage beside the output so publishing by hard link is atomic and cannot overwrite it.
    ensure!(
        !output.try_exists()?,
        "output already exists: {}",
        output.display()
    );
    let (temporary, mut copy) = TemporaryImage::create(output)?;
    file.seek(SeekFrom::Start(0))?;
    io::copy(&mut file, &mut copy).context("copy input partition image")?;
    copy.seek(SeekFrom::Start(0))?;
    let mut volume = Volume::open(copy.try_clone()?, false)?;
    ensure!(
        repair_plan(&mut volume, number)? == plan,
        "input image changed during copy"
    );
    let mut cursor = 0;
    for &(offset, len) in &plan.ranges {
        copy.seek(SeekFrom::Start(offset))?;
        copy.write_all(&plan.replacement[cursor..cursor + len])?;
        cursor += len;
    }
    copy.sync_all()?;
    copy.seek(SeekFrom::Start(0))?;
    let mut volume = Volume::open(copy, false)?;
    let mut reserved = HashSet::new();
    for (record, original) in &plan.reserved {
        ensure!(
            volume.occupied(*record) == Some(true) && volume.raw_record(*record)? == *original,
            "repair changed reserved MFT record {record}"
        );
        reserved.insert(*record);
    }
    let report = inspect(&mut volume, number, false, Some(&reserved), None)?.report;
    ensure!(
        report.findings.is_empty(),
        "repaired directory failed verification"
    );
    fs::hard_link(&temporary.0, output).context("publish verified output image")?;
    println!("Verified repaired image {}", output.display());
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Plan {
    serial: u64,
    original: Vec<u8>,
    ranges: Vec<(u64, usize)>,
    replacement: Vec<u8>,
    names: Vec<String>,
    reserved: Vec<(u64, Vec<u8>)>,
}

fn repair_plan(volume: &mut Volume, number: u64) -> Result<Plan> {
    let info = volume.record(3)?;
    let info_attr = info
        .named(0x70, "")?
        .context("missing VOLUME_INFORMATION")?;
    let flags = read_u16_le(info.resident(info_attr)?, 10)?;
    ensure!(
        flags == 0,
        "NTFS volume flags {flags:#06x} require offline recovery"
    );
    let mut inspection = inspect(volume, number, false, Some(&HashSet::new()), None)?;
    if let Some(finding) = inspection
        .report
        .findings
        .iter()
        .find(|finding| finding.kind != "stale reference")
    {
        bail!(
            "repair requires a complete check with no other findings: {} {}",
            finding.kind,
            finding.detail
        );
    }
    ensure!(
        inspection.edits.len() == 1,
        "repair requires stale entries in one supported index leaf"
    );
    let edit = inspection.edits.pop().context("missing index edit")?;
    ensure!(
        inspection.report.findings.len() == edit.stale.len(),
        "repair does not cover every stale reference in the selected directory"
    );
    verify_exclusive_runs(volume, number, &edit)?;
    finish_plan(volume, inspection, edit)
}

fn finish_plan(volume: &mut Volume, inspection: Inspection, mut edit: LeafEdit) -> Result<Plan> {
    let mut end = edit.node_end;
    let offset = edit.node_offset;
    if let Some(collapse) = &edit.collapse {
        edit.decoded[collapse.bitmap_byte] &= !collapse.bitmap_mask;
    }
    let node = &mut edit.decoded[offset..offset + end];
    if let Some(collapse) = edit.collapse {
        let terminal = collapse.terminal;
        node[12] = 0; // The resident root is now a leaf.
        node[terminal + 8..terminal + 10].copy_from_slice(&16u16.to_le_bytes());
        node[terminal + 12..terminal + 14].copy_from_slice(&2u16.to_le_bytes());
        node[terminal + 16..terminal + 24].fill(0);
        end -= 8;
    } else {
        for span in edit.stale.iter().rev() {
            let size = span.len();
            node.copy_within(span.end..end, span.start);
            node[end - size..end].fill(0);
            end -= size;
        }
    }
    node[4..8].copy_from_slice(&(end as u32).to_le_bytes());
    protect_record(&mut edit.decoded)?;
    let mut reserved: Vec<_> = inspection.reserved.into_iter().collect();
    reserved.sort_unstable();
    let reserved = reserved
        .into_iter()
        .map(|record| Ok((record, volume.raw_record(record)?)))
        .collect::<Result<Vec<_>>>()?;

    Ok(Plan {
        reserved,
        serial: volume.boot.volume_serial,
        original: edit.original,
        ranges: edit.physical_ranges,
        replacement: edit.decoded,
        names: inspection
            .report
            .findings
            .into_iter()
            .filter_map(|finding| finding.name)
            .collect(),
    })
}

/// A single protected record, suitable for one aligned device write.
pub(crate) struct LinkRepair {
    pub offset: u64,
    pub original: Vec<u8>,
    pub replacement: Vec<u8>,
    pub reserved: Vec<(u64, Vec<u8>)>,
    pub backlinks: HashSet<Link>,
}

pub(crate) fn plan_link_repair(
    volume: &mut Volume,
    number: u64,
    name: &str,
    reference: u64,
) -> Result<LinkRepair> {
    ensure!(
        number >= 5 && !name.contains(char::REPLACEMENT_CHARACTER),
        "invalid directory or link name"
    );
    let flags = crate::fsck::read_volume_flags(volume)?;
    // Allow the dirty bit and the 0x0200 bit observed with it on the supported
    // volume. Neither flag is modified by this single-link repair.
    ensure!(
        matches!(flags, 0 | 1 | 0x0201),
        "unsupported volume flags {flags:#06x}"
    );
    let journal = crate::fsck_log::inspect(volume);
    ensure!(
        matches!(
            journal.state,
            crate::fsck_log::LogState::Empty | crate::fsck_log::LogState::Clean
        ),
        "journal must be empty or clean: {}",
        journal.detail
    );
    let mut inspection = inspect(volume, number, true, Some(&HashSet::new()), None)?;
    let [finding] = inspection.report.findings.as_slice() else {
        bail!("repair requires exactly one finding for the exact stale link");
    };
    ensure!(
        finding.kind == "stale reference"
            && finding.name.as_deref() == Some(name)
            && finding.reference == Some(reference)
            && inspection.reserved.contains(&(reference & RECORD_MASK)),
        "the exact stale link to a reserved record was not verified"
    );
    ensure!(
        inspection.edits.len() == 1,
        "index layout cannot be repaired with one record write"
    );
    let edit = inspection.edits.pop().context("missing index edit")?;
    ensure!(
        edit.stale.len() == 1,
        "repair would affect additional links"
    );
    let [(offset, len)] = edit.physical_ranges.as_slice() else {
        bail!("repair requires a contiguous protected record");
    };
    let (offset, len) = (*offset, *len);
    let alignment = volume
        .device_block()
        .max(u64::from(volume.boot.bytes_per_sector));
    ensure!(
        offset.is_multiple_of(alignment) && (len as u64).is_multiple_of(alignment),
        "repair is not aligned to the partition sectors"
    );
    ensure!(
        len == edit.original.len() && len == edit.decoded.len(),
        "incomplete protected record"
    );
    crate::fsck::require_allocated(volume, offset, len)?;

    let parent = volume.record(number)?.reference(number);
    let cluster = u64::from(volume.boot.cluster_size);
    let cluster_count = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    let mut backlinks = HashSet::new();
    log::info!("Checking MFT links and ownership of the repair sectors");
    volume.try_visit_slots(|volume, child, slot| {
        let result: Result<()> = (|| {
            let Some(record) = slot? else {
                // A zero-filled slot has no FILE_NAME or cluster claims. Leave
                // its allocation bit as it is, even if the bitmap reserves it.
                return Ok(());
            };
            if record.header.is_in_use() {
                collect_file_names(volume, child, &record, Some(parent), |link| {
                    backlinks.insert(link);
                })?;
            } else if volume.occupied(child) != Some(true) {
                return Ok(());
            }
            for attr in record.attrs.iter().filter(|attr| attr.header.non_resident) {
                let owner = match edit.allocation_owner {
                    Some((record_number, id)) => {
                        child == record_number
                            && attr.header.attr_type == INDEX_ALLOCATION
                            && attr.header.attribute_id == id
                    }
                    None => volume.is_mft_extent(child, attr),
                };
                if owner {
                    continue;
                }
                for run in crate::fsck::physical_runs(&record, attr, cluster_count)? {
                    if !run.is_sparse {
                        let start = run.cluster_offset * cluster;
                        let end = start + run.cluster_count * cluster;
                        ensure!(
                            offset >= end || start >= offset + len as u64,
                            "repair overlaps another attribute"
                        );
                    }
                }
            }
            Ok(())
        })();
        result.with_context(|| format!("verify ownership and backlinks at MFT record {child}"))
    })?;
    let plan = finish_plan(volume, inspection, edit)?;
    volume.overlay(Some((offset, plan.replacement.clone())));
    let verified = verify_link_repair(volume, number, &plan.reserved, &backlinks);
    volume.overlay(None);
    verified.context("check staged link removal")?;
    Ok(LinkRepair {
        offset,
        original: plan.original,
        replacement: plan.replacement,
        reserved: plan.reserved,
        backlinks,
    })
}

pub(crate) fn verify_link_repair(
    volume: &mut Volume,
    number: u64,
    reserved: &[(u64, Vec<u8>)],
    backlinks: &HashSet<Link>,
) -> Result<()> {
    for (record, original) in reserved {
        ensure!(
            volume.occupied(*record) == Some(true) && volume.raw_record(*record)? == *original,
            "repair changed reserved MFT record {record}"
        );
    }
    let report = check_with_backlinks(volume, number, backlinks)?;
    if let Some(finding) = report.findings.first() {
        bail!(
            "repaired directory failed verification: {} {} {}",
            finding.kind,
            finding.name.as_deref().unwrap_or_default(),
            finding.detail
        );
    }
    Ok(())
}

// Check that no unrelated attribute claims the physical bytes in the edit.
fn verify_exclusive_runs(volume: &mut Volume, _directory: u64, edit: &LeafEdit) -> Result<()> {
    let mft_reference = volume.record(0)?.reference(0);
    let cluster = u64::from(volume.boot.cluster_size);
    let cluster_count = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    let mut failure = None;
    volume.visit_records(|_, number, result| {
        if failure.is_some() {
            return;
        }
        let checked: Result<()> = result.and_then(|record| {
            for attr in record.attrs.iter().filter(|attr| attr.header.non_resident) {
                let owner = match edit.allocation_owner {
                    Some((record_number, id)) => {
                        number == record_number
                            && attr.header.attr_type == INDEX_ALLOCATION
                            && attr.header.attribute_id == id
                    }
                    None => {
                        (number == 0 || record.header.base_record_reference == mft_reference)
                            && attr.header.attr_type == ATTR_DATA
                            && attr.header.name_length == 0
                    }
                };
                if owner {
                    continue;
                }
                let bytes = attr
                    .data_run_bytes(&record.bytes)
                    .context("missing run list")?;
                for run in decode_data_runs_strict(bytes)? {
                    if run.is_sparse {
                        continue;
                    }
                    ensure!(
                        run.cluster_offset <= cluster_count
                            && run.cluster_count <= cluster_count - run.cluster_offset,
                        "attribute run outside the volume"
                    );
                    let start = run.cluster_offset * cluster;
                    let end = start + run.cluster_count * cluster;
                    ensure!(
                        !edit
                            .physical_ranges
                            .iter()
                            .any(|&(offset, len)| { offset < end && start < offset + len as u64 }),
                        "repair overlaps another attribute in MFT record {number}"
                    );
                }
            }
            Ok(())
        });
        if let Err(error) = checked {
            failure = Some(error.context(format!(
                "verify allocation ownership at MFT record {number}"
            )));
        }
    })?;
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(())
}

pub(crate) struct TemporaryImage(pub(crate) PathBuf);

impl TemporaryImage {
    pub(crate) fn create(output: &Path) -> Result<(Self, File)> {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let parent = output.parent().context("output has no parent directory")?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        for _ in 0..64 {
            let count = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".ntfs-repair-{}-{count}.img", std::process::id()));
            match opts.open(&path) {
                Ok(file) => return Ok((Self(path), file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error).context("create temporary output image"),
            }
        }
        bail!("could not reserve a temporary image filename")
    }
}

impl Drop for TemporaryImage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name {
            parent: 5,
            namespace: 1,
            utf16: text.encode_utf16().collect(),
        }
    }

    fn standard_upcase() -> Vec<u16> {
        (0u16..=u16::MAX)
            .map(|unit| {
                if (b'a' as u16..=b'z' as u16).contains(&unit) {
                    unit - 32
                } else {
                    unit
                }
            })
            .collect()
    }

    #[test]
    fn collation_uses_the_volume_upcase_table_and_case_tiebreak() {
        let mut table = standard_upcase();
        table[0xE9] = u16::from(b'A');
        assert_eq!(
            collate_names(&name("é.txt"), &name("z.txt"), Some(&table)),
            CmpOrdering::Less
        );
        assert_eq!(
            collate_names(&name("é.txt"), &name("z.txt"), None),
            CmpOrdering::Greater
        );
        assert_eq!(
            collate_names(&name("A.txt"), &name("a.txt"), Some(&table)),
            CmpOrdering::Less
        );
        assert_eq!(
            collate_names(&name("a.txt"), &name("B.txt"), Some(&table)),
            CmpOrdering::Less
        );
    }

    #[test]
    fn index_vcn_size_matches_ntfs_block_rules() {
        assert_eq!(index_vcn_size(4096, 4096), 4096);
        assert_eq!(index_vcn_size(4096, 8192), 4096);
        assert_eq!(index_vcn_size(65536, 4096), 512);
        assert_eq!(index_vcn_size(2 * 1024 * 1024, 4096), 512);
    }

    #[test]
    fn index_vcn_size_matrix_and_sector_size_gap() {
        for cluster in [512u32, 1024, 2048, 4096, 8192, 65536, 2 * 1024 * 1024] {
            for block in [512u32, 1024, 2048, 4096, 8192, 65536] {
                let expected = if cluster <= block { u64::from(cluster) } else { 512 };
                assert_eq!(
                    index_vcn_size(cluster, block),
                    expected,
                    "cluster={cluster} block={block}"
                );
            }
        }
        // The previous rule used bytes_per_sector when the index block was
        // smaller than the cluster. On 1024/2048/4096-byte sectors that gave
        // 1024/2048/4096 instead of the fixed NTFS protection block size 512.
        // In particular a 4Kn volume with 64 KiB clusters and a 4 KiB index
        // block needs 512-byte VCN strides; this is exercised on a real
        // mkntfs image by checks_multiblock_directories_on_4k_sectors_with_large_clusters.
        for (cluster, block) in [(65536u32, 4096u32), (2 * 1024 * 1024, 4096)] {
            assert_eq!(index_vcn_size(cluster, block), 512);
        }
    }

    fn link(name: &str, reference: u64) -> Link {
        Link {
            reference,
            name: Name {
                parent: 5,
                namespace: 1,
                utf16: name.encode_utf16().collect(),
            },
        }
    }

    fn empty_report() -> Report {
        Report {
            record: 5,
            volume_serial: 0,
            entries: 0,
            index_blocks: 0,
            checked_backlinks: false,
            findings: Vec::new(),
        }
    }

    fn kinds(report: &Report) -> Vec<&'static str> {
        report.findings.iter().map(|finding| finding.kind).collect()
    }

    #[test]
    fn index_order_check_rejects_out_of_order_keys_and_tie_order() {
        let mut report = empty_report();
        let ordered = vec![
            link("A.txt", 1),
            link("a.txt", 2),
            link("B.txt", 3),
            link("b.txt", 4),
        ];
        check_index_order(&ordered, &[], &HashMap::new(), None, &mut report).unwrap();
        assert!(report.findings.is_empty(), "{:?}", kinds(&report));

        for names in [
            vec!["a.txt", "A.txt"],       // wrong case tie-break
            vec!["B.txt", "a.txt"],       // folded B > A
            vec!["Other.txt", "Keep.txt"], // reversed ASCII order
        ] {
            let mut report = empty_report();
            let links: Vec<Link> = names
                .iter()
                .enumerate()
                .map(|(index, name)| link(name, index as u64 + 1))
                .collect();
            check_index_order(&links, &[], &HashMap::new(), None, &mut report).unwrap();
            assert!(
                kinds(&report).contains(&"unordered_index_entry"),
                "{names:?}: {:?}",
                kinds(&report)
            );
        }

        // Equal keys are duplicate-index findings elsewhere, not ordering errors.
        let mut report = empty_report();
        let duplicates = vec![link("Same.txt", 1), link("Same.txt", 2)];
        check_index_order(&duplicates, &[], &HashMap::new(), None, &mut report).unwrap();
        assert!(report.findings.is_empty());
    }

    #[test]
    fn index_order_check_uses_upcase_table_and_spans_children() {
        let mut table = standard_upcase();
        table[0xE9] = u16::from(b'A');
        let mut report = empty_report();
        let accented = vec![link("é.txt", 1), link("z.txt", 2)];
        check_index_order(&accented, &[], &HashMap::new(), Some(&table), &mut report).unwrap();
        assert!(report.findings.is_empty(), "{:?}", kinds(&report));

        let mut report = empty_report();
        check_index_order(&accented, &[], &HashMap::new(), None, &mut report).unwrap();
        assert!(kinds(&report).contains(&"unordered_index_entry"));

        // Root separators: child 10, root key M, child 20, root key Z, child 30.
        let root = vec![link("M.txt", 1), link("Z.txt", 2)];
        let mut nodes = HashMap::new();
        nodes.insert(10u64, (vec![link("A.txt", 3)], Vec::new()));
        nodes.insert(20u64, (vec![link("N.txt", 4)], Vec::new()));
        nodes.insert(30u64, (vec![link("z.txt", 5)], Vec::new()));
        let mut report = empty_report();
        check_index_order(&root, &[10, 20, 30], &nodes, None, &mut report).unwrap();
        assert!(report.findings.is_empty(), "{:?}", kinds(&report));

        // A key in child 20 sorting before root separator M is invalid.
        nodes.insert(20u64, (vec![link("L.txt", 4)], Vec::new()));
        let mut report = empty_report();
        check_index_order(&root, &[10, 20, 30], &nodes, None, &mut report).unwrap();
        assert!(kinds(&report).contains(&"unordered_index_entry"));

        // Structural mismatch: children must be entries + 1.
        let mut report = empty_report();
        let error = check_index_order(&root, &[10, 20], &nodes, None, &mut report).unwrap_err();
        assert!(
            error.to_string().contains("index children disagree with entries"),
            "{error:#}"
        );
    }
}
