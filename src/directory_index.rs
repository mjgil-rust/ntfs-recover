//! Check NTFS directory names against the live MFT. Repair an isolated resident leaf on a copy.
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;

use crate::check_volume::{
    bit, open_source, protect_record, strict_fixups, Record, Stream, Volume, ATTR_BITMAP,
    RECORD_MASK,
};
use crate::parser::attribute_list::parse_attribute_list;
use crate::parser::attributes::{ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME};
use crate::parser::data_runs::decode_data_runs_strict;
use crate::parser::error::{read_u16_le, read_u32_le, read_u64_le};

const INDEX_ROOT: u32 = 0x90;
const INDEX_ALLOCATION: u32 = 0xa0;
const INDEX_NAME: &str = "$I30";
const BITMAP_LIMIT: u64 = 16 * 1024 * 1024;

mod rebuild;
#[cfg(test)]
pub(crate) use rebuild::leaf_ranges;
pub(crate) use rebuild::{collect_all_keys, plan_rebuild_index, rebuild_copy};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    allocation_attribute: Option<u16>,
    collapse: Option<CollapseLeaf>,
}

struct CollapseLeaf {
    terminal: usize,
    bitmap_byte: usize,
    bitmap_mask: u8,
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
    let root_attr = directory
        .named(INDEX_ROOT, INDEX_NAME)?
        .context("directory has no resident $I30 INDEX_ROOT")?;
    let root_data = directory.resident(root_attr)?;
    let index_size = volume.boot.index_record_size;
    ensure!(
        read_u32_le(root_data, 0)? == ATTR_FILE_NAME
            && read_u32_le(root_data, 4)? == 1
            && read_u32_le(root_data, 8)? == index_size,
        "invalid $I30 INDEX_ROOT type or geometry"
    );
    let root_offset = root_attr.header.record_offset
        + usize::from(
            root_attr
                .resident
                .as_ref()
                .context("nonresident INDEX_ROOT")?
                .content_offset,
        )
        + 16;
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
    let allocation = directory.named(INDEX_ALLOCATION, INDEX_NAME)?;
    let bitmap = directory.named(ATTR_BITMAP, INDEX_NAME)?;
    if repair_reserved.is_some() && root.children.is_empty() && !root_stale.is_empty() {
        inspection.edits.push(LeafEdit {
            node_offset: root_offset,
            node_end: root.end,
            stale: root_stale,
            original: volume.raw_record(number)?,
            decoded: directory.bytes.clone(),
            physical_ranges: volume.record_ranges(number)?,
            allocation_attribute: None,
            collapse: None,
        });
    }
    match (allocation, bitmap) {
        (Some(allocation), Some(bitmap_attr)) => {
            let blocks = Stream::single(&directory, allocation, &volume.boot)?;
            let bitmap = volume.attribute_bytes(&directory, bitmap_attr, BITMAP_LIMIT)?;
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
            let vcn_size = if block_size >= u64::from(volume.boot.cluster_size) {
                u64::from(volume.boot.cluster_size)
            } else {
                u64::from(volume.boot.bytes_per_sector)
            };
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
                            allocation_attribute: Some(allocation.header.attribute_id),
                            collapse: None,
                        });
                    } else if sole_root_child && root_first + 24 == root.end && allocated == 1 {
                        if let Some(bitmap_data) = &bitmap_attr.resident {
                            inspection.edits.push(LeafEdit {
                                node_offset: root_offset,
                                node_end: root.end,
                                stale,
                                original: volume.raw_record(number)?,
                                decoded: directory.bytes.clone(),
                                physical_ranges: volume.record_ranges(number)?,
                                allocation_attribute: None,
                                collapse: Some(CollapseLeaf {
                                    terminal: root_first,
                                    bitmap_byte: bitmap_attr.header.record_offset
                                        + usize::from(bitmap_data.content_offset)
                                        + (slot / 8) as usize,
                                    bitmap_mask: 1 << (slot % 8),
                                }),
                            });
                        }
                    }
                }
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

    if directory.named(ATTR_ATTRIBUTE_LIST, "")?.is_some() {
        inspection.report.findings.push(Finding {
            kind: "unsupported directory attribute list",
            name: None,
            reference: Some(parent),
            detail: "additional directory index extents may be present".into(),
        });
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
                let owner = match edit.allocation_attribute {
                    Some(id) => {
                        child == number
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
fn verify_exclusive_runs(volume: &mut Volume, directory: u64, edit: &LeafEdit) -> Result<()> {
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
                let owner = match edit.allocation_attribute {
                    Some(id) => {
                        number == directory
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
