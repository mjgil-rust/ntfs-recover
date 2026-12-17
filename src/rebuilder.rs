use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use log::{debug, info};

use crate::check_volume::{geometry, read_source_at, Record};
use crate::parser::attribute_list::parse_attribute_list_strict;
use crate::parser::attributes::{
    iterate_attributes, Attribute, ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME,
    ATTR_STANDARD_INFORMATION,
};
use crate::parser::data_runs::{decode_data_runs_strict, DataRun};
use crate::parser::filename::parse_filename_attr;
use crate::parser::standard_info::parse_standard_info;
use crate::types::{DirectoryTree, FileEntry, ScanResult, ScannedRecord};

type Extensions<'a> = HashMap<(u64, u64), Vec<&'a ScannedRecord>>;

struct AttributeSource<'a> {
    file: &'a mut File,
    bytes: u64,
    block: u64,
}

pub fn rebuild_tree(
    scan: &ScanResult,
    include_deleted: bool,
    source: Option<&mut File>,
) -> Result<DirectoryTree> {
    let mut tree = DirectoryTree::new();
    let mut source = source
        .map(|file| -> Result<_> {
            let (bytes, block) = geometry(file)?;
            Ok(AttributeSource { file, bytes, block })
        })
        .transpose()?;
    let mut base: HashMap<u64, Vec<&ScannedRecord>> = HashMap::new();
    let mut extensions: Extensions<'_> = HashMap::new();
    for record in &scan.records {
        if let Some(raw) = record.raw_data.get(32..40) {
            let parent = u64::from_le_bytes(raw.try_into().unwrap());
            if parent == 0 {
                base.entry(record.mft_record_number)
                    .or_default()
                    .push(record);
            } else {
                extensions
                    .entry((parent, reference(record)))
                    .or_default()
                    .push(record);
            }
        }
    }

    let mut skipped = BTreeMap::new();
    let mut root_sequence = None;
    for (number, mut candidates) in base {
        candidates.sort_unstable_by_key(|record| {
            (
                !mapped(scan, record),
                record.flags & 1 == 0,
                record.disk_offset,
            )
        });
        let record = candidates[0];
        let authoritative = mapped(scan, record);
        let ambiguous = candidates[1..].iter().any(|other| {
            (!authoritative || mapped(scan, other)) && other.raw_data != record.raw_data
        });
        if number == 5 && !ambiguous && record.flags & 3 == 3 {
            root_sequence = Some(record.sequence_number);
        }
        match parse_entry(
            record,
            &extensions,
            u64::from(scan.cluster_size),
            source.as_mut(),
        ) {
            Ok(mut entry) => {
                if ambiguous {
                    entry.data_error = Some("conflicting copies of this FILE record".into());
                }
                tree.entries.insert(number, entry);
            }
            Err(reason) => {
                *skipped.entry(reason).or_insert(0usize) += 1;
                debug!(
                    "Skipping saved FILE {} at {:#x}: {reason}",
                    number, record.disk_offset
                );
            }
        }
    }
    for (reason, count) in skipped {
        info!("Skipped {count} saved FILE records: {reason}");
    }

    // Build parent→children map.
    let all_mft_nums: Vec<u64> = tree.entries.keys().cloned().collect();
    for &mft_num in &all_mft_nums {
        let parent = tree.entries[&mft_num].parent_record_number;
        tree.children.entry(parent).or_default().push(mft_num);
    }

    // Resolve full paths.
    resolve_paths(&mut tree, root_sequence);

    // Identify orphans.
    identify_orphans(&mut tree);

    // Now remove deleted entries that the user didn't ask for, AFTER path
    // resolution is complete (so they still helped resolve paths for others).
    if !include_deleted {
        let to_remove: Vec<u64> = tree
            .entries
            .iter()
            .filter(|(_, e)| e.is_deleted && !e.is_directory)
            .map(|(k, _)| *k)
            .collect();
        for mft_num in &to_remove {
            tree.entries.remove(mft_num);
        }
        // Also clean children map.
        for children in tree.children.values_mut() {
            children.retain(|c| tree.entries.contains_key(c));
        }
        tree.orphaned.retain(|o| tree.entries.contains_key(o));
    }

    let final_dirs = tree.entries.values().filter(|e| e.is_directory).count();
    let final_files = tree.entries.len() - final_dirs;
    let rooted = tree
        .entries
        .values()
        .filter(|e| {
            e.full_path
                .as_ref()
                .map(|p| !p.starts_with("__ORPHANED__/") && !p.starts_with("__CYCLE__/"))
                .unwrap_or(false)
        })
        .count();

    info!(
        "Tree rebuilt: {} directories, {} files, {} with full paths, {} orphaned",
        final_dirs,
        final_files,
        rooted,
        tree.orphaned.len()
    );

    Ok(tree)
}

fn reference(record: &ScannedRecord) -> u64 {
    record.mft_record_number | (u64::from(record.sequence_number) << 48)
}

fn mapped(scan: &ScanResult, record: &ScannedRecord) -> bool {
    let cluster = u64::from(scan.cluster_size);
    let size = u64::from(scan.mft_record_size);
    scan.mft_fragments.iter().any(|fragment| {
        let offset = record
            .mft_record_number
            .checked_sub(fragment.logical_start)
            .and_then(|number| number.checked_mul(size));
        let physical = fragment.cluster_start.checked_mul(cluster);
        let length = fragment.cluster_count.checked_mul(cluster);
        matches!((offset, physical, length), (Some(offset), Some(start), Some(length))
            if offset < length && start.checked_add(offset) == Some(record.disk_offset))
    })
}

fn attributes(raw: &[u8]) -> Vec<Attribute> {
    raw.get(20..22).map_or_else(Vec::new, |offset| {
        iterate_attributes(raw, u16::from_le_bytes(offset.try_into().unwrap()))
    })
}

fn parse_entry(
    record: &ScannedRecord,
    extensions: &Extensions<'_>,
    cluster: u64,
    source: Option<&mut AttributeSource<'_>>,
) -> std::result::Result<FileEntry, &'static str> {
    if record.raw_data.len() < 48 {
        return Err("truncated FILE header");
    }
    let raw = &record.raw_data;
    let decoded = Record::decoded_attributes(raw);
    let malformed = decoded.is_err();
    let attrs = decoded.unwrap_or_else(|_| attributes(raw));
    let mut found_name = false;
    let mut filename = None;
    let mut created = None;
    let mut modified = None;
    for attr in &attrs {
        if attr.header.attr_type == ATTR_FILE_NAME {
            found_name = true;
            if let Some(name) = attr
                .resident_content(raw)
                .and_then(|content| parse_filename_attr(content).ok())
            {
                if filename.as_ref().is_none_or(
                    |previous: &crate::parser::filename::FileNameAttr| {
                        (previous.is_dos_only() && !name.is_dos_only())
                            || (name.is_win32_name() && !previous.is_win32_name())
                    },
                ) {
                    filename = Some(name);
                }
            }
        } else if attr.header.attr_type == ATTR_STANDARD_INFORMATION {
            if let Some(si) = attr
                .resident_content(raw)
                .and_then(|content| parse_standard_info(content).ok())
            {
                created = Some(si.created);
                modified = Some(si.modified);
            }
        }
    }
    let name = filename.ok_or(if malformed {
        "malformed FILE attributes"
    } else if found_name {
        "unreadable FILE_NAME attribute"
    } else {
        "no FILE_NAME attribute"
    })?;
    let mut entry = FileEntry {
        mft_record_number: record.mft_record_number,
        sequence_number: record.sequence_number,
        parent_record_number: name.parent_record_number,
        parent_sequence: name.parent_sequence,
        filename: name.filename,
        filename_namespace: name.namespace,
        full_path: None,
        is_directory: record.flags & 2 != 0,
        is_deleted: record.flags & 1 == 0,
        file_size: name.real_size,
        initialized_size: 0,
        data_error: None,
        record_offsets: vec![record.disk_offset],
        created,
        modified,
        data_runs: Vec::new(),
        resident_data: None,
        is_compressed: false,
        is_encrypted: false,
        is_sparse: false,
    };
    if malformed {
        entry.data_error = Some("malformed FILE attributes".into());
    } else if !entry.is_directory {
        if let Err(error) = assemble_data(&mut entry, record, &attrs, extensions, cluster, source) {
            entry.data_error = Some(format!("{error:#}"));
        }
    }
    Ok(entry)
}

fn is_unnamed_data(attr: &Attribute) -> bool {
    attr.header.attr_type == ATTR_DATA && attr.header.name_length == 0
}

fn assemble_data(
    entry: &mut FileEntry,
    record: &ScannedRecord,
    attrs: &[Attribute],
    extensions: &Extensions<'_>,
    cluster: u64,
    source: Option<&mut AttributeSource<'_>>,
) -> Result<()> {
    let mut stream: Vec<_> = attrs
        .iter()
        .filter(|attr| is_unnamed_data(attr))
        .map(|attr| (attr.clone(), record.raw_data.as_slice()))
        .collect();
    if let Some(list) = attrs
        .iter()
        .find(|attr| attr.header.attr_type == ATTR_ATTRIBUTE_LIST && attr.header.name_length == 0)
    {
        let bytes = attribute_list_bytes(&record.raw_data, list, cluster, source)?;
        let items = parse_attribute_list_strict(&bytes)?;
        let base = reference(record);
        for item in items
            .into_iter()
            .filter(|item| item.attr_type == ATTR_DATA && item.name_length == 0)
        {
            if item.mft_reference == base {
                ensure!(
                    stream.iter().any(|(attr, _)| matches_extent(
                        attr,
                        item.attribute_id,
                        item.start_vcn
                    )),
                    "unnamed DATA missing from the base record"
                );
                continue;
            }
            let candidates = extensions
                .get(&(base, item.mft_reference))
                .with_context(|| {
                    format!(
                        "missing DATA extension record {} at VCN {}",
                        item.mft_record_number, item.start_vcn
                    )
                })?;
            let extension = candidates[0];
            ensure!(
                candidates
                    .iter()
                    .all(|other| extension.raw_data == other.raw_data),
                "conflicting copies of a DATA extension record"
            );
            if !entry.record_offsets.contains(&extension.disk_offset) {
                entry.record_offsets.push(extension.disk_offset);
            }
            let raw = extension.raw_data.as_slice();
            let mut attrs = Record::decoded_attributes(raw)?
                .into_iter()
                .filter(|attr| matches_extent(attr, item.attribute_id, item.start_vcn));
            let attr = attrs.next().context("listed DATA extent is missing")?;
            ensure!(attrs.next().is_none(), "listed DATA extent is ambiguous");
            stream.push((attr, raw));
        }
    }
    if stream.is_empty() {
        ensure!(
            entry.file_size == 0,
            "nonempty file has no recoverable unnamed DATA"
        );
        return Ok(());
    }
    stream.sort_unstable_by_key(|(attr, _)| {
        attr.non_resident.as_ref().map_or(0, |desc| desc.start_vcn)
    });
    let (first, raw) = &stream[0];
    entry.is_compressed = first.header.flags & 1 != 0;
    entry.is_encrypted = first.header.flags & 0x4000 != 0;
    entry.is_sparse = first.header.flags & 0x8000 != 0;
    let Some(desc) = &first.non_resident else {
        ensure!(stream.len() == 1, "resident DATA has additional extents");
        let content = first
            .resident_content(raw)
            .context("unreadable resident DATA")?;
        entry.file_size = content.len() as u64;
        entry.initialized_size = entry.file_size;
        entry.resident_data = Some(content.to_vec());
        return Ok(());
    };
    entry.file_size = desc.real_size;
    entry.initialized_size = desc.initialized_size;
    ensure!(
        entry.initialized_size <= entry.file_size,
        "initialized DATA exceeds file size"
    );
    let data_flags = first.header.flags;
    let mut next_vcn = 0;
    for (attr, raw) in stream {
        ensure!(
            attr.header.flags == data_flags,
            "inconsistent DATA extent flags"
        );
        next_vcn = extent_runs(&attr, raw, next_vcn, &mut entry.data_runs)?;
    }
    let coverage = next_vcn
        .checked_mul(cluster)
        .context("DATA coverage overflow")?;
    ensure!(
        coverage >= entry.file_size,
        "DATA extents cover {coverage} of {} file bytes",
        entry.file_size
    );
    Ok(())
}

fn matches_extent(attr: &Attribute, attribute_id: u16, vcn: u64) -> bool {
    is_unnamed_data(attr)
        && attr.header.attribute_id == attribute_id
        && attr.non_resident.as_ref().map_or(0, |desc| desc.start_vcn) == vcn
}

fn extent_runs(attr: &Attribute, raw: &[u8], start: u64, dest: &mut Vec<DataRun>) -> Result<u64> {
    let desc = attr
        .non_resident
        .as_ref()
        .context("unexpected resident DATA extent")?;
    ensure!(
        desc.start_vcn == start && usize::from(desc.data_runs_offset) >= 64,
        "gap, overlap or invalid runlist in DATA at VCN {start}"
    );
    let runs = decode_data_runs_strict(attr.data_run_bytes(raw).context("missing DATA runlist")?)?;
    if start == 0 && desc.end_vcn == u64::MAX && runs.is_empty() && desc.real_size == 0 {
        return Ok(0);
    }
    let end = runs
        .iter()
        .try_fold(start, |next, run| next.checked_add(run.cluster_count))
        .context("DATA VCN overflow")?;
    ensure!(
        end > start && end.checked_sub(1) == Some(desc.end_vcn),
        "DATA runs disagree with declared VCNs"
    );
    dest.extend(runs);
    Ok(end)
}

fn attribute_list_bytes(
    raw: &[u8],
    attr: &Attribute,
    cluster: u64,
    source: Option<&mut AttributeSource<'_>>,
) -> Result<Vec<u8>> {
    let Some(desc) = &attr.non_resident else {
        return Ok(attr
            .resident_content(raw)
            .context("unreadable ATTRIBUTE_LIST")?
            .to_vec());
    };
    let source = source.context("nonresident ATTRIBUTE_LIST requires the verified source")?;
    ensure!(
        attr.header.flags == 0
            && desc.real_size == desc.initialized_size
            && desc.real_size <= 16 * 1024 * 1024,
        "invalid or unsupported ATTRIBUTE_LIST size"
    );
    let mut runs = Vec::new();
    extent_runs(attr, raw, 0, &mut runs)?;
    let mut bytes = vec![0; desc.real_size as usize];
    let mut written = 0;
    for run in runs {
        ensure!(!run.is_sparse, "sparse ATTRIBUTE_LIST run");
        let start = run
            .cluster_offset
            .checked_mul(cluster)
            .context("ATTRIBUTE_LIST offset overflow")?;
        let length = run
            .cluster_count
            .checked_mul(cluster)
            .context("ATTRIBUTE_LIST length overflow")?;
        let count = length.min((bytes.len() - written) as u64) as usize;
        read_source_at(
            source.file,
            source.block,
            source.bytes,
            start,
            &mut bytes[written..written + count],
        )?;
        written += count;
        if written == bytes.len() {
            break;
        }
    }
    ensure!(written == bytes.len(), "incomplete ATTRIBUTE_LIST stream");
    Ok(bytes)
}

/// Resolve paths using the sequence attached to each parent reference.
fn resolve_paths(tree: &mut DirectoryTree, root_sequence: Option<u16>) {
    // Pre-cache paths to avoid repeated traversal.
    let mft_nums: Vec<u64> = tree.entries.keys().cloned().collect();
    let mut path_cache: HashMap<u64, String> = HashMap::new();

    // Root is always empty path.
    path_cache.insert(5, String::new());

    for mft_num in &mft_nums {
        if !path_cache.contains_key(mft_num) {
            let path = build_path_cached(
                tree,
                *mft_num,
                &mut path_cache,
                &mut HashSet::new(),
                root_sequence,
            );
            path_cache.insert(*mft_num, path);
        }
    }

    // Apply cached paths to entries.
    for (mft_num, path) in &path_cache {
        if let Some(entry) = tree.entries.get_mut(mft_num) {
            entry.full_path = Some(path.clone());
        }
    }
}

/// Build path with caching to avoid O(depth * N) traversal.
fn build_path_cached(
    tree: &DirectoryTree,
    mft_num: u64,
    cache: &mut HashMap<u64, String>,
    visited: &mut HashSet<u64>,
    root_sequence: Option<u16>,
) -> String {
    // Check cache first.
    if let Some(cached) = cache.get(&mft_num) {
        return cached.clone();
    }

    if visited.len() >= 256 || !visited.insert(mft_num) {
        return format!("__CYCLE__/{}", mft_num);
    }

    let entry = match tree.entries.get(&mft_num) {
        Some(e) => e,
        None => return format!("__ORPHANED__/{}", mft_num),
    };

    if mft_num == 5 {
        let path = String::new();
        cache.insert(mft_num, path.clone());
        return path;
    }

    let parent = entry.parent_record_number;
    let name = entry.filename.clone();

    let parent_path = match parent {
        5 if root_sequence == Some(entry.parent_sequence) => String::new(),
        5 => format!("__ORPHANED__/{parent}"),
        _ if tree.entries.get(&parent).is_some_and(|entry_parent| {
            entry_parent.is_directory && entry_parent.sequence_number == entry.parent_sequence
        }) =>
        {
            build_path_cached(tree, parent, cache, visited, root_sequence)
        }
        _ => format!("__ORPHANED__/{parent}"),
    };

    let path = if parent_path.is_empty() {
        name
    } else {
        format!("{}/{}", parent_path, name)
    };

    cache.insert(mft_num, path.clone());
    path
}

/// Mark entries as orphaned if their parent chain doesn't reach root.
fn identify_orphans(tree: &mut DirectoryTree) {
    let mft_nums: Vec<u64> = tree.entries.keys().cloned().collect();

    for mft_num in mft_nums {
        if mft_num == 5 {
            continue;
        }
        if let Some(entry) = tree.entries.get(&mft_num) {
            if let Some(path) = &entry.full_path {
                if path.starts_with("__ORPHANED__/") || path.starts_with("__CYCLE__/") {
                    tree.orphaned.push(mft_num);
                }
            }
        }
    }
}

/// Save the tree to a JSON file.
pub fn save_tree(tree: &DirectoryTree, path: &Path) -> Result<()> {
    let json = serde_json::to_string_pretty(tree).context("failed to serialize tree")?;
    std::fs::write(path, json).context("failed to write tree file")?;
    info!("Tree saved to {}", path.display());
    Ok(())
}

/// Load the tree from a JSON file.
pub fn load_tree(path: &Path) -> Result<DirectoryTree> {
    let json = std::fs::read_to_string(path).context("failed to read tree file")?;
    let tree: DirectoryTree = serde_json::from_str(&json).context("failed to parse tree JSON")?;
    info!("Loaded tree: {} entries", tree.entries.len());
    Ok(tree)
}
