use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use log::{debug, info};

use crate::parser::attributes::{
    iterate_attributes, ATTR_DATA, ATTR_FILE_NAME, ATTR_STANDARD_INFORMATION,
};
use crate::parser::data_runs::decode_data_runs;
use crate::parser::filename::parse_filename_attr;
use crate::parser::standard_info::parse_standard_info;
use crate::types::{DirectoryTree, FileEntry, ScanResult};

/// Phase 2: Parse all scanned MFT records and reconstruct the directory tree.
///
/// All records are included for path resolution — even deleted ones — because
/// on corrupted drives, directory records often have the "in use" flag cleared
/// but are still needed to rebuild paths. The `include_deleted` flag only
/// controls whether deleted *files* appear in the final output.
pub fn rebuild_tree(scan: &ScanResult, include_deleted: bool) -> Result<DirectoryTree> {
    let mut tree = DirectoryTree::new();

    info!("Phase 2: Parsing {} MFT records...", scan.records.len());

    let mut entries_by_mft: HashMap<u64, Vec<FileEntry>> = HashMap::new();
    let mut extension_records: Vec<(u64, &[u8])> = Vec::new();
    let mut skipped_extensions = 0u64;
    let mut skipped_no_filename = 0u64;

    for rec in &scan.records {
        if rec.base_record != 0 {
            extension_records.push((rec.base_record, &rec.raw_data));
            skipped_extensions += 1;
            continue;
        }

        // Parse ALL records — do NOT filter by deleted status here.
        // We need deleted directories for path resolution on corrupted drives.
        match parse_record_to_entry(rec.mft_record_number, rec.sequence_number, &rec.raw_data) {
            Some(entry) => {
                entries_by_mft
                    .entry(rec.mft_record_number)
                    .or_default()
                    .push(entry);
            }
            None => {
                skipped_no_filename += 1;
                debug!(
                    "Could not parse record {} at offset {:#x}",
                    rec.mft_record_number, rec.disk_offset
                );
            }
        }
    }

    info!(
        "Parse stats: {} base records parsed, {} extension records, {} without filename",
        entries_by_mft.len(),
        skipped_extensions,
        skipped_no_filename
    );

    // Deduplicate: for each MFT number, pick the best entry.
    // Prefer in-use over deleted, then highest sequence number.
    for (mft_num, mut entries) in entries_by_mft {
        entries.sort_by(|a, b| {
            // Prefer in-use (not deleted) records.
            let a_alive = !a.is_deleted;
            let b_alive = !b.is_deleted;
            b_alive
                .cmp(&a_alive)
                .then(b.sequence_number.cmp(&a.sequence_number))
        });
        let mut best = entries.into_iter().next().unwrap();

        // Merge data runs from extension records.
        if best.data_runs.is_empty() && best.resident_data.is_none() && !best.is_directory {
            for (base_rec, ext_data) in &extension_records {
                if *base_rec == mft_num {
                    if let Some(runs) = extract_data_runs_from_record(ext_data) {
                        best.data_runs.extend(runs);
                    }
                }
            }
        }

        tree.entries.insert(mft_num, best);
    }

    let total = tree.entries.len();
    let dir_count = tree.entries.values().filter(|e| e.is_directory).count();
    let deleted_dirs = tree
        .entries
        .values()
        .filter(|e| e.is_directory && e.is_deleted)
        .count();

    info!(
        "Unique entries: {} ({} directories, {} of which deleted but kept for path resolution)",
        total, dir_count, deleted_dirs
    );

    // Build parent→children map.
    let all_mft_nums: Vec<u64> = tree.entries.keys().cloned().collect();
    for &mft_num in &all_mft_nums {
        let parent = tree.entries[&mft_num].parent_record_number;
        tree.children.entry(parent).or_default().push(mft_num);
    }

    // Resolve full paths.
    resolve_paths(&mut tree);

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
                .map(|p| !p.contains("__ORPHANED__") && !p.contains("__CYCLE__"))
                .unwrap_or(false)
        })
        .count();

    info!(
        "Tree rebuilt: {} directories, {} files, {} with full paths, {} orphaned",
        final_dirs, final_files, rooted, tree.orphaned.len()
    );

    Ok(tree)
}

/// Parse a single MFT record's attributes into a FileEntry.
fn parse_record_to_entry(mft_num: u64, seq_num: u16, raw: &[u8]) -> Option<FileEntry> {
    if raw.len() < 0x18 {
        return None;
    }
    let first_attr_offset = u16::from_le_bytes([raw[0x14], raw[0x15]]);
    let flags = u16::from_le_bytes([raw[0x16], raw[0x17]]);
    let attrs = iterate_attributes(raw, first_attr_offset);

    let mut best_filename: Option<crate::parser::filename::FileNameAttr> = None;
    let mut data_runs = Vec::new();
    let mut resident_data = None;
    let mut file_size: u64 = 0;
    let mut created = None;
    let mut modified = None;
    let mut is_compressed = false;
    let mut is_encrypted = false;
    let mut is_sparse = false;

    for attr in &attrs {
        match attr.header.attr_type {
            ATTR_STANDARD_INFORMATION => {
                if let Some(content) = attr.resident_content(raw) {
                    if let Ok(si) = parse_standard_info(content) {
                        created = Some(si.created);
                        modified = Some(si.modified);
                    }
                }
            }
            ATTR_FILE_NAME => {
                if let Some(content) = attr.resident_content(raw) {
                    if let Ok(fn_attr) = parse_filename_attr(content) {
                        let dominated = match &best_filename {
                            None => true,
                            Some(existing) => {
                                if existing.is_dos_only() && !fn_attr.is_dos_only() {
                                    true
                                } else if fn_attr.is_win32_name() && !existing.is_win32_name() {
                                    true
                                } else {
                                    false
                                }
                            }
                        };
                        if dominated {
                            if file_size == 0 {
                                file_size = fn_attr.real_size;
                            }
                            best_filename = Some(fn_attr);
                        }
                    }
                }
            }
            ATTR_DATA => {
                if attr.header.name_length == 0 {
                    is_compressed = attr.header.flags & 0x0001 != 0;
                    is_encrypted = attr.header.flags & 0x4000 != 0;
                    is_sparse = attr.header.flags & 0x8000 != 0;

                    if attr.header.non_resident {
                        if let Some(nr) = &attr.non_resident {
                            file_size = nr.real_size;
                        }
                        if let Some(run_bytes) = attr.data_run_bytes(raw) {
                            if let Ok(runs) = decode_data_runs(run_bytes) {
                                data_runs = runs;
                            }
                        }
                    } else {
                        if let Some(content) = attr.resident_content(raw) {
                            resident_data = Some(content.to_vec());
                            file_size = content.len() as u64;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let fn_attr = best_filename?;

    Some(FileEntry {
        mft_record_number: mft_num,
        sequence_number: seq_num,
        parent_record_number: fn_attr.parent_record_number,
        filename: fn_attr.filename.clone(),
        filename_namespace: fn_attr.namespace,
        full_path: None,
        is_directory: flags & 0x02 != 0,
        is_deleted: flags & 0x01 == 0,
        file_size,
        created,
        modified,
        data_runs,
        resident_data,
        is_compressed,
        is_encrypted,
        is_sparse,
    })
}

/// Try to extract data runs from an extension record.
fn extract_data_runs_from_record(
    raw: &[u8],
) -> Option<Vec<crate::parser::data_runs::DataRun>> {
    if raw.len() < 0x16 {
        return None;
    }
    let first_attr_offset = u16::from_le_bytes([raw[0x14], raw[0x15]]);
    let attrs = iterate_attributes(raw, first_attr_offset);

    for attr in &attrs {
        if attr.header.attr_type == ATTR_DATA
            && attr.header.non_resident
            && attr.header.name_length == 0
        {
            if let Some(run_bytes) = attr.data_run_bytes(raw) {
                if let Ok(runs) = decode_data_runs(run_bytes) {
                    return Some(runs);
                }
            }
        }
    }
    None
}

/// Resolve full paths for all entries by walking parent chains.
fn resolve_paths(tree: &mut DirectoryTree) {
    // Pre-cache paths to avoid repeated traversal.
    let mft_nums: Vec<u64> = tree.entries.keys().cloned().collect();
    let mut path_cache: HashMap<u64, String> = HashMap::new();

    // Root is always empty path.
    path_cache.insert(5, String::new());

    for mft_num in &mft_nums {
        if !path_cache.contains_key(mft_num) {
            let path = build_path_cached(tree, *mft_num, &mut path_cache, &mut HashSet::new());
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
) -> String {
    // Check cache first.
    if let Some(cached) = cache.get(&mft_num) {
        return cached.clone();
    }

    if !visited.insert(mft_num) {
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

    if parent == mft_num {
        cache.insert(mft_num, name.clone());
        return name;
    }

    let parent_path = if parent == 5 {
        String::new()
    } else {
        build_path_cached(tree, parent, cache, visited)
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
                if path.contains("__ORPHANED__") || path.contains("__CYCLE__") {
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
