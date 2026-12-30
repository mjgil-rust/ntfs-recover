//! Read-only structural dumps of individual MFT records for diagnostics.
use std::path::Path;

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

use crate::check_volume::{open_source, Volume, RECORD_MASK};
use crate::directory_index::resolve_index_attributes;
use crate::parser::attribute_list::parse_attribute_list_strict;
use crate::parser::attributes::{Attribute, ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME};
use crate::parser::data_runs::decode_data_runs_strict;
use crate::parser::filename::parse_filename_attr;

fn attribute_name(record: &crate::check_volume::Record, attr: &Attribute) -> Option<String> {
    let length = usize::from(attr.header.name_length);
    if length == 0 {
        return None;
    }
    let start = attr.header.record_offset + usize::from(attr.header.name_offset);
    if start + length * 2 > record.bytes.len() {
        return None;
    }
    let units: Vec<u16> = record.bytes[start..start + length * 2]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn attribute_json(record: &crate::check_volume::Record, attr: &Attribute) -> Value {
    let mut out = json!({
        "type": format!("{:#x}", attr.header.attr_type),
        "id": attr.header.attribute_id,
        "non_resident": attr.header.non_resident,
        "length": attr.header.length,
        "flags": attr.header.flags,
        "record_offset": attr.header.record_offset,
    });
    if let Some(name) = attribute_name(record, attr) {
        out["name"] = json!(name);
    }
    if let Some(resident) = &attr.resident {
        out["content_length"] = json!(resident.content_length);
        out["content_offset"] = json!(resident.content_offset);
    }
    if let Some(desc) = &attr.non_resident {
        out["start_vcn"] = json!(desc.start_vcn);
        out["end_vcn"] = json!(desc.end_vcn);
        out["compression_unit"] = json!(desc.compression_unit);
        out["data_runs_offset"] = json!(desc.data_runs_offset);
        out["allocated_size"] = json!(desc.allocated_size);
        out["real_size"] = json!(desc.real_size);
        out["initialized_size"] = json!(desc.initialized_size);
        let capacity = attr.header.length as usize - usize::from(desc.data_runs_offset);
        out["run_capacity_bytes"] = json!(capacity);
        match attr.data_run_bytes(&record.bytes) {
            Some(bytes) => {
                out["run_bytes_len"] = json!(bytes.len());
                match decode_data_runs_strict(bytes) {
                    Ok(runs) => {
                        out["run_count"] = json!(runs.len());
                        let encoded = runs
                            .iter()
                            .take(12)
                            .map(|run| {
                                if run.is_sparse {
                                    json!({"sparse": run.cluster_count})
                                } else {
                                    json!({"at": run.cluster_offset, "count": run.cluster_count})
                                }
                            })
                            .collect::<Vec<_>>();
                        out["runs_head"] = json!(encoded);
                    }
                    Err(error) => out["run_error"] = json!(format!("{error:#}")),
                }
            }
            None => out["run_bytes_len"] = json!(null),
        }
    }
    out
}

/// Dump structural facts about the given MFT records without writing anything.
pub fn diagnose(source: &Path, numbers: &[u64], cache: Option<&Path>, json: bool) -> Result<()> {
    let mut volume = Volume::open_cached(open_source(source)?, false, cache)?;
    let mut reports = Vec::new();
    for &number in numbers {
        let mut entry = json!({"record": number});
        entry["occupied"] = json!(volume.occupied(number));
        let record = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                entry["error"] = json!(format!("{error:#}"));
                reports.push(entry);
                continue;
            }
        };
        let header = &record.header;
        entry["header"] = json!({
            "sequence": header.sequence_number,
            "flags": header.flags,
            "in_use": header.is_in_use(),
            "directory": header.is_directory(),
            "base": header.is_base_record(),
            "base_record_reference": format!("{:#018x}", header.base_record_reference),
            "hard_link_count": header.hard_link_count,
            "real_size": header.real_size,
            "allocated_size": header.allocated_size,
            "first_attribute_offset": header.first_attribute_offset,
            "next_attribute_id": header.next_attribute_id,
            "mft_record_number": header.mft_record_number,
        });
        entry["attrs"] = json!(record
            .attrs
            .iter()
            .map(|attr| attribute_json(&record, attr))
            .collect::<Vec<_>>());
        entry["file_names"] = json!(record
            .attrs
            .iter()
            .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME && !attr.header.non_resident)
            .map(|attr| {
                let name = record
                    .resident(attr)
                    .and_then(|bytes| parse_filename_attr(bytes).map_err(Into::into));
                match name {
                    Ok(name) => json!({
                        "attribute_id": attr.header.attribute_id,
                        "name": name.filename,
                        "namespace": name.namespace,
                        "parent_record": name.parent_record_number,
                        "parent_reference": format!("{:#018x}", name.parent_reference),
                    }),
                    Err(error) => json!({
                        "attribute_id": attr.header.attribute_id,
                        "error": format!("{error:#}"),
                    }),
                }
            })
            .collect::<Vec<_>>());
        if let Ok(Some(list_attr)) = record.named(ATTR_ATTRIBUTE_LIST, "") {
            match volume.attribute_bytes(&record, list_attr, 16 * 1024 * 1024) {
                Ok(bytes) => match parse_attribute_list_strict(&bytes) {
                    Ok(entries) => {
                        entry["attr_list"] = json!(entries
                            .iter()
                            .map(|item| json!({
                                "type": format!("{:#x}", item.attr_type),
                                "name_length": item.name_length,
                                "start_vcn": item.start_vcn,
                                "target": item.mft_record_number,
                                "target_reference": format!("{:#018x}", item.mft_reference),
                                "id": item.attribute_id,
                            }))
                            .collect::<Vec<_>>());
                    }
                    Err(error) => entry["attr_list"] = json!(format!("parse error: {error:#}")),
                },
                Err(error) => entry["attr_list"] = json!(format!("read error: {error:#}")),
            }
        }
        if record.header.is_in_use() && record.header.is_directory() && record.header.is_base_record()
        {
            match resolve_index_attributes(&mut volume, &record, number) {
                Ok(resolved) => {
                    let bitmap_bits: usize = resolved
                        .bitmap
                        .as_ref()
                        .map(|bitmap| bitmap.iter().map(|b| b.count_ones() as usize).sum())
                        .unwrap_or(0);
                    let node = read_u32_le(&resolved.root_data, 20)
                        .map(|first| first)
                        .unwrap_or(0);
                    entry["index"] = json!({
                        "resolve": "ok",
                        "root_data_len": resolved.root_data.len(),
                        "root_record": resolved.root_record,
                        "allocation": resolved.allocation.is_some(),
                        "allocation_clusters": resolved
                            .allocation
                            .as_ref()
                            .map(|stream| stream.len() / u64::from(volume.boot.cluster_size)),
                        "root_first": node,
                        "bitmap_bits": bitmap_bits,
                        "bitmap_len": resolved.bitmap.as_ref().map(Vec::len),
                    });
                    let root = &resolved.root_data;
                    let first = if root.len() > 20 {
                        u32::from_le_bytes(root[16..20].try_into().unwrap()) as usize
                    } else {
                        0
                    };
                    let end = if root.len() > 24 {
                        u32::from_le_bytes(root[20..24].try_into().unwrap()) as usize
                    } else {
                        0
                    };
                    let allocated = if root.len() > 28 {
                        u32::from_le_bytes(root[24..28].try_into().unwrap()) as usize
                    } else {
                        0
                    };
                    let node_flags = root.get(28).copied().unwrap_or(0);
                    let (mut entries, mut children) = (0usize, 0usize);
                    let mut cursor = first;
                    while cursor + 16 <= end && cursor + 16 <= root.len() {
                        let rest = &root[16 + cursor..];
                        let size = u16::from_le_bytes([rest[8], rest[9]]) as usize;
                        let entry_flags = u16::from_le_bytes([rest[12], rest[13]]);
                        if size < 16 || cursor + size > end {
                            break;
                        }
                        if entry_flags & 1 != 0 {
                            children += 1;
                        }
                        if entry_flags & 2 != 0 {
                            break;
                        }
                        entries += 1;
                        cursor += size;
                    }
                    entry["index"]["root"] = json!({
                        "first": first,
                        "end": end,
                        "allocated": allocated,
                        "node_flags": node_flags,
                        "entries": entries,
                        "children": children,
                    });
                }
                Err(error) => entry["index"] = json!({"resolve": format!("{error:#}")}),
            }
        }
                reports.push(entry);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&json!({"records": reports}))?);
    } else {
        for report in &reports {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
    }
    let _ = RECORD_MASK;
    Ok(())
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32> {
    if offset + 4 > bytes.len() {
        anyhow::bail!("short buffer");
    }
    Ok(u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]))
}

/// Describe the `$I30` index tree of live directories together with the live
/// key volume from the MFT (read-only; walks the whole MFT once).
pub fn diagnose_index(source: &Path, numbers: &[u64], cache: Option<&Path>, json: bool) -> Result<()> {
    let mut volume = Volume::open_cached(open_source(source)?, false, cache)?;
    let all_keys = crate::directory_index::collect_all_keys(&mut volume)?;
    let block_size = volume.boot.index_record_size as usize;
    let vcn_size = u64::from(if block_size as u32 >= volume.boot.cluster_size {
        volume.boot.cluster_size
    } else {
        u32::from(volume.boot.bytes_per_sector)
    });
    let mut reports = Vec::new();
    for &number in numbers {
        let mut entry = json!({"record": number});
        let directory = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                entry["error"] = json!(format!("{error:#}"));
                reports.push(entry);
                continue;
            }
        };
        let reference = directory.reference(number);
        let keys = all_keys
            .get(&number)
            .map(|keys| {
                keys.iter()
                    .filter(|key| key.link.parent() == reference)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let key_bytes: usize = keys
            .iter()
            .map(|key| (16 + key.raw.len()).next_multiple_of(8))
            .sum();
        let mut collision_names = Vec::new();
        let mut folded: Vec<&Vec<u16>> = keys.iter().map(|key| &key.folded).collect();
        folded.sort_unstable();
        let mut duplicates = 0usize;
        for pair in folded.windows(2) {
            if pair[0] == pair[1] {
                duplicates += 1;
            }
        }
        let mut seen = std::collections::HashSet::new();
        for key in &keys {
            if !seen.insert((key.link.target(), key.folded.clone())) {
                collision_names.push(key.link.display_name());
            }
        }
        entry["keys"] = json!(keys.len());
        entry["key_bytes"] = json!(key_bytes);
        entry["colliding_folded_keys"] = json!(duplicates);
        entry["duplicate_links"] = json!(collision_names.len());
        let resolved = match resolve_index_attributes(&mut volume, &directory, number) {
            Ok(resolved) => resolved,
            Err(error) => {
                entry["resolve"] = json!(format!("{error:#}"));
                reports.push(entry);
                continue;
            }
        };
        entry["root_data_len"] = json!(resolved.root_data.len());
        let root = &resolved.root_data;
        if let Ok(root_node) = node_summary(&root[16..]) {
            entry["root"] = root_node;
        }
        if let (Some(stream), Some(bitmap)) = (&resolved.allocation, &resolved.bitmap) {
            let bits: Vec<usize> = (0..bitmap.len() * 8)
                .filter(|&index| bitmap[index / 8] & (1 << (index % 8)) != 0)
                .collect();
            entry["bitmap_slots"] = json!(bits);
            entry["allocation_blocks"] = json!(stream.len() / block_size as u64);
            let mut nodes = Vec::new();
            let mut pending: Vec<u64> = Vec::new();
            if let Ok(root_node) = node_summary(&root[16..]) {
                if let Some(children) = root_node.get("children_list").and_then(|c| c.as_array()) {
                    for child in children {
                        pending.push(child.as_u64().unwrap_or(0));
                    }
                }
            }
            let mut guard = 0;
            while let Some(vcn) = pending.pop() {
                guard += 1;
                if guard > 64 {
                    nodes.push(json!({"vcn": vcn, "error": "too many nodes"}));
                    break;
                }
                let mut info = json!({"vcn": vcn});
                let offset = vcn.checked_mul(vcn_size);
                match offset {
                    Some(offset) if offset + block_size as u64 <= stream.len() => {
                        let mut bytes = vec![0; block_size];
                        if let Err(error) = volume.read_stream(stream, offset, &mut bytes) {
                            info["read"] = json!(format!("{error:#}"));
                        } else if &bytes[..4] != b"INDX" {
                            info["signature"] = json!(String::from_utf8_lossy(&bytes[..4]).to_string());
                        } else {
                            info["block_vcn"] = json!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()));
                            let usa = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
                            let usa_count = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
                            info["usa"] = json!([usa, usa_count]);
                            match node_summary(&bytes[24..]) {
                                Ok(node) => {
                                    for key in ["flags", "entries", "children", "first", "end", "allocated", "entry_bytes"] {
                                        if let Some(value) = node.get(key) {
                                            info[key] = value.clone();
                                        }
                                    }
                                    if let Some(children) = node.get("children_list").and_then(|c| c.as_array()) {
                                        for child in children {
                                            pending.push(child.as_u64().unwrap_or(0));
                                        }
                                    }
                                }
                                Err(error) => info["node"] = json!(format!("{error:#}")),
                            }
                        }
                    }
                    _ => info["error"] = json!("vcn outside allocation"),
                }
                nodes.push(info);
            }
            entry["nodes"] = json!(nodes);
        }
        reports.push(entry);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&json!({"records": reports}))?);
    } else {
        for report in &reports {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
    }
    Ok(())
}

fn node_summary(node: &[u8]) -> Result<serde_json::Value> {
    if node.len() < 16 {
        anyhow::bail!("short node");
    }
    let first = u32::from_le_bytes(node[0..4].try_into().unwrap()) as usize;
    let end = u32::from_le_bytes(node[4..8].try_into().unwrap()) as usize;
    let allocated = u32::from_le_bytes(node[8..12].try_into().unwrap()) as usize;
    let flags = node[12];
    let mut cursor = first;
    let mut entries = 0usize;
    let mut children = Vec::new();
    let mut entry_bytes = 0usize;
    while cursor + 16 <= end && cursor + 16 <= node.len() {
        let rest = &node[cursor..];
        let size = u16::from_le_bytes([rest[8], rest[9]]) as usize;
        let entry_flags = u16::from_le_bytes([rest[12], rest[13]]);
        let key_size = u16::from_le_bytes([rest[10], rest[11]]) as usize;
        if size < 16 || cursor + size > end {
            break;
        }
        if entry_flags & 1 != 0 && size >= 24 {
            children.push(u64::from_le_bytes(
                rest[size - 8..size].try_into().unwrap(),
            ));
        }
        if entry_flags & 2 != 0 {
            entry_bytes += size;
            break;
        }
        entries += 1;
        entry_bytes += size;
        let _ = key_size;
        cursor += size;
    }
    Ok(json!({
        "first": first,
        "end": end,
        "allocated": allocated,
        "flags": flags,
        "entries": entries,
        "children": children.len(),
        "children_list": children,
        "entry_bytes": entry_bytes,
    }))
}

/// Reproduce the extension-base and MFT allocation predicate for a set of
/// extension records (read-only).
pub fn diagnose_extension(
    source: &Path,
    numbers: &[u64],
    cache: Option<&Path>,
    json: bool,
) -> Result<()> {
    let mut volume = Volume::open_cached(open_source(source)?, true, cache)?;
    let mut reports = Vec::new();
    for &number in numbers {
        let mut entry = json!({"record": number});
        entry["occupied"] = json!(volume.occupied(number));
        let record = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                entry["error"] = json!(format!("{error:#}"));
                reports.push(entry);
                continue;
            }
        };
        let header = &record.header;
        entry["header"] = json!({
            "sequence": header.sequence_number,
            "flags": header.flags,
            "in_use": header.is_in_use(),
            "base": header.is_base_record(),
            "base_record_reference": format!("{:#018x}", header.base_record_reference),
            "hard_link_count": header.hard_link_count,
            "real_size": header.real_size,
            "allocated_size": header.allocated_size,
        });
        if !header.is_base_record() {
            let base = header.base_record_reference & RECORD_MASK;
            entry["base_number"] = json!(base);
            match volume.file_record(base) {
                Ok(base_record) => {
                    entry["base_header"] = json!({
                        "sequence": base_record.header.sequence_number,
                        "flags": base_record.header.flags,
                        "in_use": base_record.header.is_in_use(),
                        "base": base_record.header.is_base_record(),
                        "reference": format!("{:#018x}", base_record.reference(base)),
                        "expected": format!("{:#018x}", header.base_record_reference),
                        "equal": base_record.reference(base) == header.base_record_reference,
                        "has_attribute_list": base_record.attrs.iter().any(|attr| attr.header.attr_type == ATTR_ATTRIBUTE_LIST),
                        "attrs": base_record.attrs.iter().map(|attr| format!("{:#x}:{}", attr.header.attr_type, attr.header.attribute_id)).collect::<Vec<_>>(),
                    });
                }
                Err(error) => entry["base_error"] = json!(format!("{error:#}")),
            }
        }
        entry["attrs"] = json!(record
            .attrs
            .iter()
            .map(|attr| attribute_json(&record, attr))
            .collect::<Vec<_>>());
        reports.push(entry);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&json!({"records": reports}))?);
    } else {
        for report in &reports {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
    }
    Ok(())
}

/// Report allocated clusters in `$Bitmap` that no live metadata attribute
/// claims, and whether any parseable MFT record (live or not) still references
/// them. Read-only; used to judge whether `--release-unclaimed` is safe.
pub fn diagnose_unclaimed(source: &Path, cache: Option<&Path>, json: bool) -> Result<()> {
    let mut volume = Volume::open_cached(open_source(source)?, false, cache)?;
    let clusters = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    let length = clusters.div_ceil(8) as usize;
    let record = volume.file_record(6)?;
    let attr = record
        .named(ATTR_DATA, "")
        .context("checking $Bitmap DATA")?
        .context("$Bitmap DATA missing")?;
    let mut bitmap = volume.attribute_bytes(&record, attr, u64::MAX)?;
    ensure!(
        bitmap.len() >= length,
        "$Bitmap is too short for the volume"
    );
    bitmap.truncate(length);

    // (record, attr_type, attr_id, in_use, occupied, start, end)
    let mut all_runs: Vec<(u64, u32, u16, bool, Option<bool>, u64, u64)> = Vec::new();
    let mut claims: Vec<std::ops::Range<u64>> = Vec::new();
    let mut invalid: Vec<Value> = Vec::new();
    let mut slots_visited = 0u64;
    volume.visit_slots(|volume, number, result| {
        slots_visited += 1;
        let Ok(record) = result else {
            return;
        };
        let Some(record) = record else {
            return;
        };
        let live = record.header.is_in_use();
        let occupied = volume.occupied(number);
        for attr in record.attrs.iter().filter(|attr| attr.header.non_resident) {
            match crate::fsck::physical_runs(&record, attr, clusters) {
                Ok(runs) => {
                    for run in runs.into_iter().filter(|run| !run.is_sparse) {
                        let start = run.cluster_offset;
                        let end = start + run.cluster_count;
                        all_runs.push((
                            number,
                            attr.header.attr_type,
                            attr.header.attribute_id,
                            live,
                            occupied,
                            start,
                            end,
                        ));
                        if live || occupied == Some(true) {
                            claims.push(start..end);
                        }
                    }
                }
                Err(error) => invalid.push(json!({
                    "record": number,
                    "attr_type": format!("{:#x}", attr.header.attr_type),
                    "attr_id": attr.header.attribute_id,
                    "error": format!("{error:#}"),
                })),
            }
        }
    })?;

    // NTFS reserves the first cluster for the primary boot sector (same rule
    // as fsck's cluster_coverage).
    claims.push(0..1);
    let mut claimed = vec![0u8; length];
    for range in &claims {
        let start = range.start as usize;
        let end = (range.end as usize).min(clusters as usize);
        if start < end {
            crate::fsck::set_bits(&mut claimed, start, end);
        }
    }
    let mut any_bits = vec![0u8; length];
    for &(_, _, _, _, _, start, end) in &all_runs {
        let start = start as usize;
        let end = (end as usize).min(clusters as usize);
        if start < end {
            crate::fsck::set_bits(&mut any_bits, start, end);
        }
    }

    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (index, (&actual, &expected)) in bitmap.iter().zip(&claimed).enumerate() {
        let base = index as u64 * 8;
        let remaining = clusters.saturating_sub(base).min(8);
        let valid = ((1u16 << remaining) - 1) as u8;
        let mut bits = actual & !expected & valid;
        while bits != 0 {
            let offset = bits.trailing_zeros() as u64;
            let width = (bits >> offset).trailing_ones() as u64;
            let start = base + offset;
            let end = start + width;
            if let Some(last) = ranges.last_mut().filter(|last| last.1 == start) {
                last.1 = end;
            } else {
                ranges.push((start, end));
            }
            bits &= !((((1u16 << width) - 1) as u8) << offset);
        }
    }

    let mut referenced_ranges = 0usize;
    let mut referenced_clusters = 0u64;
    let mut list = Vec::new();
    for &(start, end) in &ranges {
        let first = (start / 8) as usize;
        let last = ((end - 1) / 8) as usize;
        let mut any = false;
        for (index, &byte) in any_bits[first..=last].iter().enumerate() {
            let position = first + index;
            let mut bits = byte;
            if position == first {
                bits &= 0xffu8 << (start % 8);
            }
            if position == last {
                let remaining = end % 8;
                if remaining != 0 {
                    bits &= ((1u16 << remaining) - 1) as u8;
                }
            }
            if bits != 0 {
                any = true;
                break;
            }
        }
        let mut references = Vec::new();
        if any {
            referenced_ranges += 1;
            referenced_clusters += end - start;
            for &(record, attr_type, attr_id, live, occupied, run_start, run_end) in &all_runs {
                if run_start < end && run_end > start {
                    references.push(json!({
                        "record": record,
                        "attr_type": format!("{attr_type:#x}"),
                        "attr_id": attr_id,
                        "in_use": live,
                        "occupied": occupied,
                        "run_start": run_start,
                        "run_end": run_end,
                        "overlap": run_end.min(end) - run_start.max(start),
                    }));
                }
            }
        }
        list.push(json!({
            "start": start,
            "end": end,
            "clusters": end - start,
            "references": references,
        }));
    }
    let total_clusters: u64 = ranges.iter().map(|(start, end)| end - start).sum();
    let report = json!({
        "volume_serial": format!("{:016x}", volume.boot.volume_serial),
        "clusters": clusters,
        "slots_visited": slots_visited,
        "unclaimed": {
            "ranges": ranges.len(),
            "clusters": total_clusters,
            "list": list,
        },
        "referenced_ranges": referenced_ranges,
        "referenced_clusters": referenced_clusters,
        "invalid_clusters": invalid,
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} unclaimed range(s), {} cluster(s); {} referenced by a parseable record ({} cluster(s))",
            ranges.len(),
            total_clusters,
            referenced_ranges,
            referenced_clusters
        );
        for entry in report["unclaimed"]["list"].as_array().unwrap() {
            println!(
                "  clusters {}..{} ({} cluster(s), {} reference(s))",
                entry["start"],
                entry["end"],
                entry["clusters"],
                entry["references"].as_array().map_or(0, Vec::len)
            );
        }
    }
    Ok(())
}

