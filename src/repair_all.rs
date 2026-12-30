//! Full-volume repair planning and execution (`repair-all`).
//!
//! Repairs are planned as sector edits first. A dry run never writes. Execution
//! can stage a verified image copy, or write an unmounted macOS partition in
//! place with an optional durable backup / explicit `--no-backup`.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::allocation_repair;
use crate::check_volume::{
    grow_attribute_in_record, open_source, protect_record, source_path, Stream, Volume,
};
use crate::directory_index;
use crate::fsck::{self, Report};
use crate::fsck_log::LogState;
use crate::image_repair;
use crate::parser::attribute_list::parse_attribute_list_strict;
use crate::parser::attributes::{ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME};
use crate::parser::data_runs::{decode_data_runs_strict, encode_data_runs, DataRun};
use crate::repair_plan::{split_ranges, SectorEdit};

const VOLUME_INFORMATION: u32 = 0x70;
const CLUSTER_OWNERSHIP_BLOCKERS: &[&str] = &[
    "invalid_cluster_run",
    "mft_bitmap_unavailable",
    "volume_bitmap_unavailable",
    "invalid_mft_slot",
];
const INDEX_KINDS: &[&str] = &[
    "directory_index_unavailable",
    "unordered_index_entry",
    "missing index entry",
    "duplicate index entry",
    "invalid index reference",
    "stale reference",
    "index target has no matching name",
    "index target marked unused",
    "MFT allocation mismatch",
    "index target sequence mismatch",
    "unreadable index target",
    "unreadable index target names",
    "unverified free index target",
    "incomplete backlink scan",
];

pub(crate) struct Options {
    pub execute: bool,
    pub output: Option<PathBuf>,
    pub backup: Option<PathBuf>,
    pub no_backup: bool,
    pub yes_no_backup: bool,
    pub allow_unverified_log: bool,
    pub allow_partial: bool,
    pub release_unclaimed: bool,
    pub cross_link_policy: String,
    pub orphan_policy: String,
    pub max_records: Option<usize>,
    pub max_edits: Option<usize>,
    pub json: bool,
    pub cache: Option<PathBuf>,
    pub check_backup_boot: bool,
}

#[derive(Default)]
struct Plan {
    edits: Vec<SectorEdit>,
    phases: BTreeMap<String, PhaseSummary>,
    blocked: Vec<Blocked>,
    notes: Vec<String>,
    /// Live MFT slots that should be freed in the allocation bitmap.
    free_mft_slots: Vec<u64>,
    /// Cluster ranges to clear in the volume bitmap (detached orphan records).
    free_clusters: Vec<std::ops::Range<u64>>,
}

#[derive(Clone, Default, Serialize)]
struct PhaseSummary {
    edits: usize,
    bytes: usize,
    detail: String,
}

#[derive(Clone, Serialize)]
struct Blocked {
    kind: String,
    record: Option<u64>,
    detail: String,
}

impl Plan {
    fn add_edit(&mut self, edit: SectorEdit) {
        let phase = edit.phase.clone();
        let bytes = edit.replacement.len();
        self.edits.push(edit);
        let entry = self.phases.entry(phase).or_default();
        entry.edits += 1;
        entry.bytes += bytes;
    }

    fn block(&mut self, kind: impl Into<String>, record: Option<u64>, detail: impl Into<String>) {
        self.blocked.push(Blocked {
            kind: kind.into(),
            record,
            detail: detail.into(),
        });
    }
}

#[derive(Serialize, Deserialize)]
struct BackupFile {
    version: u8,
    serial: u64,
    bytes: u64,
    edits: Vec<SectorEdit>,
}

const BACKUP_VERSION: u8 = 1;

#[cfg(target_os = "macos")]
type HeldClaim = crate::macos_disk::Claim;
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
struct HeldClaim;

/// Exclusively claim an in-place target device before the potentially long
/// scan/planning phase, so Disk Arbitration cannot auto-mount the volume
/// mid-run (for example when the screen unlocks).
#[cfg(target_os = "macos")]
fn in_place_claim(source: &Path, opts: &Options) -> Result<Option<HeldClaim>> {
    if !(opts.execute && opts.output.is_none()) {
        return Ok(None);
    }
    let path = source_path(source)?;
    if path.metadata()?.is_file() {
        return Ok(None);
    }
    Ok(Some(crate::macos_disk::Claim::new(&path)?))
}

#[cfg(not(target_os = "macos"))]
fn in_place_claim(_source: &Path, _opts: &Options) -> Result<Option<HeldClaim>> {
    Ok(None)
}

pub(crate) fn run(source: &Path, opts: &Options) -> Result<bool> {
    if opts.no_backup && !opts.execute {
        bail!("--no-backup requires --execute");
    }
    if opts.no_backup && opts.output.is_some() {
        bail!("--no-backup is only valid for in-place execution; use --output for image mode");
    }
    if opts.execute && opts.output.is_none() && !opts.no_backup && opts.backup.is_none() {
        bail!("in-place execution requires --backup <file> or explicit --no-backup");
    }
    if opts.no_backup && !opts.yes_no_backup {
        bail!("--no-backup requires --yes-no-backup to confirm permanent writes");
    }
    if !matches!(
        opts.cross_link_policy.as_str(),
        "report" | "keep-first" | "quarantine-copy"
    ) {
        bail!("unknown cross-link policy: {}", opts.cross_link_policy);
    }
    if !matches!(opts.orphan_policy.as_str(), "report" | "detach") {
        bail!("unknown orphan policy: {}", opts.orphan_policy);
    }

    let mut held_claim = in_place_claim(source, opts)?;
    let mut volume = Volume::open_cached(open_source(source)?, false, opts.cache.as_deref())?;
    if let Some(error) = volume.allocation_issue() {
        bail!("cannot repair without a valid MFT allocation bitmap: {error:#}");
    }
    let (mut report, mut claims) = fsck::inspect_with(&mut volume, opts.check_backup_boot)?;

    let replay_action = crate::journal_repair::replay_action(
        report.logfile.state,
        report.volume_flags.unwrap_or(0),
    );
    if matches!(replay_action, crate::journal_repair::Action::Replay) {
        if !opts.execute {
            let mut plan = Plan::default();
            plan.notes
                .push("pending NTFS journal replay: --execute will run ntfsrecover first".into());
            print_plan(source, &report, &plan, opts)?;
            return Ok(false);
        }
        if opts.output.is_none() {
            ensure!(
                opts.no_backup && opts.yes_no_backup,
                "in-place journal replay requires --no-backup --yes-no-backup (ntfsrecover writes are not sector-prebacked), or use --output for image mode"
            );
            drop(volume);
            drop(held_claim.take());
            crate::journal_repair::replay_in_place(source)?;
            held_claim = in_place_claim(source, opts)?;
            volume = Volume::open(open_source(source)?, false)?;
            (report, claims) = fsck::inspect_with(&mut volume, opts.check_backup_boot)?;
        } else {
            return execute_image_with_replay(source, opts.output.as_ref().unwrap(), opts);
        }
    }

    let plan = build_plan(source, &mut volume, &report, &claims, opts)?;
    // Release the planning read cache before in-place edits update it.
    drop(volume);
    finish_plan(source, &report, &plan, opts, held_claim)
}

fn build_plan(
    source: &Path,
    volume: &mut Volume,
    report: &Report,
    claims: &[std::ops::Range<u64>],
    opts: &Options,
) -> Result<Plan> {
    let mut plan = Plan::default();
    let log_empty_ff =
        report.logfile.state == LogState::Empty && report.logfile.detail.contains("0xff");
    if !matches!(report.logfile.state, LogState::Empty | LogState::Clean) {
        plan.block(
            "logfile_requires_recovery",
            Some(2),
            format!("{}: {}", report.logfile.state_str(), report.logfile.detail),
        );
    } else if log_empty_ff && report.dirty == Some(true) && !opts.allow_unverified_log {
        plan.block(
            "logfile_unverified",
            Some(2),
            "$LogFile is filled with 0xff while the volume is dirty; pass --allow-unverified-log to repair",
        );
    }

    if plan.blocked.is_empty() {
        plan_extension_bases(volume, report, &mut plan)?;
        plan_file_name_extensions(volume, report, &mut plan)?;
        plan_parent_references(volume, report, opts, &mut plan)?;
        plan_directory_indexes(volume, report, opts, &mut plan)?;
        plan_mft_allocation(volume, report, opts, &mut plan)?;
        plan_dirty_flag(volume, report, &mut plan)?;
        plan_boot_backup(volume, report, &mut plan)?;
        let extra_claims = plan_cross_links(volume, report, opts, claims, &mut plan)?;
        plan_cluster_bitmap(volume, report, claims, &extra_claims, opts, &mut plan)?;
        plan_unhandled(report, opts, &mut plan);
        validate_edits(&mut plan.edits)?;
        plan_mirror_sync(source, &mut plan)?;
        validate_edits(&mut plan.edits)?;
    }
    validate_edits(&mut plan.edits)?;
    if let Some(limit) = opts.max_edits {
        ensure!(
            plan.edits.len() <= limit,
            "planned {} edits exceeds --max-edits {limit}",
            plan.edits.len()
        );
    }
    Ok(plan)
}

fn log_blocked(plan: &Plan) {
    if plan.blocked.is_empty() {
        return;
    }
    log::warn!("Repair has {} blocked finding(s)", plan.blocked.len());
    for blocked in &plan.blocked {
        match blocked.record {
            Some(record) => log::warn!("blocked {} (MFT {record}): {}", blocked.kind, blocked.detail),
            None => log::warn!("blocked {}: {}", blocked.kind, blocked.detail),
        }
    }
}

fn finish_plan(
    source: &Path,
    report: &Report,
    plan: &Plan,
    opts: &Options,
    held_claim: Option<HeldClaim>,
) -> Result<bool> {
    if !opts.execute {
        print_plan(source, report, plan, opts)?;
        return Ok(plan.blocked.is_empty());
    }
    if !plan.blocked.is_empty() && !opts.allow_partial {
        bail!(
            "repair has {} blocked finding(s); resolve them or pass --allow-partial",
            plan.blocked.len()
        );
    }
    log_blocked(plan);
    if plan.edits.is_empty() {
        print_plan(source, report, plan, opts)?;
        return Ok(plan.blocked.is_empty());
    }
    if let Some(output) = &opts.output {
        execute_image_copy(source, output, plan, opts)?;
        let after = fsck::check_with_options(output, None, opts.check_backup_boot)?;
        report_result(output, &after, plan, opts)?;
        return Ok(!after.has_findings());
    }
    execute_in_place(source, plan, opts, held_claim)?;
    let after = fsck::check_with_options(source, opts.cache.as_deref(), opts.check_backup_boot)?;
    report_result(source, &after, plan, opts)?;
    Ok(!after.has_findings())
}

fn execute_image_with_replay(source: &Path, output: &Path, opts: &Options) -> Result<bool> {
    let (temporary, copy) = image_repair::stage(source, output)?;
    copy.sync_all()?;
    drop(copy);
    crate::journal_repair::replay_file(&temporary.0)?;
    let mut volume = Volume::open(open_source(&temporary.0)?, false)?;
    let (report, claims) = fsck::inspect_with(&mut volume, opts.check_backup_boot)?;
    let plan = build_plan(&temporary.0, &mut volume, &report, &claims, opts)?;
    if !plan.blocked.is_empty() && !opts.allow_partial {
        bail!(
            "repair has {} blocked finding(s); resolve them or pass --allow-partial",
            plan.blocked.len()
        );
    }
    log_blocked(&plan);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temporary.0)?;
    for edit in &plan.edits {
        file.seek(SeekFrom::Start(edit.offset))?;
        let mut current = vec![0; edit.original.len()];
        file.read_exact(&mut current)?;
        ensure!(
            current == edit.original,
            "staged image changed at offset {:#x} during repair",
            edit.offset
        );
        file.seek(SeekFrom::Start(edit.offset))?;
        file.write_all(&edit.replacement)?;
    }
    file.sync_all()?;
    let mut verified = Volume::open(file.try_clone()?, false)?;
    let (after_check, _) = fsck::inspect_with(&mut verified, opts.check_backup_boot)?;
    if after_check.has_findings() {
        print_plan(source, &after_check, &plan, opts)?;
        after_check.print(false)?;
        bail!("repaired image still has findings; refusing to publish");
    }
    if let Some(backup) = &opts.backup {
        save_backup(
            backup,
            &BackupFile {
                version: BACKUP_VERSION,
                serial: verified.boot.volume_serial,
                bytes: verified.size(),
                edits: plan.edits.clone(),
            },
        )?;
    }
    image_repair::publish(&temporary, output)?;
    let after = fsck::check_with_options(output, None, opts.check_backup_boot)?;
    report_result(output, &after, &plan, opts)?;
    Ok(!after.has_findings())
}

fn plan_mirror_sync(source: &Path, plan: &mut Plan) -> Result<()> {
    // Compute the final primary MFT records with every planned edit applied,
    // then make $MFTMirr match them (including edits to records 0..3 such as
    // volume flags or the MFT allocation bitmap).
    let mut volume = Volume::open(open_source(source)?, false)?;
    let size = u64::from(volume.boot.mft_record_size);
    let record = volume.file_record(1)?;
    let attr = record
        .named(ATTR_DATA, "")?
        .context("$MFTMirr DATA missing")?;
    let stream = crate::check_volume::Stream::single(&record, attr, &volume.boot)?;
    // Build final bytes for the first mirror-covered primary records by applying
    // planned edits that overlap each record range.
    let expected = 4.max(u64::from(volume.boot.cluster_size) / size);
    // Only the first four mirror records are maintained by Windows and
    // NTFS-3G; the rest of a one-cluster mirror stream can be stale.
    let maintained = expected.min(4);
    let mut mismatches = Vec::new();
    for number in 0..maintained.min(volume.record_count()) {
        let mut primary = volume.raw_record(number)?;
        let ranges = volume.record_ranges(number)?;
        let mut cursor = 0usize;
        for (range_offset, length) in &ranges {
            let range_end = range_offset + *length as u64;
            for edit in &plan.edits {
                let edit_end = edit.offset + edit.replacement.len() as u64;
                let start = (*range_offset).max(edit.offset);
                let end = range_end.min(edit_end);
                if start < end {
                    let dst = cursor + (start - range_offset) as usize;
                    let src = (start - edit.offset) as usize;
                    let len = (end - start) as usize;
                    primary[dst..dst + len].copy_from_slice(&edit.replacement[src..src + len]);
                }
            }
            cursor += *length;
        }
        mismatches.push((number, primary));
    }
    for (number, primary) in mismatches {
        let mut mirror = vec![0; size as usize];
        volume.read_stream(&stream, number * size, &mut mirror)?;
        if mirror != primary {
            let ranges = volume.stream_ranges(&stream, number * size, primary.len())?;
            for edit in split_ranges(
                &ranges,
                &mirror,
                &primary,
                "mft-mirror",
                &format!("copy primary MFT record {number} into $MFTMirr"),
            ) {
                plan.add_edit(edit);
            }
        }
    }
    Ok(())
}

fn plan_extension_bases(volume: &mut Volume, report: &Report, plan: &mut Plan) -> Result<()> {
    let affected: BTreeSet<u64> = report
        .all_findings
        .iter()
        .filter(|finding| finding.kind == "invalid_extension_base")
        .filter_map(|finding| finding.record)
        .collect();
    if affected.is_empty() {
        return Ok(());
    }
    // Find live base records whose attribute list references each extension.
    let mut candidates: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    volume.try_visit_slots(|volume, base_number, record| {
        let Some(record) = record? else { return Ok(()) };
        if !record.header.is_in_use() || !record.header.is_base_record() {
            return Ok(());
        }
        let result: Result<()> = (|| {
            let Some(attr) = record.named(ATTR_ATTRIBUTE_LIST, "")? else {
                return Ok(());
            };
            let bytes = volume.attribute_bytes(&record, attr, 16 * 1024 * 1024)?;
            for entry in parse_attribute_list_strict(&bytes)? {
                if affected.contains(&entry.mft_record_number) {
                    candidates
                        .entry(entry.mft_record_number)
                        .or_default()
                        .push(base_number);
                }
            }
            Ok(())
        })();
        let _ = result;
        Ok(())
    })?;
    for number in affected {
        let extension = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "invalid_extension_base",
                    Some(number),
                    format!("extension record unreadable: {error:#}"),
                );
                continue;
            }
        };
        let unique: BTreeSet<u64> = candidates
            .remove(&number)
            .unwrap_or_default()
            .into_iter()
            .collect();
        if unique.len() > 1 {
            plan.block(
                "invalid_extension_base",
                Some(number),
                format!(
                    "could not identify one live base record from attribute lists (candidates: {unique:?})"
                ),
            );
            continue;
        }
        let mut new_ref = None;
        let mut base_number = 0u64;
        if let Some(&candidate) = unique.iter().next() {
            let base = volume.file_record(candidate)?;
            if base.header.is_in_use() && base.header.is_base_record() {
                base_number = candidate;
                new_ref = Some(base.reference(candidate));
            } else {
                plan.block(
                    "invalid_extension_base",
                    Some(number),
                    format!("candidate base MFT {candidate} is not a live base record"),
                );
                continue;
            }
        } else {
            let existing = extension.header.base_record_reference & crate::check_volume::RECORD_MASK;
            if let Ok(base) = volume.file_record(existing) {
                if base.header.is_in_use() && base.header.is_base_record() {
                    base_number = existing;
                    new_ref = Some(base.reference(existing));
                }
            }
        }
        let Some(new_ref) = new_ref else {
            // The extension's base is dead and no live base lists it: free the orphan.
            if extension.header.is_in_use() {
                let original = volume.raw_record(number)?;
                let mut decoded = extension.bytes.clone();
                let flags = u16::from_le_bytes(decoded[22..24].try_into().unwrap()) & !1;
                decoded[22..24].copy_from_slice(&flags.to_le_bytes());
                protect_record(&mut decoded)?;
                let ranges = volume.record_ranges(number)?;
                for edit in split_ranges(
                    &ranges,
                    &original,
                    &decoded,
                    "extension-base",
                    &format!("clear orphan extension MFT record {number}"),
                ) {
                    plan.add_edit(edit);
                }
                plan.free_mft_slots.push(number);
            }
            continue;
        };
        if extension.header.base_record_reference == new_ref {
            continue;
        }
        let original = volume.raw_record(number)?;
        let mut decoded = extension.bytes.clone();
        decoded[32..40].copy_from_slice(&new_ref.to_le_bytes());
        protect_record(&mut decoded)?;
        let ranges = volume.record_ranges(number)?;
        for edit in split_ranges(
            &ranges,
            &original,
            &decoded,
            "extension-base",
            &format!("fix base reference of MFT extension {number} to MFT {base_number}"),
        ) {
            plan.add_edit(edit);
        }
    }
    Ok(())
}

fn mft_slot_unreferenced(
    volume: &mut Volume,
    record: &crate::check_volume::Record,
    number: u64,
) -> Result<bool> {
    let base_ref = record.header.base_record_reference;
    if base_ref == 0 {
        return Ok(true);
    }
    let base_number = base_ref & crate::check_volume::RECORD_MASK;
    if base_number == number {
        return Ok(true);
    }
    let base = match volume.file_record(base_number) {
        Ok(base) => base,
        Err(_) => return Ok(true),
    };
    if !(base.header.is_in_use()
        && base.header.is_base_record()
        && base.reference(base_number) == base_ref)
    {
        return Ok(true);
    }
    let Some(list_attr) = base.named(ATTR_ATTRIBUTE_LIST, "")? else {
        return Ok(true);
    };
    let bytes = volume.attribute_bytes(&base, list_attr, 16 * 1024 * 1024)?;
    let entries = parse_attribute_list_strict(&bytes)?;
    Ok(!entries
        .iter()
        .any(|entry| entry.mft_record_number == number))
}


fn attr_name_units(record: &crate::check_volume::Record, attr: &crate::parser::attributes::Attribute) -> Vec<u16> {
    let length = usize::from(attr.header.name_length);
    if length == 0 {
        return Vec::new();
    }
    let start = attr.header.record_offset + usize::from(attr.header.name_offset);
    if start + length * 2 > record.bytes.len() {
        return Vec::new();
    }
    record.bytes[start..start + length * 2]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

/// Rebuild a complete `$ATTRIBUTE_LIST` from the base record's own attributes
/// and every live extension record that points back at the base.
fn build_attribute_list_bytes(
    volume: &mut Volume,
    base_number: u64,
    base: &crate::check_volume::Record,
) -> Result<Vec<u8>> {
    struct Item {
        attr_type: u32,
        attr_id: u16,
        start_vcn: u64,
        name: Vec<u16>,
        mft_reference: u64,
    }
    let mut items: Vec<Item> = Vec::new();
    let mut add = |record: &crate::check_volume::Record,
                   reference: u64,
                   include_all: bool| {
        for attr in &record.attrs {
            if attr.header.attr_type == ATTR_ATTRIBUTE_LIST && !include_all {
                continue;
            }
            if attr.header.attr_type == ATTR_ATTRIBUTE_LIST {
                continue;
            }
            items.push(Item {
                attr_type: attr.header.attr_type,
                attr_id: attr.header.attribute_id,
                start_vcn: attr
                    .non_resident
                    .as_ref()
                    .map(|desc| desc.start_vcn)
                    .unwrap_or(0),
                name: attr_name_units(record, attr),
                mft_reference: reference,
            });
        }
    };
    add(base, base.reference(base_number), true);
    let base_reference = base.reference(base_number);
    let mut extensions = Vec::new();
    volume.try_visit_slots(|_volume, number, record| {
        if let Ok(Some(record)) = record {
            if record.header.is_in_use()
                && !record.header.is_base_record()
                && record.header.base_record_reference == base_reference
            {
                extensions.push((number, record));
            }
        }
        Ok(())
    })?;
    for (number, record) in extensions {
        add(&record, record.reference(number), false);
    }
    items.sort_by(|a, b| {
        (a.attr_type, &a.name, a.start_vcn, a.mft_reference, a.attr_id).cmp(&(
            b.attr_type,
            &b.name,
            b.start_vcn,
            b.mft_reference,
            b.attr_id,
        ))
    });
    let mut bytes = Vec::new();
    for item in items {
        let name_bytes = item.name.len() * 2;
        let length = (26 + name_bytes).next_multiple_of(8);
        let start = bytes.len();
        bytes.resize(start + length, 0);
        let entry = &mut bytes[start..start + length];
        entry[0..4].copy_from_slice(&item.attr_type.to_le_bytes());
        entry[4..6].copy_from_slice(&(length as u16).to_le_bytes());
        entry[6] = item.name.len() as u8;
        entry[7] = if name_bytes == 0 { 0 } else { 26 };
        entry[8..16].copy_from_slice(&item.start_vcn.to_le_bytes());
        entry[16..24].copy_from_slice(&item.mft_reference.to_le_bytes());
        entry[24..26].copy_from_slice(&item.attr_id.to_le_bytes());
        for (index, unit) in item.name.iter().enumerate() {
            entry[26 + index * 2..28 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    Ok(bytes)
}

fn plan_file_name_extensions(
    volume: &mut Volume,
    report: &Report,
    plan: &mut Plan,
) -> Result<()> {
    let affected: BTreeSet<u64> = report
        .all_findings
        .iter()
        .filter(|finding| {
            finding.kind == "invalid_file_name"
                && finding
                    .detail
                    .contains("missing from its base attribute list")
        })
        .filter_map(|finding| finding.record)
        .collect();
    for number in affected {
        let extension = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "invalid_file_name",
                    Some(number),
                    format!("record unreadable: {error:#}"),
                );
                continue;
            }
        };
        let base_ref = extension.header.base_record_reference;
        let base_number = base_ref & crate::check_volume::RECORD_MASK;
        let base = match volume.file_record(base_number) {
            Ok(record) if record.header.is_in_use() && record.header.is_base_record() => record,
            Ok(_) => {
                plan.block(
                    "invalid_file_name",
                    Some(number),
                    format!("base MFT {base_number} is not a live base record"),
                );
                continue;
            }
            Err(error) => {
                plan.block(
                    "invalid_file_name",
                    Some(number),
                    format!("base MFT {base_number} unreadable: {error:#}"),
                );
                continue;
            }
        };
        let Some(file_name) = extension
            .attrs
            .iter()
            .find(|attr| attr.header.attr_type == ATTR_FILE_NAME)
        else {
            plan.block(
                "invalid_file_name",
                Some(number),
                "extension has no FILE_NAME attribute",
            );
            continue;
        };
        let Some(list_attr) = base.named(ATTR_ATTRIBUTE_LIST, "")? else {
            plan.block(
                "invalid_file_name",
                Some(number),
                format!("base MFT {base_number} has no $ATTRIBUTE_LIST"),
            );
            continue;
        };
        if list_attr.header.non_resident {
            let content = match build_attribute_list_bytes(volume, base_number, &base) {
                Ok(content) => content,
                Err(error) => {
                    plan.block(
                        "invalid_file_name",
                        Some(number),
                        format!("could not rebuild base $ATTRIBUTE_LIST: {error:#}"),
                    );
                    continue;
                }
            };
            let desc = list_attr.non_resident.as_ref().unwrap();
            let stream = Stream::single(&base, list_attr, &volume.boot)?;
            let old_real = desc.real_size as usize;
            let new_len = old_real.max(content.len());
            if new_len > desc.allocated_size as usize || stream.len() < new_len as u64 {
                plan.block(
                    "invalid_file_name",
                    Some(number),
                    "rebuilt $ATTRIBUTE_LIST does not fit the allocated stream",
                );
                continue;
            }
            let physical = volume.stream_ranges(&stream, 0, new_len)?;
            let mut original = vec![0; new_len];
            volume.read_stream(&stream, 0, &mut original)?;
            let mut replacement = vec![0; new_len];
            replacement[..content.len()].copy_from_slice(&content);
            for edit in split_ranges(
                &physical,
                &original,
                &replacement,
                "extension-base",
                &format!(
                    "rebuild $ATTRIBUTE_LIST content of MFT {base_number} listing {number}"
                ),
            ) {
                plan.add_edit(edit);
            }
            if new_len > old_real {
                let attr_offset = list_attr.header.record_offset;
                let mut decoded = base.bytes.clone();
                decoded[attr_offset + 48..attr_offset + 56]
                    .copy_from_slice(&(new_len as u64).to_le_bytes());
                decoded[attr_offset + 56..attr_offset + 64]
                    .copy_from_slice(&(new_len as u64).to_le_bytes());
                protect_record(&mut decoded)?;
                let original_record = volume.raw_record(base_number)?;
                let ranges = volume.record_ranges(base_number)?;
                for edit in split_ranges(
                    &ranges,
                    &original_record,
                    &decoded,
                    "extension-base",
                    &format!("extend nonresident $ATTRIBUTE_LIST of MFT {base_number}"),
                ) {
                    plan.add_edit(edit);
                }
            }
            continue;
        }
        let content = base.resident(list_attr)?.to_vec();
        let entries = parse_attribute_list_strict(&content)?;
        let mut offsets = Vec::new();
        {
            let mut pos = 0usize;
            for entry in &entries {
                offsets.push((pos, entry.clone()));
                pos += usize::from(entry.entry_length);
            }
        }
        let mut target: Option<(usize, crate::parser::attribute_list::AttrListEntry)> = None;
        let mut ambiguous = false;
        for (offset, entry) in &offsets {
            if entry.attr_type == ATTR_FILE_NAME && entry.name_length == 0 && entry.start_vcn == 0 {
                if target.is_some() {
                    ambiguous = true;
                }
                target = Some((*offset, entry.clone()));
            }
        }
        if ambiguous {
            plan.block(
                "invalid_file_name",
                Some(number),
                "base attribute list has multiple FILE_NAME entries",
            );
            continue;
        }
        let reference = extension.reference(number);
        let attr_offset = list_attr.header.record_offset;
        let content_offset = usize::from(
            list_attr
                .resident
                .as_ref()
                .context("resident header missing")?
                .content_offset,
        );
        let old_attr_len = list_attr.header.length as usize;
        let old_content_len = content.len();
        let mut decoded = base.bytes.clone();
        let mut new_content_len = old_content_len;
        let mut new_attr_len = old_attr_len;
        match target {
            Some((offset, entry))
                if entry.mft_reference == reference
                    && entry.attribute_id == file_name.header.attribute_id =>
            {
                let _ = offset;
                continue;
            }
            Some((offset, _entry)) => {
                decoded[attr_offset + content_offset + offset + 16
                    ..attr_offset + content_offset + offset + 24]
                    .copy_from_slice(&reference.to_le_bytes());
                decoded[attr_offset + content_offset + offset + 24
                    ..attr_offset + content_offset + offset + 26]
                    .copy_from_slice(&file_name.header.attribute_id.to_le_bytes());
            }
            None => {
                let used: usize = entries.iter().map(|e| usize::from(e.entry_length)).sum();
                let entry_len = 26usize;
                let required = used + entry_len;
                if required > content.len() {
                    new_content_len = required;
                    let minimum = content_offset + new_content_len;
                    let rounded = minimum.next_multiple_of(8);
                    if rounded > new_attr_len {
                        new_attr_len = rounded;
                    }
                }
                let base_end = attr_offset + new_attr_len;
                if base_end + 4 > decoded.len() {
                    plan.block(
                        "invalid_file_name",
                        Some(number),
                        "no room in the base record for a FILE_NAME attribute-list entry",
                    );
                    continue;
                }
                let content_start = attr_offset + content_offset;
                if content_start + new_content_len > attr_offset + new_attr_len {
                    plan.block(
                        "invalid_file_name",
                        Some(number),
                        "base $ATTRIBUTE_LIST content does not fit",
                    );
                    continue;
                }
                decoded[content_start + used..content_start + new_content_len].fill(0);
                let entry_start = content_start + used;
                decoded[entry_start..entry_start + 4]
                    .copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
                decoded[entry_start + 4..entry_start + 6]
                    .copy_from_slice(&(entry_len as u16).to_le_bytes());
                decoded[entry_start + 16..entry_start + 24]
                    .copy_from_slice(&reference.to_le_bytes());
                decoded[entry_start + 24..entry_start + 26]
                    .copy_from_slice(&file_name.header.attribute_id.to_le_bytes());
            }
        }
        if new_attr_len > old_attr_len {
            let is_last = base
                .attrs
                .iter()
                .all(|attr| attr.header.record_offset <= attr_offset);
            if !is_last {
                plan.block(
                    "invalid_file_name",
                    Some(number),
                    "base $ATTRIBUTE_LIST is not the last attribute; cannot extend it",
                );
                continue;
            }
            let extra = new_attr_len - old_attr_len;
            decoded[attr_offset + 4..attr_offset + 8]
                .copy_from_slice(&(new_attr_len as u32).to_le_bytes());
            let used_size = attr_offset + new_attr_len + 4;
            decoded[attr_offset + new_attr_len..attr_offset + new_attr_len + 4]
                .copy_from_slice(&u32::MAX.to_le_bytes());
            decoded[0x18..0x1C].copy_from_slice(&(used_size as u32).to_le_bytes());
            let _ = extra;
        }
        decoded[attr_offset + 16..attr_offset + 20]
            .copy_from_slice(&(new_content_len as u32).to_le_bytes());
        protect_record(&mut decoded)?;
        let original = volume.raw_record(base_number)?;
        let ranges = volume.record_ranges(base_number)?;
        for edit in split_ranges(
            &ranges,
            &original,
            &decoded,
            "extension-base",
            &format!(
                "list FILE_NAME extension {number} in the attribute list of MFT {base_number}"
            ),
        ) {
            plan.add_edit(edit);
        }
    }
    Ok(())
}

fn file_name_units(key: &[u8]) -> Option<Vec<u16>> {
    if key.len() < 66 {
        return None;
    }
    let length = usize::from(key[64]);
    if length == 0 || 66 + length * 2 > key.len() {
        return None;
    }
    Some(
        key[66..66 + length * 2]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

fn scan_parent_dirs(
    volume: &mut Volume,
    dirs: &[u64],
    affected_refs: &BTreeSet<u64>,
    candidates: &mut std::collections::HashMap<(u64, Vec<u16>), BTreeSet<u64>>,
    scanned: &mut BTreeSet<u64>,
) {
    for &dir in dirs {
        if !scanned.insert(dir) {
            continue;
        }
        let Ok(entries) = directory_index::index_entries(volume, dir) else {
            continue;
        };
        let Ok(record) = volume.file_record(dir) else {
            continue;
        };
        if !(record.header.is_in_use()
            && record.header.is_base_record()
            && record.header.is_directory())
        {
            continue;
        }
        let reference = record.reference(dir);
        for link in entries {
            if !affected_refs.contains(&link.target()) || link.parent() != reference {
                continue;
            }
            candidates
                .entry((link.target(), link.name_utf16().to_vec()))
                .or_default()
                .insert(reference);
        }
    }
}

fn plan_parent_references(
    volume: &mut Volume,
    report: &Report,
    opts: &Options,
    plan: &mut Plan,
) -> Result<()> {
    let affected: BTreeSet<u64> = report
        .all_findings
        .iter()
        .filter(|finding| finding.kind == "invalid_file_name_parent")
        .filter_map(|finding| finding.record)
        .collect();
    if affected.is_empty() {
        return Ok(());
    }
    let mut affected_refs = BTreeSet::new();
    let mut needs_inference = false;
    for &number in &affected {
        let Ok(record) = volume.file_record(number) else {
            continue;
        };
        let link_ref = if record.header.is_base_record() {
            record.reference(number)
        } else {
            record.header.base_record_reference
        };
        affected_refs.insert(link_ref);
        for attr in record
            .attrs
            .iter()
            .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME && !attr.header.non_resident)
        {
            let Ok(content) = record.resident(attr) else {
                continue;
            };
            if content.len() < 8 {
                continue;
            }
            let parent_ref = u64::from_le_bytes(content[..8].try_into().unwrap());
            let parent_number = parent_ref & crate::check_volume::RECORD_MASK;
            let valid = volume.file_record(parent_number).is_ok_and(|parent| {
                parent.header.is_in_use()
                    && parent.header.is_directory()
                    && parent.header.is_base_record()
                    && parent.reference(parent_number) == parent_ref
            });
            if !valid {
                needs_inference = true;
            }
        }
    }
    let mut candidates: std::collections::HashMap<(u64, Vec<u16>), BTreeSet<u64>> =
        std::collections::HashMap::new();
    let mut scanned = BTreeSet::new();
    if needs_inference {
        let mut reported_dirs: Vec<u64> = report
            .all_findings
            .iter()
            .filter(|finding| INDEX_KINDS.contains(&finding.kind))
            .filter_map(|finding| finding.record)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        scan_parent_dirs(volume, &reported_dirs, &affected_refs, &mut candidates, &mut scanned);
        let mut unresolved = false;
        for &number in &affected {
            let Ok(record) = volume.file_record(number) else {
                continue;
            };
            let link_ref = if record.header.is_base_record() {
                record.reference(number)
            } else {
                record.header.base_record_reference
            };
            for attr in record
                .attrs
                .iter()
                .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME && !attr.header.non_resident)
            {
                let Ok(content) = record.resident(attr) else {
                    continue;
                };
                if content.len() < 8 {
                    continue;
                }
                let parent_ref = u64::from_le_bytes(content[..8].try_into().unwrap());
                let parent_number = parent_ref & crate::check_volume::RECORD_MASK;
                let valid = volume.file_record(parent_number).is_ok_and(|parent| {
                    parent.header.is_in_use()
                        && parent.header.is_directory()
                        && parent.header.is_base_record()
                        && parent.reference(parent_number) == parent_ref
                });
                if valid {
                    continue;
                }
                let Some(units) = file_name_units(content) else {
                    unresolved = true;
                    continue;
                };
                if candidates
                    .get(&(link_ref, units))
                    .is_none_or(|refs| refs.is_empty())
                {
                    unresolved = true;
                }
            }
        }
        if unresolved {
            // Fall back to every live base directory when the reported
            // directories do not prove the parent.
            let mut live_dirs = Vec::new();
            volume.try_visit_slots(|_volume, number, record| {
                let record = match record {
                    Ok(Some(record)) => record,
                    _ => return Ok(()),
                };
                if record.header.is_in_use()
                    && record.header.is_base_record()
                    && record.header.is_directory()
                {
                    live_dirs.push(number);
                }
                Ok(())
            })?;
            live_dirs.sort_unstable();
            scan_parent_dirs(volume, &live_dirs, &affected_refs, &mut candidates, &mut scanned);
        }
        reported_dirs.clear();
    }
    let mut detach_candidates: BTreeSet<u64> = BTreeSet::new();
    for number in affected {
        let record = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "invalid_file_name_parent",
                    Some(number),
                    format!("record unreadable: {error:#}"),
                );
                continue;
            }
        };
        let original = volume.raw_record(number)?;
        let mut decoded = record.bytes.clone();
        let mut changed = false;
        let mut ambiguous = false;
        let link_ref = if record.header.is_base_record() {
            record.reference(number)
        } else {
            record.header.base_record_reference
        };
        for attr in record
            .attrs
            .iter()
            .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME)
        {
            if attr.header.non_resident {
                continue;
            }
            let resident = attr.resident.as_ref().context("resident header missing")?;
            let start = attr.header.record_offset + usize::from(resident.content_offset);
            if start + 8 > decoded.len() {
                continue;
            }
            let parent_ref = u64::from_le_bytes(decoded[start..start + 8].try_into().unwrap());
            let parent_number = parent_ref & crate::check_volume::RECORD_MASK;
            let live_parent = volume.file_record(parent_number).ok().filter(|parent| {
                parent.header.is_in_use()
                    && parent.header.is_directory()
                    && parent.header.is_base_record()
            });
            if let Some(parent) = live_parent {
                let correct = parent.reference(parent_number);
                if correct != parent_ref {
                    decoded[start..start + 8].copy_from_slice(&correct.to_le_bytes());
                    changed = true;
                }
                continue;
            }
            let Some(units) = file_name_units(record.resident(attr)?) else {
                continue;
            };
            match candidates.get(&(link_ref, units)) {
                Some(refs) if refs.len() == 1 => {
                    let correct = *refs.iter().next().unwrap();
                    if correct != parent_ref {
                        decoded[start..start + 8].copy_from_slice(&correct.to_le_bytes());
                        changed = true;
                    }
                }
                Some(refs) if refs.len() > 1 => {
                    ambiguous = true;
                    plan.block(
                        "invalid_file_name_parent",
                        Some(number),
                        format!(
                            "multiple live directories carry the same name ({:?})",
                            refs
                        ),
                    );
                }
                _ => {}
            }
        }
        if !changed {
            if !ambiguous {
                if opts.orphan_policy == "detach" {
                    detach_candidates.insert(number);
                } else {
                    plan.block(
                        "invalid_file_name_parent",
                        Some(number),
                        "no matching live parent directory could be proven",
                    );
                }
            }
            continue;
        }
        protect_record(&mut decoded)?;
        let ranges = volume.record_ranges(number)?;
        for edit in split_ranges(
            &ranges,
            &original,
            &decoded,
            "file-name-parent",
            &format!("update FILE_NAME parent references in MFT record {number}"),
        ) {
            plan.add_edit(edit);
        }
    }
    if !detach_candidates.is_empty() {
        plan_detach_orphans(volume, &detach_candidates, plan)?;
    }
    Ok(())
}

/// Explicit orphan policy `detach`: detach live records whose directory link
/// has no provable live parent (and any directory subtree / extension records
/// only reachable through them), clearing their MFT slots and freeing their
/// clusters. This deletes unreachable files; use `--backup` to make it
/// reversible.
fn plan_detach_orphans(
    volume: &mut Volume,
    candidates: &BTreeSet<u64>,
    plan: &mut Plan,
) -> Result<()> {
    let mut base_refs: BTreeMap<u64, u64> = BTreeMap::new();
    let mut dir_refs: BTreeSet<u64> = BTreeSet::new();
    for &number in candidates {
        let record = match volume.file_record(number) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "invalid_file_name_parent",
                    Some(number),
                    format!("unreadable orphan candidate: {error:#}"),
                );
                continue;
            }
        };
        if !record.header.is_in_use() || !record.header.is_base_record() {
            plan.block(
                "invalid_file_name_parent",
                Some(number),
                "orphan candidate is not a live base record",
            );
            continue;
        }
        if record_has_valid_parent_link(volume, &record) {
            plan.block(
                "invalid_file_name_parent",
                Some(number),
                "record also has a valid parent link; refusing orphan detach",
            );
            continue;
        }
        let reference = record.reference(number);
        base_refs.insert(number, reference);
        if record.header.is_directory() {
            dir_refs.insert(reference);
        }
    }
    if base_refs.is_empty() {
        return Ok(());
    }

    let mut children: std::collections::HashMap<u64, Vec<u64>> =
        std::collections::HashMap::new();
    let mut extensions: std::collections::HashMap<u64, Vec<u64>> =
        std::collections::HashMap::new();
    volume.try_visit_slots(|_volume, number, record| {
        let record = match record {
            Ok(Some(record)) => record,
            _ => return Ok(()),
        };
        if !record.header.is_in_use() {
            return Ok(());
        }
        if !record.header.is_base_record() {
            extensions
                .entry(record.header.base_record_reference)
                .or_default()
                .push(number);
            return Ok(());
        }
        for attr in record.attrs.iter().filter(|attr| {
            attr.header.attr_type == ATTR_FILE_NAME && !attr.header.non_resident
        }) {
            if let Ok(content) = record.resident(attr) {
                if content.len() >= 8 {
                    let parent_ref = u64::from_le_bytes(content[..8].try_into().unwrap());
                    children.entry(parent_ref).or_default().push(number);
                }
            }
        }
        Ok(())
    })?;

    let mut all_detached: BTreeSet<u64> = base_refs.keys().copied().collect();
    let mut detached_base_refs: BTreeSet<u64> = base_refs.values().copied().collect();
    let mut all_dir_refs = dir_refs.clone();
    let mut queue: Vec<u64> = all_dir_refs.iter().copied().collect();
    let mut conflict = false;
    while let Some(dir_ref) = queue.pop() {
        let Some(kids) = children.get(&dir_ref) else {
            continue;
        };
        for &child in kids {
            if all_detached.contains(&child) {
                continue;
            }
            let child_record = match volume.file_record(child) {
                Ok(record) => record,
                Err(error) => {
                    plan.block(
                        "invalid_file_name_parent",
                        Some(child),
                        format!("orphan descendant unreadable: {error:#}"),
                    );
                    conflict = true;
                    continue;
                }
            };
            if !child_record.header.is_in_use() || !child_record.header.is_base_record() {
                continue;
            }
            if record_has_parent_outside(volume, &child_record, &all_dir_refs) {
                plan.block(
                    "invalid_file_name_parent",
                    Some(child),
                    "orphan descendant is also linked from a live directory; refusing orphan detach",
                );
                conflict = true;
                continue;
            }
            all_detached.insert(child);
            detached_base_refs.insert(child_record.reference(child));
            if child_record.header.is_directory() {
                let reference = child_record.reference(child);
                if all_dir_refs.insert(reference) {
                    queue.push(reference);
                }
            }
        }
    }
    if conflict {
        for &number in base_refs.keys() {
            plan.block(
                "invalid_file_name_parent",
                Some(number),
                "orphan detach aborted because a descendant is still referenced",
            );
        }
        return Ok(());
    }
    for base_ref in &detached_base_refs {
        if let Some(exts) = extensions.get(base_ref) {
            for &extension in exts {
                all_detached.insert(extension);
            }
        }
    }

    let clusters = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    for number in &all_detached {
        let record = match volume.file_record(*number) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "invalid_file_name_parent",
                    Some(*number),
                    format!("detached record unreadable: {error:#}"),
                );
                continue;
            }
        };
        if !record.header.is_in_use() {
            continue;
        }
        for attr in record.attrs.iter().filter(|attr| attr.header.non_resident) {
            match crate::fsck::physical_runs(&record, attr, clusters) {
                Ok(runs) => {
                    for run in runs.into_iter().filter(|run| !run.is_sparse) {
                        if run.cluster_count > 0 {
                            plan.free_clusters.push(
                                run.cluster_offset..run.cluster_offset + run.cluster_count,
                            );
                        }
                    }
                }
                Err(error) => {
                    plan.block(
                        "invalid_file_name_parent",
                        Some(*number),
                        format!("detached record has invalid runs: {error:#}"),
                    );
                }
            }
        }
        let original = volume.raw_record(*number)?;
        let mut decoded = record.bytes.clone();
        let flags = u16::from_le_bytes(decoded[0x16..0x18].try_into().unwrap());
        decoded[0x16..0x18].copy_from_slice(&(flags & !1u16).to_le_bytes());
        decoded[0x12..0x14].copy_from_slice(&0u16.to_le_bytes());
        protect_record(&mut decoded)?;
        let ranges = volume.record_ranges(*number)?;
        for edit in split_ranges(
            &ranges,
            &original,
            &decoded,
            "orphan-detach",
            &format!("detach orphaned MFT record {number}"),
        ) {
            plan.add_edit(edit);
        }
        plan.free_mft_slots.push(*number);
    }
    Ok(())
}

fn file_name_parent_refs(volume: &mut Volume, record: &crate::check_volume::Record) -> Vec<(u64, bool)> {
    let mut links = Vec::new();
    for attr in record
        .attrs
        .iter()
        .filter(|attr| attr.header.attr_type == ATTR_FILE_NAME && !attr.header.non_resident)
    {
        let Ok(content) = record.resident(attr) else {
            continue;
        };
        if content.len() < 8 {
            continue;
        }
        let parent_ref = u64::from_le_bytes(content[..8].try_into().unwrap());
        let parent_number = parent_ref & crate::check_volume::RECORD_MASK;
        let valid = volume.file_record(parent_number).is_ok_and(|parent| {
            parent.header.is_in_use()
                && parent.header.is_directory()
                && parent.header.is_base_record()
                && parent.reference(parent_number) == parent_ref
        });
        links.push((parent_ref, valid));
    }
    links
}

fn record_has_valid_parent_link(volume: &mut Volume, record: &crate::check_volume::Record) -> bool {
    file_name_parent_refs(volume, record)
        .into_iter()
        .any(|(_, valid)| valid)
}

fn record_has_parent_outside(
    volume: &mut Volume,
    record: &crate::check_volume::Record,
    detached_dirs: &BTreeSet<u64>,
) -> bool {
    file_name_parent_refs(volume, record)
        .into_iter()
        .any(|(parent_ref, valid)| valid && !detached_dirs.contains(&parent_ref))
}

fn plan_directory_indexes(
    volume: &mut Volume,
    report: &Report,
    opts: &Options,
    plan: &mut Plan,
) -> Result<()> {
    let mut affected: BTreeSet<u64> = BTreeSet::new();
    for finding in &report.all_findings {
        if INDEX_KINDS.contains(&finding.kind) {
            if let Some(record) = finding.record {
                affected.insert(record);
            }
        }
        if finding.kind == "unsupported directory attribute list" {
            if let Some(record) = finding.record {
                plan.block(
                    "unsupported directory attribute list",
                    Some(record),
                    "directory index extents in an attribute list are not rebuilt yet",
                );
            }
        }
    }
    if affected.is_empty() {
        return Ok(());
    }
    log::info!(
        "Planning directory index rebuilds for {} directories",
        affected.len()
    );
    let all_keys = match directory_index::collect_all_keys(volume) {
        Ok(keys) => keys,
        Err(error) => {
            plan.block(
                "directory_key_scan",
                None,
                format!("could not collect live directory keys: {error:#}"),
            );
            return Ok(());
        }
    };
    let mut processed = 0usize;
    let cluster_size = u64::from(volume.boot.cluster_size);
    let shared_index_ranges: Vec<_> = report
        .all_findings
        .iter()
        .filter(|finding| finding.kind == "cross_linked_clusters")
        .filter_map(|finding| parse_cross_link_detail(&finding.detail))
        .map(|link| link.range.start * cluster_size..link.range.end * cluster_size)
        .collect();
    for number in affected {
        if opts.max_records.is_some_and(|limit| processed >= limit) {
            plan.block(
                "max_records",
                Some(number),
                "directory rebuild deferred by --max-records",
            );
            continue;
        }
        processed += 1;
        match directory_index::plan_rebuild_index(volume, number, &all_keys) {
            Ok(mut edits) => {
                edits.retain(|edit| edit.original != edit.replacement);
                if edits.iter().any(|edit| {
                    shared_index_ranges.iter().any(|range| {
                        edit.offset < range.end
                            && range.start < edit.offset + edit.original.len() as u64
                    })
                }) {
                    plan.block(
                        "directory_index_repair_unavailable",
                        Some(number),
                        "index rebuild touches cross-linked clusters; resolve the cross-link first",
                    );
                    continue;
                }
                if edits.is_empty() {
                    plan.notes.push(format!(
                        "directory MFT {number}: index already matches live names; no edit planned"
                    ));
                }
                for edit in edits {
                    plan.add_edit(edit);
                }
            }
            Err(error) => plan.block(
                "directory_index_repair_unavailable",
                Some(number),
                format!("{error:#}"),
            ),
        }
    }
    Ok(())
}

fn plan_mft_allocation(
    volume: &mut Volume,
    report: &Report,
    _opts: &Options,
    plan: &mut Plan,
) -> Result<()> {
    let mut set_bits = Vec::new();
    let mut clear_bits: Vec<u64> = std::mem::take(&mut plan.free_mft_slots);
    for finding in &report.all_findings {
        match finding.kind {
            "mft_record_marked_free" => {
                let Some(number) = finding.record else {
                    continue;
                };
                match volume.file_record(number) {
                    Ok(record) if record.header.is_in_use() => set_bits.push(number),
                    Ok(_) => plan.block(
                        "mft_record_marked_free",
                        Some(number),
                        "record header is not in use; refusing to allocate it",
                    ),
                    Err(error) => plan.block(
                        "mft_record_marked_free",
                        Some(number),
                        format!("unreadable live record: {error:#}"),
                    ),
                }
            }
            "mft_record_marked_allocated" => {
                let Some(number) = finding.record else {
                    continue;
                };
                let raw = match volume.raw_record(number) {
                    Ok(raw) => raw,
                    Err(error) => {
                        plan.block(
                            "mft_record_marked_allocated",
                            Some(number),
                            format!("record unreadable: {error:#}"),
                        );
                        continue;
                    }
                };
                let safe = if raw.iter().all(|&byte| byte == 0) {
                    true
                } else {
                    match volume.file_record(number) {
                        Ok(record) => {
                            !record.header.is_in_use()
                                && record.header.hard_link_count == 0
                                && mft_slot_unreferenced(volume, &record, number).unwrap_or(false)
                        }
                        Err(_) => false,
                    }
                };
                if safe {
                    clear_bits.push(number);
                } else {
                    plan.block(
                        "mft_record_marked_allocated",
                        Some(number),
                        "allocated slot is not a safe zero-filled or unused base record",
                    );
                }
            }
            _ => {}
        }
    }
    set_bits.sort_unstable();
    set_bits.dedup();
    clear_bits.sort_unstable();
    clear_bits.dedup();
    if set_bits.is_empty() && clear_bits.is_empty() {
        return Ok(());
    }
    let mut bitmap = volume.mft_bitmap_bytes()?;
    for number in set_bits {
        let index = (number / 8) as usize;
        ensure!(index < bitmap.len(), "MFT bitmap too short");
        bitmap[index] |= 1 << (number % 8);
    }
    for number in clear_bits {
        let index = (number / 8) as usize;
        ensure!(index < bitmap.len(), "MFT bitmap too short");
        bitmap[index] &= !(1 << (number % 8));
    }
    let edits = volume.plan_mft_bitmap_edits(&bitmap)?;
    for (offset, original, replacement) in edits {
        plan.add_edit(SectorEdit::new(
            offset,
            original,
            replacement,
            "mft-allocation",
            "update MFT allocation bitmap bits",
        ));
    }
    Ok(())
}

fn plan_boot_backup(volume: &mut Volume, report: &Report, plan: &mut Plan) -> Result<()> {
    if !report
        .finding_counts
        .contains_key("backup_boot_sector_mismatch")
    {
        return Ok(());
    }
    let sector = usize::from(volume.boot.bytes_per_sector);
    let offset = volume
        .boot
        .total_sectors
        .checked_mul(u64::from(volume.boot.bytes_per_sector))
        .context("backup boot sector offset overflow")?;
    if offset
        .checked_add(sector as u64)
        .is_none_or(|end| end > volume.size())
    {
        plan.block(
            "backup_boot_sector_mismatch",
            None,
            "backup boot sector lies outside the source",
        );
        return Ok(());
    }
    let mut primary = vec![0; sector];
    let mut backup = vec![0; sector];
    volume.read_raw_at(0, &mut primary)?;
    volume.read_raw_at(offset, &mut backup)?;
    if primary != backup {
        plan.add_edit(SectorEdit::new(
            offset,
            backup,
            primary,
            "boot-backup",
            "copy the primary boot sector to the backup boot sector",
        ));
    }
    Ok(())
}

fn plan_dirty_flag(volume: &mut Volume, report: &Report, plan: &mut Plan) -> Result<()> {
    if report.dirty != Some(true) {
        return Ok(());
    }
    let record = volume.file_record(3)?;
    let info = record
        .named(VOLUME_INFORMATION, "")?
        .context("$VOLUME_INFORMATION missing")?;
    let resident = info.resident.as_ref().context("nonresident volume info")?;
    let old_flags = u16::from_le_bytes(
        record.resident(info)?[10..12]
            .try_into()
            .context("short volume flags")?,
    );
    // The dirty bit is bit 0; 0x0200 is the chkdsk-modified flag observed with it.
    let new_flags = old_flags & !0x0201;
    ensure!(
        new_flags != old_flags,
        "dirty volume has no recognized dirty flag bits ({old_flags:#06x})"
    );
    let start = info.header.record_offset + usize::from(resident.content_offset);
    let original_record = volume.raw_record(3)?;
    let mut decoded = record.bytes.clone();
    decoded[start + 10..start + 12].copy_from_slice(&new_flags.to_le_bytes());
    protect_record(&mut decoded)?;
    let ranges = volume.record_ranges(3)?;
    for edit in split_ranges(
        &ranges,
        &original_record,
        &decoded,
        "volume-flags",
        &format!("clear dirty/chkdsk flags {old_flags:#06x} -> {new_flags:#06x}"),
    ) {
        plan.add_edit(edit);
    }
    Ok(())
}

fn plan_cluster_bitmap(
    volume: &mut Volume,
    report: &Report,
    claims: &[std::ops::Range<u64>],
    extra_claims: &[std::ops::Range<u64>],
    opts: &Options,
    plan: &mut Plan,
) -> Result<()> {
    let has_missing = report
        .finding_counts
        .contains_key("claimed_clusters_marked_free");
    let has_unclaimed = report
        .finding_counts
        .contains_key("unclaimed_allocated_clusters");
    if !has_missing && !has_unclaimed && extra_claims.is_empty() && plan.free_clusters.is_empty() {
        return Ok(());
    }
    for &blocker in CLUSTER_OWNERSHIP_BLOCKERS {
        if report.finding_counts.contains_key(blocker) {
            plan.block(
                "cluster_bitmap_repair_unavailable",
                Some(6),
                format!("cannot safely prove cluster ownership while {blocker} remains"),
            );
            return Ok(());
        }
    }
    let mut clear = Vec::new();
    if has_unclaimed {
        if opts.release_unclaimed {
            for finding in &report.all_findings {
                if finding.kind == "unclaimed_allocated_clusters" {
                    if let Some(range) = parse_cluster_range(&finding.detail) {
                        clear.push(range);
                    } else {
                        plan.block(
                            "unclaimed_allocated_clusters",
                            None,
                            format!("unrecognized cluster range: {}", finding.detail),
                        );
                    }
                }
            }
        } else {
            plan.block(
                "unclaimed_allocated_clusters",
                None,
                format!(
                    "{} allocated cluster(s) have no metadata owner; pass --release-unclaimed to clear them",
                    report.finding_counts["unclaimed_allocated_clusters"]
                ),
            );
        }
    }
    clear.extend(std::mem::take(&mut plan.free_clusters));
    let mut all_claims: Vec<std::ops::Range<u64>> = Vec::new();
    if has_missing {
        all_claims.extend(claims.iter().cloned());
    }
    all_claims.extend(extra_claims.iter().cloned());
    all_claims.sort_unstable_by_key(|range| range.start);
    let (changed, edits) = allocation_repair::plan_bitmap_update(volume, &all_claims, &clear)?;
    if changed == 0 {
        return Ok(());
    }
    let detail = if has_missing && !clear.is_empty() {
        format!(
            "mark proven allocations and clear {} unclaimed cluster(s)",
            clear.len()
        )
    } else if !clear.is_empty() {
        format!("clear {} unclaimed cluster range(s)", clear.len())
    } else {
        format!("mark {changed} verified cluster(s) allocated")
    };
    for (offset, original, replacement) in edits {
        plan.add_edit(SectorEdit::new(
            offset,
            original,
            replacement,
            "cluster-bitmap",
            detail.clone(),
        ));
    }
    Ok(())
}

fn parse_cluster_range(detail: &str) -> Option<std::ops::Range<u64>> {
    let rest = detail.strip_prefix("clusters ")?;
    let range = rest.split_once(' ').map(|(range, _)| range).unwrap_or(rest);
    let (start, end) = range.split_once("..")?;
    Some(start.parse().ok()?..end.parse().ok()?)
}

struct PendingExtent {
    owner: u64,
    attr_id: u16,
    attr_offset: usize,
    attr_len: usize,
    runs: Vec<DataRun>,
    overlaps: Vec<std::ops::Range<u64>>,
    failed: bool,
}

fn resolved_attr_extents(
    volume: &mut Volume,
    base_number: u64,
    base: &crate::check_volume::Record,
    attr_id: u16,
) -> Result<Vec<(u64, crate::parser::attributes::Attribute)>> {
    use crate::parser::attributes::Attribute;
    let mut extents: Vec<(u64, Attribute)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut add = |owner: u64, attr: Attribute| {
        if seen.insert((owner, attr.header.record_offset)) {
            extents.push((owner, attr));
        }
    };
    for attr in base
        .attrs
        .iter()
        .filter(|attr| attr.header.attribute_id == attr_id && attr.header.non_resident)
    {
        add(base_number, attr.clone());
    }
    if let Some(list_attr) = base.named(ATTR_ATTRIBUTE_LIST, "")? {
        let bytes = volume.attribute_bytes(base, list_attr, 16 * 1024 * 1024)?;
        for entry in parse_attribute_list_strict(&bytes)? {
            if entry.attribute_id != attr_id || entry.attr_type == ATTR_ATTRIBUTE_LIST {
                continue;
            }
            let target_number = entry.mft_record_number;
            let record = if target_number == base_number {
                volume.file_record(base_number)?
            } else {
                let target = volume
                    .file_record(target_number)
                    .with_context(|| format!("read attribute-list target MFT {target_number}"))?;
                ensure!(
                    target.header.is_in_use()
                        && target.reference(target_number) == entry.mft_reference,
                    "attribute-list target MFT {target_number} reference mismatch"
                );
                ensure!(
                    target.header.base_record_reference == base.reference(base_number),
                    "attribute-list target MFT {target_number} has wrong base reference"
                );
                target
            };
            let matches: Vec<Attribute> = record
                .attrs
                .iter()
                .filter(|attr| {
                    attr.header.attr_type == entry.attr_type
                        && attr.header.attribute_id == attr_id
                        && usize::from(attr.header.name_length) == usize::from(entry.name_length)
                        && attr
                            .non_resident
                            .as_ref()
                            .map(|extent| extent.start_vcn)
                            == Some(entry.start_vcn)
                })
                .cloned()
                .collect();
            if matches.len() == 1 {
                add(target_number, matches.into_iter().next().unwrap());
            }
        }
    }
    Ok(extents)
}

fn plan_cross_links(
    volume: &mut Volume,
    report: &Report,
    opts: &Options,
    claims: &[std::ops::Range<u64>],
    plan: &mut Plan,
) -> Result<Vec<std::ops::Range<u64>>> {
    let count = *report
        .finding_counts
        .get("cross_linked_clusters")
        .unwrap_or(&0);
    if count == 0 {
        return Ok(Vec::new());
    }
    if opts.cross_link_policy == "report" {
        plan.block(
            "cross_linked_clusters",
            None,
            format!("{count} cross-linked cluster finding(s); use an explicit cross-link policy"),
        );
        return Ok(Vec::new());
    }
    let quarantine = opts.cross_link_policy == "quarantine-copy";
    if quarantine {
        if let Some(&blocker) = CLUSTER_OWNERSHIP_BLOCKERS
            .iter()
            .find(|&&kind| report.finding_counts.contains_key(kind))
        {
            plan.block(
                "cross_linked_clusters",
                None,
                format!("cannot reserve quarantine clusters while {blocker} remains"),
            );
            return Ok(Vec::new());
        }
    }
    let mut ranges_by_claim = BTreeMap::new();
    let mut isolated_link = None;
    for finding in &report.all_findings {
        if finding.kind != "cross_linked_clusters" {
            continue;
        }
        let Some(link) = parse_cross_link_detail(&finding.detail) else {
            plan.block(
                "cross_linked_clusters",
                finding.record,
                format!("unrecognized cross-link detail: {}", finding.detail),
            );
            continue;
        };
        ranges_by_claim
            .entry(link.later)
            .or_insert_with(Vec::new)
            .push(link.range.clone());
        if count == 1 && link.earlier.0 != link.later.0 {
            isolated_link = Some(link);
        }
    }
    let mut trial = Plan::default();
    let mut extra_claims =
        plan_cross_link_claims(volume, claims, quarantine, ranges_by_claim, &mut trial)?;
    if let Some(link) =
        isolated_link.filter(|_| quarantine && trial.edits.is_empty() && !trial.blocked.is_empty())
    {
        let (owner, attr_id) = link.earlier;
        // An isolated directory index claim can be relocated without changing the
        // contents of the other claimant or creating holes in either stream.
        if volume.file_record(owner).is_ok_and(|record| {
            record.attrs.iter().any(|attr| {
                attr.header.attribute_id == attr_id
                    && attr.header.attr_type == directory_index::INDEX_ALLOCATION
                    && attr.header.non_resident
                    && attr.header.flags == 0
            })
        }) {
            let mut alternative = Plan::default();
            let relocated = plan_cross_link_claims(
                volume,
                claims,
                true,
                BTreeMap::from([(link.earlier, vec![link.range])]),
                &mut alternative,
            )?;
            if alternative.blocked.is_empty()
                && !relocated.is_empty()
                && alternative.edits.iter().all(|edit| {
                    plan.edits.iter().all(|existing| {
                        edit.offset + edit.original.len() as u64 <= existing.offset
                            || existing.offset + existing.original.len() as u64 <= edit.offset
                    })
                })
            {
                trial = alternative;
                extra_claims = relocated;
                plan.notes.push(format!(
                    "relocate the index allocation in MFT {owner} to resolve the cross-link"
                ));
            }
        }
    }
    plan.blocked.extend(trial.blocked);
    for edit in trial.edits {
        plan.add_edit(edit);
    }
    Ok(extra_claims)
}

fn plan_cross_link_claims(
    volume: &mut Volume,
    claims: &[std::ops::Range<u64>],
    quarantine: bool,
    ranges_by_claim: BTreeMap<(u64, u16), Vec<std::ops::Range<u64>>>,
    plan: &mut Plan,
) -> Result<Vec<std::ops::Range<u64>>> {
    // keep-first: the earlier claim keeps the clusters; the later claim's
    // overlapping ranges become sparse holes.
    // quarantine-copy: move the later claim's overlapping data to newly
    // allocated free clusters and mark those clusters in $Bitmap.
    let mut bitmap = if quarantine {
        let record = volume.file_record(6)?;
        let attr = record
            .named(ATTR_DATA, "")?
            .context("$Bitmap DATA missing")?;
        Some(volume.attribute_bytes(&record, attr, u64::MAX)?)
    } else {
        None
    };
    let cluster_count = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    let cluster_size = u64::from(volume.boot.cluster_size);
    let mut extra_claims: Vec<std::ops::Range<u64>> = Vec::new();

    let mut pending: Vec<PendingExtent> = Vec::new();
    let mut pending_index: BTreeMap<(u64, usize), usize> = BTreeMap::new();
    for ((claim_record, attr_id), ranges) in ranges_by_claim {
        let record = match volume.file_record(claim_record) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "cross_linked_clusters",
                    Some(claim_record),
                    format!("claiming record unreadable: {error:#}"),
                );
                continue;
            }
        };
        let extents = match resolved_attr_extents(volume, claim_record, &record, attr_id) {
            Ok(extents) => extents,
            Err(error) => {
                plan.block(
                    "cross_linked_clusters",
                    Some(claim_record),
                    format!("attribute ID {attr_id}: {error:#}"),
                );
                continue;
            }
        };
        if extents.is_empty() {
            plan.block(
                "cross_linked_clusters",
                Some(claim_record),
                format!("attribute ID {attr_id} is missing or ambiguous"),
            );
            continue;
        }
        let mut matched = false;
        for (owner, attr) in extents {
            let owner_record = match volume.file_record(owner) {
                Ok(record) => record,
                Err(error) => {
                    plan.block(
                        "cross_linked_clusters",
                        Some(owner),
                        format!("claiming record unreadable: {error:#}"),
                    );
                    continue;
                }
            };
            let Some(run_bytes) = attr.data_run_bytes(&owner_record.bytes) else {
                plan.block(
                    "cross_linked_clusters",
                    Some(owner),
                    format!("attribute ID {attr_id} has no run list"),
                );
                continue;
            };
            let runs = match decode_data_runs_strict(run_bytes) {
                Ok(runs) => runs,
                Err(error) => {
                    plan.block(
                        "cross_linked_clusters",
                        Some(owner),
                        format!("attribute ID {attr_id} run list invalid: {error:#}"),
                    );
                    continue;
                }
            };
            let mut overlaps = Vec::new();
            for run in &runs {
                if run.is_sparse {
                    continue;
                }
                let run_end = run.cluster_offset + run.cluster_count;
                for range in &ranges {
                    let start = range.start.max(run.cluster_offset);
                    let end = range.end.min(run_end);
                    if start < end {
                        overlaps.push(start..end);
                    }
                }
            }
            if overlaps.is_empty() {
                continue;
            }
            matched = true;
            overlaps.sort_unstable_by_key(|range| range.start);
            overlaps.dedup();
            let key = (owner, attr.header.record_offset);
            if let Some(&index) = pending_index.get(&key) {
                pending[index].overlaps.extend(overlaps);
                pending[index].overlaps.sort_unstable_by_key(|range| range.start);
                pending[index].overlaps.dedup();
            } else {
                pending_index.insert(key, pending.len());
                pending.push(PendingExtent {
                    owner,
                    attr_id: attr.header.attribute_id,
                    attr_offset: attr.header.record_offset,
                    attr_len: attr.header.length as usize,
                    runs,
                    overlaps,
                    failed: false,
                });
            }
        }
        if !matched {
            plan.block(
                "cross_linked_clusters",
                Some(claim_record),
                format!("attribute ID {attr_id} does not cover the cross-linked clusters"),
            );
        }
    }

    let mut replacements: BTreeMap<(usize, u64, u64), u64> = BTreeMap::new();
    // Copies and their bitmap claims are only kept for extents whose run list is
    // actually rewritten; a blocked or failed extent must not orphan allocated
    // quarantine clusters in $Bitmap.
    let mut copies: Vec<Vec<(SectorEdit, std::ops::Range<u64>)>> = vec![Vec::new(); pending.len()];
    if quarantine {
        let bitmap = bitmap.as_mut().unwrap();
        // Mark all existing claims in the working bitmap so free-cluster search
        // cannot hand out a cluster that the volume bitmap has not marked yet.
        for claim in claims {
            let start = usize::try_from(claim.start).context("cluster claim overflow")?;
            let end = usize::try_from(claim.end).context("cluster claim overflow")?;
            if start < end && end <= cluster_count as usize {
                crate::fsck::set_bits(bitmap, start, end);
            }
        }
        for (index, extent) in pending.iter_mut().enumerate() {
            for range in &extent.overlaps {
                let needed = range.end - range.start;
                let Some(start_cluster) = find_free_cluster_run_near(
                    bitmap,
                    cluster_count,
                    needed,
                    range.start,
                ) else {
                    extent.failed = true;
                    plan.block(
                        "cross_linked_clusters",
                        Some(extent.owner),
                        format!(
                            "quarantine-copy could not find {needed} contiguous free cluster(s) for attribute {}",
                            extent.attr_id
                        ),
                    );
                    break;
                };
                for cluster in start_cluster..start_cluster + needed {
                    bitmap[(cluster / 8) as usize] |= 1 << (cluster % 8);
                }
                let mut old_bytes = vec![0; (needed * cluster_size) as usize];
                volume.read_at(range.start * cluster_size, &mut old_bytes)?;
                let mut new_original = vec![0; old_bytes.len()];
                volume.read_at(start_cluster * cluster_size, &mut new_original)?;
                copies[index].push((
                    SectorEdit::new(
                        start_cluster * cluster_size,
                        new_original,
                        old_bytes,
                        "cross-link-copy",
                        format!(
                            "copy MFT {} attribute {} cluster range to quarantine clusters",
                            extent.owner, extent.attr_id
                        ),
                    ),
                    start_cluster..start_cluster + needed,
                ));
                replacements.insert((index, range.start, range.end), start_cluster);
            }
        }
    }
    let mut failed_indices: BTreeSet<usize> = BTreeSet::new();
    for (index, extent) in pending.iter().enumerate() {
        if extent.failed {
            failed_indices.insert(index);
        }
    }

    let mut by_owner: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, extent) in pending.iter().enumerate() {
        by_owner.entry(extent.owner).or_default().push(index);
    }
    for (owner, mut indices) in by_owner {
        let record = match volume.file_record(owner) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "cross_linked_clusters",
                    Some(owner),
                    format!("claiming record unreadable: {error:#}"),
                );
                failed_indices.extend(indices);
                continue;
            }
        };
        let original = volume.raw_record(owner)?;
        let mut decoded = record.bytes.clone();
        let mut owner_changed = false;
        indices.sort_unstable_by_key(|&index| std::cmp::Reverse(pending[index].attr_offset));
        for index in indices {
            let extent = &pending[index];
            if extent.failed {
                continue;
            }
            let Some(attr) = record
                .attrs
                .iter()
                .find(|attr| attr.header.record_offset == extent.attr_offset)
            else {
                plan.block(
                    "cross_linked_clusters",
                    Some(owner),
                    format!("attribute ID {} changed while planning", extent.attr_id),
                );
                failed_indices.insert(index);
                continue;
            };
            let Some(desc) = attr.non_resident.as_ref() else {
                plan.block(
                    "cross_linked_clusters",
                    Some(owner),
                    format!("attribute ID {} is resident", extent.attr_id),
                );
                failed_indices.insert(index);
                continue;
            };
            let run_start = attr.header.record_offset + usize::from(desc.data_runs_offset);
            let mut new_runs = Vec::new();
            for run in &extent.runs {
                if run.is_sparse {
                    push_run(&mut new_runs, run.clone());
                    continue;
                }
                let mut cursor = run.cluster_offset;
                let run_end = run.cluster_offset + run.cluster_count;
                for overlap in &extent.overlaps {
                    if overlap.end <= cursor || overlap.start >= run_end {
                        continue;
                    }
                    let start = overlap.start.max(cursor);
                    let end = overlap.end.min(run_end);
                    if cursor < start {
                        push_run(
                            &mut new_runs,
                            DataRun {
                                cluster_offset: cursor,
                                cluster_count: start - cursor,
                                is_sparse: false,
                            },
                        );
                    }
                    let replacement = if quarantine {
                        replacements
                            .get(&(index, overlap.start, overlap.end))
                            .copied()
                    } else {
                        None
                    };
                    match replacement {
                        Some(start_cluster) => push_run(
                            &mut new_runs,
                            DataRun {
                                cluster_offset: start_cluster + (start - overlap.start),
                                cluster_count: end - start,
                                is_sparse: false,
                            },
                        ),
                        None => push_run(
                            &mut new_runs,
                            DataRun {
                                cluster_offset: 0,
                                cluster_count: end - start,
                                is_sparse: true,
                            },
                        ),
                    }
                    cursor = end;
                }
                if cursor < run_end {
                    push_run(
                        &mut new_runs,
                        DataRun {
                            cluster_offset: cursor,
                            cluster_count: run_end - cursor,
                            is_sparse: false,
                        },
                    );
                }
            }
            let encoded = encode_data_runs(&new_runs);
            let mut capacity = extent.attr_len - usize::from(desc.data_runs_offset);
            if encoded.len() > capacity {
                // Grow the attribute into the record's free tail, shifting any
                // following attributes right.
                let needed_len =
                    (usize::from(desc.data_runs_offset) + encoded.len()).next_multiple_of(8);
                if needed_len > extent.attr_len {
                    let delta = needed_len - extent.attr_len;
                    if grow_attribute_in_record(
                        &mut decoded,
                        extent.attr_offset,
                        delta,
                        false,
                    )
                    .is_ok()
                    {
                        capacity = needed_len - usize::from(desc.data_runs_offset);
                    }
                }
            }
            if encoded.len() > capacity {
                plan.block(
                    "cross_linked_clusters",
                    Some(owner),
                    format!(
                        "attribute ID {} run list does not fit after sparsifying overlaps (need {} bytes, capacity {capacity})",
                        extent.attr_id,
                        encoded.len()
                    ),
                );
                failed_indices.insert(index);
                continue;
            }
            decoded[run_start..run_start + capacity].fill(0);
            decoded[run_start..run_start + encoded.len()].copy_from_slice(&encoded);
            owner_changed = true;
        }
        if !owner_changed {
            continue;
        }
        protect_record(&mut decoded)?;
        let ranges = volume.record_ranges(owner)?;
        for edit in split_ranges(
            &ranges,
            &original,
            &decoded,
            "cross-link",
            &format!("rewrite cross-linked runs in MFT {owner}"),
        ) {
            plan.add_edit(edit);
        }
    }
    for (index, entries) in copies.into_iter().enumerate() {
        if failed_indices.contains(&index) {
            continue;
        }
        for (edit, claim) in entries {
            plan.add_edit(edit);
            extra_claims.push(claim);
        }
    }
    Ok(extra_claims)
}

fn scan_free_cluster_run(
    bitmap: &[u8],
    from: u64,
    to: u64,
    needed: u64,
) -> Option<u64> {
    let mut cluster = from;
    while cluster < to {
        let byte_index = (cluster / 8) as usize;
        let Some(&byte) = bitmap.get(byte_index) else {
            break;
        };
        let bit_offset = (cluster % 8) as u32;
        let available = (!byte) & (0xffu8 << bit_offset);
        if available == 0 {
            cluster = ((byte_index as u64) + 1) * 8;
            continue;
        }
        let next = (byte_index as u64) * 8 + u64::from(available.trailing_zeros());
        let start = next;
        let mut end = start;
        while end < to && end - start < needed {
            let b = bitmap
                .get((end / 8) as usize)
                .copied()
                .unwrap_or(0xff);
            if b & (1 << (end % 8)) != 0 {
                break;
            }
            end += 1;
        }
        if end - start == needed {
            return Some(start);
        }
        cluster = end.max(start + 1);
    }
    None
}

fn find_free_cluster_run(
    bitmap: &[u8],
    cluster_count: u64,
    needed: u64,
    cursor: &mut u64,
) -> Option<u64> {
    if needed == 0 || needed > cluster_count {
        return None;
    }
    if let Some(found) = scan_free_cluster_run(bitmap, *cursor, cluster_count, needed) {
        *cursor = found + needed;
        return Some(found);
    }
    if *cursor != 0 {
        if let Some(found) = scan_free_cluster_run(bitmap, 0, *cursor, needed) {
            *cursor = found + needed;
            return Some(found);
        }
    }
    None
}

/// Find a free cluster run close to `preferred` so a rewritten run list keeps
/// its relative offsets small enough to fit the attribute record.
fn find_free_cluster_run_near(
    bitmap: &[u8],
    cluster_count: u64,
    needed: u64,
    preferred: u64,
) -> Option<u64> {
    if needed == 0 || needed > cluster_count {
        return None;
    }
    let preferred = preferred.min(cluster_count.saturating_sub(1));
    let window = 4_000_000u64.min(cluster_count);
    let lo = preferred.saturating_sub(window);
    let hi = (preferred + window).min(cluster_count);
    let before = scan_free_cluster_run(bitmap, lo, preferred, needed);
    let after = scan_free_cluster_run(bitmap, preferred, hi, needed);
    match (before, after) {
        (Some(a), Some(b)) => Some(if preferred - a <= b - preferred { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => scan_free_cluster_run(bitmap, 0, lo, needed)
            .or_else(|| scan_free_cluster_run(bitmap, hi, cluster_count, needed)),
    }
}

fn push_run(runs: &mut Vec<DataRun>, run: DataRun) {
    if let Some(last) = runs.last_mut() {
        if last.is_sparse && run.is_sparse {
            last.cluster_count += run.cluster_count;
            return;
        }
        if !last.is_sparse
            && !run.is_sparse
            && last.cluster_offset + last.cluster_count == run.cluster_offset
        {
            last.cluster_count += run.cluster_count;
            return;
        }
    }
    runs.push(run);
}

struct CrossLink {
    range: std::ops::Range<u64>,
    earlier: (u64, u16),
    later: (u64, u16),
}

fn parse_cross_link_detail(detail: &str) -> Option<CrossLink> {
    let rest = detail.strip_prefix("clusters ")?;
    let (range, rest) = rest.split_once(" claimed by MFT ")?;
    let (start, end) = range.split_once("..")?;
    let start: u64 = start.parse().ok()?;
    let end: u64 = end.parse().ok()?;
    let (previous_record, rest) = rest.split_once(" attribute ")?;
    let (previous_attr, rest) = rest.split_once(" and MFT ")?;
    let (claim_record, rest) = rest.split_once(" attribute ")?;
    let claim_attr = rest.trim().parse().ok()?;
    let claim_record = claim_record.parse().ok()?;
    Some(CrossLink {
        range: start..end,
        earlier: (previous_record.parse().ok()?, previous_attr.parse().ok()?),
        later: (claim_record, claim_attr),
    })
}

fn plan_unhandled(report: &Report, opts: &Options, plan: &mut Plan) {
    let handled = [
        "directory_index_unavailable",
        "unordered_index_entry",
        "backup_boot_sector_mismatch",
        "missing index entry",
        "duplicate index entry",
        "invalid index reference",
        "stale reference",
        "index target has no matching name",
        "index target marked unused",
        "MFT allocation mismatch",
        "index target sequence mismatch",
        "unreadable index target",
        "unreadable index target names",
        "unverified free index target",
        "incomplete backlink scan",
        "unsupported directory attribute list",
        "mft_record_marked_free",
        "mft_record_marked_allocated",
        "volume_dirty",
        "claimed_clusters_marked_free",
        "mft_mirror_mismatch",
        "invalid_extension_base",
        "invalid_file_name",
        "invalid_file_name_parent",
        "cross_linked_clusters",
        "unclaimed_allocated_clusters",
    ];
    let _ = opts;
    for (kind, count) in &report.finding_counts {
        if handled.contains(kind) {
            continue;
        }
        plan.block(
            *kind,
            None,
            format!("{count} occurrence(s) have no automatic repair"),
        );
    }
}

fn validate_edits(edits: &mut Vec<SectorEdit>) -> Result<()> {
    edits.sort_by_key(|edit| edit.offset);
    let mut previous_end = 0u64;
    let mut dedup: Vec<SectorEdit> = Vec::new();
    for edit in edits.drain(..) {
        ensure!(
            edit.original.len() == edit.replacement.len() && !edit.replacement.is_empty(),
            "invalid planned edit length"
        );
        let end = edit
            .offset
            .checked_add(edit.replacement.len() as u64)
            .context("edit offset overflow")?;
        if let Some(prev) = dedup.last() {
            let prev_end = prev.offset + prev.replacement.len() as u64;
            if edit.offset < prev_end {
                // Allow identical overlapping ranges only.
                ensure!(
                    prev.offset == edit.offset
                        && prev.original == edit.original
                        && prev.replacement == edit.replacement,
                    "overlapping repair edits at {:#x} and {:#x}",
                    prev.offset,
                    edit.offset
                );
                continue;
            }
        }
        ensure!(
            edit.offset >= previous_end || dedup.is_empty(),
            "unordered edits"
        );
        previous_end = end;
        dedup.push(edit);
    }
    *edits = dedup;
    Ok(())
}

fn print_plan(source: &Path, report: &Report, plan: &Plan, opts: &Options) -> Result<()> {
    if opts.json {
        let mut phases = serde_json::Map::new();
        for (name, summary) in &plan.phases {
            phases.insert(
                name.clone(),
                json!({
                    "edits": summary.edits,
                    "bytes": summary.bytes,
                    "detail": summary.detail,
                }),
            );
        }
        let out = json!({
            "source": source.display().to_string(),
            "dry_run": !opts.execute,
            "planned_edits": plan.edits.len(),
            "planned_bytes": plan.edits.iter().map(|e| e.replacement.len()).sum::<usize>(),
            "phases": phases,
            "blocked": plan.blocked,
            "notes": plan.notes,
            "preflight": {
                "volume_serial": format!("{:016x}", report.volume_serial),
                "dirty": report.dirty,
                "volume_flags": report.volume_flags,
                "logfile": report.logfile.state_str(),
                "finding_counts": report.finding_counts,
                "allocation_comparison_complete": report.allocation_comparison_complete,
            }
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!("NTFS repair plan for {}", source.display());
    println!(
        "  serial {:016x}, dirty={:?} flags={:?}, $LogFile={}",
        report.volume_serial,
        report.dirty,
        report.volume_flags,
        report.logfile.state_str()
    );
    if let Some(error) = report.logfile.state_detail() {
        println!("  logfile: {error}");
    }
    for (name, summary) in &plan.phases {
        println!(
            "  phase {name}: {} edit(s), {} byte(s) — {}",
            summary.edits, summary.bytes, summary.detail
        );
    }
    println!("  total planned edits: {}", plan.edits.len());
    if plan.blocked.is_empty() {
        println!("  blocked findings: none");
    } else {
        println!("  blocked findings: {}", plan.blocked.len());
        for blocked in &plan.blocked {
            if let Some(record) = blocked.record {
                println!("    {} (MFT {}): {}", blocked.kind, record, blocked.detail);
            } else {
                println!("    {}: {}", blocked.kind, blocked.detail);
            }
        }
    }
    if !plan.notes.is_empty() {
        for note in &plan.notes {
            println!("  note: {note}");
        }
    }
    if opts.execute {
        println!("  mode: execute");
    } else {
        println!("  mode: dry-run (no writes)");
    }
    Ok(())
}

fn report_result(source: &Path, after: &Report, plan: &Plan, opts: &Options) -> Result<()> {
    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "source": source.display().to_string(),
                "clean": !after.has_findings(),
                "remaining_finding_counts": after.finding_counts,
                "remaining_examples": after.findings,
                "applied_edits": plan.edits.len(),
                "blocked": plan.blocked,
            }))?
        );
    } else if after.has_findings() {
        println!("Repair finished with remaining findings:");
        after.print(false)?;
    } else {
        println!("Repair verified clean for {}", source.display());
    }
    Ok(())
}

fn execute_image_copy(source: &Path, output: &Path, plan: &Plan, opts: &Options) -> Result<()> {
    if let Some(backup) = &opts.backup {
        let volume = Volume::open(open_source(source)?, false)?;
        save_backup(
            backup,
            &BackupFile {
                version: BACKUP_VERSION,
                serial: volume.boot.volume_serial,
                bytes: volume.size(),
                edits: plan.edits.clone(),
            },
        )?;
    }
    let (temporary, mut copy) = image_repair::stage(source, output)?;
    for edit in &plan.edits {
        copy.seek(SeekFrom::Start(edit.offset))?;
        let mut current = vec![0; edit.original.len()];
        copy.read_exact(&mut current)?;
        ensure!(
            current == edit.original,
            "source image changed at offset {:#x} during repair",
            edit.offset
        );
        copy.seek(SeekFrom::Start(edit.offset))?;
        copy.write_all(&edit.replacement)?;
    }
    copy.sync_all()?;
    // Verify before publishing; stage a reopen of the temporary copy.
    let mut verified = Volume::open(copy.try_clone()?, false)?;
    let (after_check, _) = fsck::inspect_with(&mut verified, opts.check_backup_boot)?;
    if after_check.has_findings() {
        print_plan(source, &after_check, plan, opts)?;
        after_check.print(false)?;
        bail!("repaired image still has findings; refusing to publish");
    }
    image_repair::publish(&temporary, output)?;
    Ok(())
}

fn execute_in_place(
    source: &Path,
    plan: &Plan,
    opts: &Options,
    held_claim: Option<HeldClaim>,
) -> Result<()> {
    let mut target = WriteTarget::open_with_claim(source, held_claim)?;
    let volume = Volume::open(target.file.try_clone()?, false)?;
    let file_len = volume.size();
    if let Some(backup) = &opts.backup {
        save_backup(
            backup,
            &BackupFile {
                version: BACKUP_VERSION,
                serial: volume.boot.volume_serial,
                bytes: file_len,
                edits: plan.edits.clone(),
            },
        )?;
    }
    // Verify every planned edit against the target before writing anything, so
    // a stale plan (for example from a read cache over a modified volume) fails
    // without leaving a partially applied repair. Raw devices reject sub-block
    // reads and writes, so unaligned edits use aligned read-modify-write.
    let block = volume.device_block().max(1);
    verify_target_edits(&mut target.file, &plan.edits, file_len, block)?;
    write_target_edits(&mut target.file, &plan.edits, block)?;
    #[cfg(target_os = "macos")]
    if target.claim.is_some() {
        crate::macos_disk::sync_device(&target.file)?;
    } else {
        target.file.sync_all()?;
    }
    #[cfg(not(target_os = "macos"))]
    target.file.sync_all()?;
    if let Some(path) = &opts.cache {
        let edits: Vec<(u64, u64)> = plan
            .edits
            .iter()
            .map(|edit| (edit.offset, edit.replacement.len() as u64))
            .collect();
        crate::read_cache::update_after_edits(path, &mut target.file, &edits)?;
    }
    Ok(())
}

fn aligned_bounds(offset: u64, len: usize, block: u64) -> (u64, usize) {
    let start = offset / block * block;
    let end = (offset + len as u64).div_ceil(block) * block;
    (start, (end - start) as usize)
}

fn read_aligned(file: &mut File, offset: u64, len: usize, block: u64) -> Result<(u64, Vec<u8>)> {
    let (start, total) = aligned_bounds(offset, len, block);
    file.seek(SeekFrom::Start(start))
        .with_context(|| format!("seek target for {offset:#x} during repair"))?;
    let mut buffer = vec![0; total];
    file.read_exact(&mut buffer)
        .with_context(|| format!("read target at {offset:#x} during repair"))?;
    Ok((start, buffer))
}

fn verify_target_edits(
    file: &mut File,
    edits: &[SectorEdit],
    file_len: u64,
    block: u64,
) -> Result<()> {
    for edit in edits {
        ensure!(
            edit.offset + edit.replacement.len() as u64 <= file_len,
            "edit outside target"
        );
        let (start, current) = read_aligned(file, edit.offset, edit.original.len(), block)?;
        let offset = (edit.offset - start) as usize;
        ensure!(
            current[offset..offset + edit.original.len()] == edit.original[..],
            "target changed at offset {:#x} during repair",
            edit.offset
        );
    }
    Ok(())
}

fn write_target_edits(file: &mut File, edits: &[SectorEdit], block: u64) -> Result<()> {
    for edit in edits {
        let len = edit.replacement.len();
        let aligned = edit.offset.is_multiple_of(block) && (len as u64).is_multiple_of(block);
        if aligned {
            file.seek(SeekFrom::Start(edit.offset))
                .with_context(|| format!("seek target for write at {:#x}", edit.offset))?;
            file.write_all(&edit.replacement)
                .with_context(|| format!("write target at {:#x} during repair", edit.offset))?;
        } else {
            let (start, mut buffer) = read_aligned(file, edit.offset, len, block)?;
            let offset = (edit.offset - start) as usize;
            buffer[offset..offset + len].copy_from_slice(&edit.replacement);
            file.seek(SeekFrom::Start(start))
                .with_context(|| format!("seek target for write at {start:#x}"))?;
            file.write_all(&buffer)
                .with_context(|| format!("write target at {start:#x} during repair"))?;
        }
    }
    Ok(())
}

fn save_backup(path: &Path, backup: &BackupFile) -> Result<()> {
    ensure!(
        !path.try_exists()?,
        "backup already exists: {}",
        path.display()
    );
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).context("create repair backup")?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer(&mut writer, backup).context("write repair backup")?;
    let file = writer.into_inner().context("flush repair backup")?;
    file.sync_all().context("sync repair backup")?;
    #[cfg(target_os = "macos")]
    crate::macos_disk::sync_backup(&file)?;
    Ok(())
}

pub(crate) fn restore_backup(
    source: &Path,
    backup_path: &Path,
    cache: Option<&Path>,
) -> Result<()> {
    let backup = BufReader::new(File::open(backup_path).context("open repair backup")?);
    let mut backup: BackupFile = serde_json::from_reader(backup).context("parse repair backup")?;
    ensure!(
        backup.version == BACKUP_VERSION,
        "unsupported repair backup version"
    );
    let mut target = WriteTarget::open(source)?;
    let volume = Volume::open(target.file.try_clone()?, false)?;
    ensure!(
        backup.serial == volume.boot.volume_serial && backup.bytes == volume.size(),
        "backup identity does not match source"
    );
    validate_edits(&mut backup.edits)?;
    let block = volume.device_block().max(1);
    for edit in &backup.edits {
        let len = edit.original.len();
        ensure!(
            edit.offset + len as u64 <= volume.size(),
            "backup edit outside target"
        );
        let (start, current) = read_aligned(&mut target.file, edit.offset, len, block)?;
        let offset = (edit.offset - start) as usize;
        let current = &current[offset..offset + len];
        ensure!(
            current == edit.replacement || current == edit.original,
            "target bytes at {:#x} match neither original nor replacement",
            edit.offset
        );
    }
    backup.edits.reverse();
    for edit in &mut backup.edits {
        std::mem::swap(&mut edit.original, &mut edit.replacement);
    }
    write_target_edits(&mut target.file, &backup.edits, block)?;
    #[cfg(target_os = "macos")]
    if target.claim.is_some() {
        crate::macos_disk::sync_device(&target.file)?;
    } else {
        target.file.sync_all()?;
    }
    #[cfg(not(target_os = "macos"))]
    target.file.sync_all()?;
    if let Some(path) = cache {
        let edits: Vec<(u64, u64)> = backup
            .edits
            .iter()
            .map(|edit| (edit.offset, edit.original.len() as u64))
            .collect();
        crate::read_cache::update_after_edits(path, &mut target.file, &edits)?;
    }
    Ok(())
}

struct WriteTarget {
    file: File,
    #[cfg(target_os = "macos")]
    claim: Option<crate::macos_disk::Claim>,
}

impl WriteTarget {
    fn open(source: &Path) -> Result<Self> {
        Self::open_with_claim(source, None)
    }

    fn open_with_claim(source: &Path, held_claim: Option<HeldClaim>) -> Result<Self> {
        let path = source_path(source)?;
        let info = path.metadata()?;
        #[cfg(not(target_os = "macos"))]
        ensure!(
            info.is_file(),
            "in-place physical device repair requires macOS Disk Arbitration"
        );
        #[cfg(target_os = "macos")]
        let claim = if !info.is_file() {
            Some(match held_claim {
                Some(claim) => claim,
                None => crate::macos_disk::Claim::new(&path)?,
            })
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let _ = held_claim;
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            ensure!(
                info.dev() == opened.dev()
                    && info.ino() == opened.ino()
                    && info.rdev() == opened.rdev(),
                "source was replaced during open"
            );
        }
        if info.is_file() {
            file.try_lock().context("lock partition image for repair")?;
        }
        Ok(Self {
            file,
            #[cfg(target_os = "macos")]
            claim,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_run_merges_adjacent_physical_runs() {
        let mut runs = Vec::new();
        push_run(
            &mut runs,
            DataRun {
                cluster_offset: 10,
                cluster_count: 3,
                is_sparse: false,
            },
        );
        push_run(
            &mut runs,
            DataRun {
                cluster_offset: 13,
                cluster_count: 2,
                is_sparse: false,
            },
        );
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].cluster_offset, 10);
        assert_eq!(runs[0].cluster_count, 5);
    }

    #[test]
    fn free_cluster_run_prefers_a_run_near_the_preferred_cluster() {
        let mut bitmap = vec![0xffu8; 1024];
        // Clear clusters 500..520 and 4000..4020 (both 20 clusters).
        for cluster in (500..520).chain(4000..4020) {
            bitmap[cluster / 8] &= !(1 << (cluster % 8));
        }
        let near = find_free_cluster_run_near(&bitmap, 8192, 20, 3950).unwrap();
        assert_eq!(near, 4000, "closest free run must be selected");
        let near = find_free_cluster_run_near(&bitmap, 8192, 20, 450).unwrap();
        assert_eq!(near, 500);
    }

    #[test]
    fn execute_in_place_verifies_all_edits_before_writing_any() {
        let dir = std::env::temp_dir().join(format!("ntfs-exec-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let image = dir.join("image.bin");
        let mut bytes = vec![0u8; 4096];
        bytes[0..4].copy_from_slice(b"AAAA");
        bytes[100..104].copy_from_slice(b"CCCC");
        std::fs::write(&image, &bytes).unwrap();
        let mut plan = Plan::default();
        plan.add_edit(SectorEdit::new(
            0,
            b"AAAA".to_vec(),
            b"BBBB".to_vec(),
            "test",
            "first edit",
        ));
        plan.add_edit(SectorEdit::new(
            100,
            b"XXXX".to_vec(),
            b"YYYY".to_vec(),
            "test",
            "stale edit",
        ));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let error = verify_target_edits(&mut file, &plan.edits, 4096, 1).unwrap_err();
        assert!(
            format!("{error:#}").contains("target changed at offset 0x64"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&image).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unaligned_edits_round_trip_through_aligned_sector_writes() {
        let dir = std::env::temp_dir().join(format!("ntfs-exec-align-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let image = dir.join("image.bin");
        let original: Vec<u8> = (0..4096u32).flat_map(|n| n.to_le_bytes()).map(|b| b ^ 0x5a).collect();
        let original: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        std::fs::write(&image, &original).unwrap();
        // A 624-byte edit at offset 30 is sub-sector on a 512-byte device block.
        let edit_original = original[30..30 + 624].to_vec();
        let edit_replacement: Vec<u8> = edit_original.iter().map(|b| b.wrapping_add(1)).collect();
        let mut plan = Plan::default();
        plan.add_edit(SectorEdit::new(
            30,
            edit_original.clone(),
            edit_replacement.clone(),
            "test",
            "unaligned edit",
        ));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        verify_target_edits(&mut file, &plan.edits, 4096, 512).unwrap();
        write_target_edits(&mut file, &plan.edits, 512).unwrap();
        let mut expected = original.clone();
        expected[30..30 + 624].copy_from_slice(&edit_replacement);
        assert_eq!(std::fs::read(&image).unwrap(), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_name_units_reads_utf16_name() {
        let mut key = vec![0u8; 66 + 4];
        key[64] = 2;
        key[65] = 1;
        for (index, unit) in "Hi".encode_utf16().enumerate() {
            key[66 + index * 2..68 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(file_name_units(&key).unwrap(), "Hi".encode_utf16().collect::<Vec<_>>());
        assert!(file_name_units(&key[..65]).is_none());
    }
}
