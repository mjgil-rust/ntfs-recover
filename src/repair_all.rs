//! Full-volume repair planning and execution (`repair-all`).
//!
//! Repairs are planned as sector edits first. A dry run never writes. Execution
//! can stage a verified image copy, or write an unmounted macOS partition in
//! place with an optional durable backup / explicit `--no-backup`.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::allocation_repair;
use crate::check_volume::{open_source, protect_record, source_path, Volume};
use crate::directory_index;
use crate::fsck::{self, Report};
use crate::fsck_log::LogState;
use crate::image_repair;
use crate::parser::attribute_list::parse_attribute_list_strict;
use crate::parser::attributes::{ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME};
use crate::parser::data_runs::{decode_data_runs_strict, encode_data_runs, DataRun};
use crate::repair_plan::{split_ranges, SectorEdit};

const VOLUME_INFORMATION: u32 = 0x70;
const INDEX_KINDS: &[&str] = &[
    "directory_index_unavailable",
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
    pub max_records: Option<usize>,
    pub max_edits: Option<usize>,
    pub json: bool,
}

#[derive(Default)]
struct Plan {
    edits: Vec<SectorEdit>,
    phases: BTreeMap<String, PhaseSummary>,
    blocked: Vec<Blocked>,
    notes: Vec<String>,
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

    let mut volume = Volume::open(open_source(source)?, false)?;
    if let Some(error) = volume.allocation_issue() {
        bail!("cannot repair without a valid MFT allocation bitmap: {error:#}");
    }
    let (mut report, mut claims) = fsck::inspect(&mut volume)?;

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
            crate::journal_repair::replay_in_place(source)?;
            volume = Volume::open(open_source(source)?, false)?;
            (report, claims) = fsck::inspect(&mut volume)?;
        } else {
            return execute_image_with_replay(source, opts.output.as_ref().unwrap(), opts);
        }
    }

    let plan = build_plan(source, &mut volume, &report, &claims, opts)?;
    finish_plan(source, &report, &plan, opts)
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
        plan_parent_references(volume, report, &mut plan)?;
        plan_directory_indexes(volume, report, opts, &mut plan)?;
        plan_mft_allocation(volume, report, opts, &mut plan)?;
        plan_dirty_flag(volume, report, &mut plan)?;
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

fn finish_plan(source: &Path, report: &Report, plan: &Plan, opts: &Options) -> Result<bool> {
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
    if plan.edits.is_empty() {
        print_plan(source, report, plan, opts)?;
        return Ok(plan.blocked.is_empty());
    }
    if let Some(output) = &opts.output {
        execute_image_copy(source, output, plan, opts)?;
        let after = fsck::check(output)?;
        report_result(output, &after, plan, opts)?;
        return Ok(!after.has_findings());
    }
    execute_in_place(source, plan, opts)?;
    let after = fsck::check(source)?;
    report_result(source, &after, plan, opts)?;
    Ok(!after.has_findings())
}

fn execute_image_with_replay(source: &Path, output: &Path, opts: &Options) -> Result<bool> {
    let (temporary, copy) = image_repair::stage(source, output)?;
    copy.sync_all()?;
    drop(copy);
    crate::journal_repair::replay_file(&temporary.0)?;
    let mut volume = Volume::open(open_source(&temporary.0)?, false)?;
    let (report, claims) = fsck::inspect(&mut volume)?;
    let plan = build_plan(&temporary.0, &mut volume, &report, &claims, opts)?;
    if !plan.blocked.is_empty() && !opts.allow_partial {
        bail!(
            "repair has {} blocked finding(s); resolve them or pass --allow-partial",
            plan.blocked.len()
        );
    }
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
    let (after_check, _) = fsck::inspect(&mut verified)?;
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
    let after = fsck::check(output)?;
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
    let mut mismatches = Vec::new();
    for number in 0..expected.min(volume.record_count()) {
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
        if unique.len() != 1 {
            plan.block(
                "invalid_extension_base",
                Some(number),
                format!(
                    "could not identify one live base record from attribute lists (candidates: {unique:?})"
                ),
            );
            continue;
        }
        let base_number = *unique.iter().next().unwrap();
        let base = volume.file_record(base_number)?;
        if !(base.header.is_in_use() && base.header.is_base_record()) {
            plan.block(
                "invalid_extension_base",
                Some(number),
                format!("candidate base MFT {base_number} is not a live base record"),
            );
            continue;
        }
        let new_ref = base.reference(base_number);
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

fn plan_parent_references(volume: &mut Volume, report: &Report, plan: &mut Plan) -> Result<()> {
    let affected: BTreeSet<u64> = report
        .all_findings
        .iter()
        .filter(|finding| finding.kind == "invalid_file_name_parent")
        .filter_map(|finding| finding.record)
        .collect();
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
            if let Ok(parent) = volume.file_record(parent_number) {
                if parent.header.is_in_use()
                    && parent.header.is_directory()
                    && parent.header.is_base_record()
                {
                    let correct = parent.reference(parent_number);
                    if correct != parent_ref {
                        decoded[start..start + 8].copy_from_slice(&correct.to_le_bytes());
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            plan.block(
                "invalid_file_name_parent",
                Some(number),
                "no matching live parent directory could be proven",
            );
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
    Ok(())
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
            Ok(edits) => {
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
    let mut clear_bits = Vec::new();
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
                                && record.header.base_record_reference == 0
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
    if !has_missing && !has_unclaimed && extra_claims.is_empty() {
        return Ok(());
    }
    for blocker in [
        "invalid_cluster_run",
        "mft_bitmap_unavailable",
        "volume_bitmap_unavailable",
        "invalid_mft_slot",
    ] {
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
    let mut edits_by_record: BTreeMap<u64, BTreeMap<u16, Vec<std::ops::Range<u64>>>> =
        BTreeMap::new();
    for finding in &report.all_findings {
        if finding.kind != "cross_linked_clusters" {
            continue;
        }
        let Some((start, end, claim_record, claim_attr)) = parse_cross_link_detail(&finding.detail)
        else {
            plan.block(
                "cross_linked_clusters",
                finding.record,
                format!("unrecognized cross-link detail: {}", finding.detail),
            );
            continue;
        };
        edits_by_record
            .entry(claim_record)
            .or_default()
            .entry(claim_attr)
            .or_default()
            .push(start..end);
    }
    let mut quarantine_allocations: BTreeMap<u64, BTreeMap<u16, Vec<(std::ops::Range<u64>, u64)>>> =
        BTreeMap::new();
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
        let mut allocation_cursor = 0u64;
        for (record_number, attrs) in &edits_by_record {
            for (attr_id, ranges) in attrs {
                for range in ranges {
                    let count = range.end - range.start;
                    let Some(start_cluster) =
                        find_free_cluster_run(bitmap, cluster_count, count, &mut allocation_cursor)
                    else {
                        plan.block(
                            "cross_linked_clusters",
                            Some(*record_number),
                            format!(
                                "quarantine-copy could not find {count} contiguous free cluster(s) for attribute {attr_id}"
                            ),
                        );
                        continue;
                    };
                    // Mark the new clusters allocated in the working $Bitmap.
                    for cluster in start_cluster..start_cluster + count {
                        bitmap[(cluster / 8) as usize] |= 1 << (cluster % 8);
                    }
                    let mut old_bytes = vec![0; (count * cluster_size) as usize];
                    volume.read_at(range.start * cluster_size, &mut old_bytes)?;
                    let mut new_original = vec![0; old_bytes.len()];
                    volume.read_at(start_cluster * cluster_size, &mut new_original)?;
                    plan.add_edit(SectorEdit::new(
                        start_cluster * cluster_size,
                        new_original,
                        old_bytes,
                        "cross-link-copy",
                        format!(
                            "copy MFT {record_number} attribute {attr_id} cluster range to quarantine clusters"
                        ),
                    ));
                    extra_claims.push(start_cluster..start_cluster + count);
                    quarantine_allocations
                        .entry(*record_number)
                        .or_default()
                        .entry(*attr_id)
                        .or_default()
                        .push((range.clone(), start_cluster));
                }
            }
        }
    }

    for (record_number, attrs) in edits_by_record {
        let record = match volume.file_record(record_number) {
            Ok(record) => record,
            Err(error) => {
                plan.block(
                    "cross_linked_clusters",
                    Some(record_number),
                    format!("claiming record unreadable: {error:#}"),
                );
                continue;
            }
        };
        let original = volume.raw_record(record_number)?;
        let mut decoded = record.bytes.clone();
        for (attr_id, mut ranges) in attrs {
            let mut matching: Vec<_> = record
                .attrs
                .iter()
                .filter(|attr| attr.header.attribute_id == attr_id && attr.header.non_resident)
                .collect();
            if matching.len() != 1 {
                plan.block(
                    "cross_linked_clusters",
                    Some(record_number),
                    format!("attribute ID {attr_id} is missing or ambiguous"),
                );
                continue;
            }
            let attr = matching.pop().unwrap();
            let desc = attr.non_resident.as_ref().unwrap();
            let run_start = attr.header.record_offset + usize::from(desc.data_runs_offset);
            let capacity = attr.header.length as usize - usize::from(desc.data_runs_offset);
            let Some(run_bytes) = attr.data_run_bytes(&record.bytes) else {
                plan.block(
                    "cross_linked_clusters",
                    Some(record_number),
                    format!("attribute ID {attr_id} has no run list"),
                );
                continue;
            };
            let runs = match decode_data_runs_strict(run_bytes) {
                Ok(runs) => runs,
                Err(error) => {
                    plan.block(
                        "cross_linked_clusters",
                        Some(record_number),
                        format!("attribute ID {attr_id} run list invalid: {error:#}"),
                    );
                    continue;
                }
            };
            ranges.sort_unstable_by_key(|range| range.start);
            let allocated_ranges: Vec<(std::ops::Range<u64>, u64)> = quarantine_allocations
                .get(&record_number)
                .and_then(|map| map.get(&attr_id))
                .cloned()
                .unwrap_or_default();
            let mut new_runs = Vec::new();
            for run in runs {
                if run.is_sparse {
                    push_run(&mut new_runs, run);
                    continue;
                }
                let mut cursor = run.cluster_offset;
                let run_end = run.cluster_offset + run.cluster_count;
                for overlap in &ranges {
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
                    if quarantine {
                        if let Some((_, replacement)) =
                            allocated_ranges.iter().find(|(range, _)| {
                                range.start == overlap.start && range.end == overlap.end
                            })
                        {
                            push_run(
                                &mut new_runs,
                                DataRun {
                                    cluster_offset: *replacement,
                                    cluster_count: end - start,
                                    is_sparse: false,
                                },
                            );
                        } else {
                            push_run(
                                &mut new_runs,
                                DataRun {
                                    cluster_offset: 0,
                                    cluster_count: end - start,
                                    is_sparse: true,
                                },
                            );
                        }
                    } else {
                        push_run(
                            &mut new_runs,
                            DataRun {
                                cluster_offset: 0,
                                cluster_count: end - start,
                                is_sparse: true,
                            },
                        );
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
            if encoded.len() > capacity {
                plan.block(
                    "cross_linked_clusters",
                    Some(record_number),
                    format!(
                        "attribute ID {attr_id} run list does not fit after sparsifying overlaps"
                    ),
                );
                continue;
            }
            decoded[run_start..run_start + capacity].fill(0);
            decoded[run_start..run_start + encoded.len()].copy_from_slice(&encoded);
        }
        protect_record(&mut decoded)?;
        let ranges = volume.record_ranges(record_number)?;
        for edit in split_ranges(
            &ranges,
            &original,
            &decoded,
            "cross-link",
            &format!("replace conflicting runs with sparse holes in MFT {record_number}"),
        ) {
            plan.add_edit(edit);
        }
    }
    Ok(extra_claims)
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
    let scan = |from: u64, to: u64| -> Option<u64> {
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
    };
    if let Some(found) = scan(*cursor, cluster_count) {
        *cursor = found + needed;
        return Some(found);
    }
    if *cursor != 0 {
        if let Some(found) = scan(0, *cursor) {
            *cursor = found + needed;
            return Some(found);
        }
    }
    None
}

fn push_run(runs: &mut Vec<DataRun>, run: DataRun) {
    if let Some(last) = runs.last_mut() {
        if last.is_sparse && run.is_sparse {
            last.cluster_count += run.cluster_count;
            return;
        }
    }
    runs.push(run);
}

fn parse_cross_link_detail(detail: &str) -> Option<(u64, u64, u64, u16)> {
    let rest = detail.strip_prefix("clusters ")?;
    let (range, rest) = rest.split_once(" claimed by MFT ")?;
    let (start, end) = range.split_once("..")?;
    let start: u64 = start.parse().ok()?;
    let end: u64 = end.parse().ok()?;
    let (_previous_record, rest) = rest.split_once(" attribute ")?;
    let (_previous_attr, rest) = rest.split_once(" and MFT ")?;
    let (claim_record, rest) = rest.split_once(" attribute ")?;
    let claim_attr = rest.trim().parse().ok()?;
    let claim_record = claim_record.parse().ok()?;
    Some((start, end, claim_record, claim_attr))
}

fn plan_unhandled(report: &Report, opts: &Options, plan: &mut Plan) {
    let handled = [
        "directory_index_unavailable",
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
    let (after_check, _) = fsck::inspect(&mut verified)?;
    if after_check.has_findings() {
        print_plan(source, &after_check, plan, opts)?;
        after_check.print(false)?;
        bail!("repaired image still has findings; refusing to publish");
    }
    image_repair::publish(&temporary, output)?;
    Ok(())
}

fn execute_in_place(source: &Path, plan: &Plan, opts: &Options) -> Result<()> {
    let mut target = WriteTarget::open(source)?;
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
    for edit in &plan.edits {
        ensure!(
            edit.offset + edit.replacement.len() as u64 <= file_len,
            "edit outside target"
        );
        target.file.seek(SeekFrom::Start(edit.offset))?;
        let mut current = vec![0; edit.original.len()];
        target.file.read_exact(&mut current)?;
        ensure!(
            current == edit.original,
            "target changed at offset {:#x} during repair",
            edit.offset
        );
        target.file.seek(SeekFrom::Start(edit.offset))?;
        target.file.write_all(&edit.replacement)?;
    }
    #[cfg(target_os = "macos")]
    if target.claim.is_some() {
        crate::macos_disk::sync_device(&target.file)?;
    } else {
        target.file.sync_all()?;
    }
    #[cfg(not(target_os = "macos"))]
    target.file.sync_all()?;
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
    let mut file = options.open(path).context("create repair backup")?;
    serde_json::to_writer(&mut file, backup).context("write repair backup")?;
    file.sync_all().context("sync repair backup")?;
    #[cfg(target_os = "macos")]
    crate::macos_disk::sync_backup(&file)?;
    Ok(())
}

pub(crate) fn restore_backup(source: &Path, backup_path: &Path) -> Result<()> {
    let mut bytes = Vec::new();
    File::open(backup_path)
        .context("open repair backup")?
        .take(64 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .context("read repair backup")?;
    let backup: BackupFile = serde_json::from_slice(&bytes).context("parse repair backup")?;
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
    for edit in backup.edits.iter().rev() {
        target.file.seek(SeekFrom::Start(edit.offset))?;
        let mut current = vec![0; edit.replacement.len()];
        target.file.read_exact(&mut current)?;
        ensure!(
            current == edit.replacement || current == edit.original,
            "target bytes at {:#x} match neither original nor replacement",
            edit.offset
        );
        if current != edit.original {
            target.file.seek(SeekFrom::Start(edit.offset))?;
            target.file.write_all(&edit.original)?;
        }
    }
    #[cfg(target_os = "macos")]
    if target.claim.is_some() {
        crate::macos_disk::sync_device(&target.file)?;
    } else {
        target.file.sync_all()?;
    }
    #[cfg(not(target_os = "macos"))]
    target.file.sync_all()?;
    Ok(())
}

struct WriteTarget {
    file: File,
    #[cfg(target_os = "macos")]
    claim: Option<crate::macos_disk::Claim>,
}

impl WriteTarget {
    fn open(source: &Path) -> Result<Self> {
        let path = source_path(source)?;
        let info = path.metadata()?;
        #[cfg(not(target_os = "macos"))]
        ensure!(
            info.is_file(),
            "in-place physical device repair requires macOS Disk Arbitration"
        );
        #[cfg(target_os = "macos")]
        let claim = if !info.is_file() {
            Some(crate::macos_disk::Claim::new(&path)?)
        } else {
            None
        };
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
