//! Read-only consistency checks over a complete NTFS partition.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::Serialize;

use crate::check_volume::{open_source, strict_fixups, Record, Stream, Volume, RECORD_MASK};
use crate::directory_index::{self, Link};
use crate::fsck_log::{self, LogReport, LogState};
use crate::parser::attributes::{Attribute, ATTR_DATA};
use crate::parser::data_runs::{decode_data_runs_strict, DataRun};
use crate::parser::error::read_u16_le;

const SAMPLES_PER_KIND: u64 = 32;
const VOLUME_INFORMATION: u32 = 0x70;

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub kind: &'static str,
    pub record: Option<u64>,
    pub detail: String,
}

#[derive(Serialize)]
pub struct Report {
    pub(crate) volume_serial: u64,
    pub(crate) volume_flags: Option<u16>,
    pub(crate) dirty: Option<bool>,
    pub(crate) logfile: LogReport,
    pub(crate) mft_slots_checked: u64,
    pub(crate) directories_checked: u64,
    pub(crate) volume_clusters: u64,
    pub(crate) allocation_comparison_complete: bool,
    pub(crate) finding_counts: BTreeMap<&'static str, u64>,
    pub(crate) findings: Vec<Finding>,
    /// Complete finding list (not truncated to SAMPLES_PER_KIND); not serialized.
    #[serde(skip)]
    pub(crate) all_findings: Vec<Finding>,
}

impl Report {
    fn note(&mut self, kind: &'static str, record: Option<u64>, detail: impl FnOnce() -> String) {
        let finding = Finding {
            kind,
            record,
            detail: detail(),
        };
        let count = self.finding_counts.entry(kind).or_default();
        *count += 1;
        self.all_findings.push(finding.clone());
        if *count <= SAMPLES_PER_KIND {
            self.findings.push(finding);
        }
    }

    pub fn has_findings(&self) -> bool {
        !self.finding_counts.is_empty()
    }

    pub fn print(&self, json: bool) -> Result<()> {
        if json {
            println!("{}", serde_json::to_string_pretty(self)?);
            return Ok(());
        }
        println!(
            "NTFS volume {:016x}, {} MFT slots and {} directories checked",
            self.volume_serial, self.mft_slots_checked, self.directories_checked
        );
        println!(
            "Dirty flag {:?}, $LogFile {:?}. {}",
            self.dirty, self.logfile.state, self.logfile.detail
        );
        if !self.allocation_comparison_complete {
            println!("Allocated clusters without a known owner could not be verified.");
        }
        for finding in &self.findings {
            if let Some(record) = finding.record {
                println!("{} (MFT {}) {}", finding.kind, record, finding.detail);
            } else {
                println!("{} {}", finding.kind, finding.detail);
            }
        }
        for (kind, count) in self
            .finding_counts
            .iter()
            .filter(|(_, n)| **n > SAMPLES_PER_KIND)
        {
            println!("{count} occurrences of {kind}");
        }
        if !self.has_findings() {
            println!("Volume checks passed");
        }
        Ok(())
    }
}

struct Claim {
    clusters: Range<u64>,
    record: u64,
    attribute: u16,
}

pub fn check(path: &Path) -> Result<Report> {
    check_with_options(path, None, false)
}

pub fn check_with_options(
    path: &Path,
    cache: Option<&Path>,
    check_backup_boot: bool,
) -> Result<Report> {
    let mut volume = Volume::open_cached(open_source(path)?, true, cache)?;
    Ok(inspect_with(&mut volume, check_backup_boot)?.0)
}

pub(crate) fn inspect(volume: &mut Volume) -> Result<(Report, Vec<Range<u64>>)> {
    inspect_with(volume, false)
}

pub(crate) fn inspect_with(
    volume: &mut Volume,
    check_backup_boot: bool,
) -> Result<(Report, Vec<Range<u64>>)> {
    let clusters = volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster);
    let flags = read_volume_flags(volume);
    let logfile = fsck_log::inspect(volume);
    let mut report = Report {
        volume_serial: volume.boot.volume_serial,
        volume_flags: flags.as_ref().ok().copied(),
        dirty: flags.as_ref().ok().map(|flags| flags & 1 != 0),
        logfile,
        mft_slots_checked: 0,
        directories_checked: 0,
        volume_clusters: clusters,
        allocation_comparison_complete: false,
        finding_counts: BTreeMap::new(),
        findings: Vec::new(),
        all_findings: Vec::new(),
    };
    if let Err(error) = flags {
        report.note("volume_information_unavailable", Some(3), || {
            format!("{error:#}")
        });
    }
    if report.dirty == Some(true) {
        report.note("volume_dirty", Some(3), || "NTFS dirty flag is set".into());
    }
    match report.logfile.state {
        LogState::MayNeedReplay | LogState::Indeterminate => {
            let detail = report.logfile.detail.clone();
            report.note(
                if report.logfile.state == LogState::MayNeedReplay {
                    "logfile_may_need_replay"
                } else {
                    "logfile_indeterminate"
                },
                Some(2),
                || detail,
            );
        }
        LogState::Empty | LogState::Clean => {}
    }
    let mut complete = report.dirty == Some(false)
        && matches!(report.logfile.state, LogState::Empty | LogState::Clean);
    if let Some(error) = volume.allocation_issue() {
        report.note("mft_bitmap_unavailable", Some(0), || format!("{error:#}"));
        complete = false;
    }
    if let Err(error) = check_mirror(volume, &mut report) {
        report.note("mft_mirror_unavailable", Some(1), || format!("{error:#}"));
    }
    if check_backup_boot {
        check_boot_backup(volume, &mut report);
    }

    let mut claims = Vec::new();
    let mut directories = BTreeMap::new();
    let mut links: HashMap<u64, Vec<Link>> = HashMap::new();
    let mut extensions = Vec::new();
    let mut progress = Instant::now();
    log::info!("Checking {} initialized MFT slots", volume.record_count());
    volume.visit_slots(|volume, number, result| {
        report.mft_slots_checked += 1;
        if number.is_multiple_of(8192) && progress.elapsed() >= Duration::from_secs(10) {
            log::info!("Checked {number}/{} MFT slots", volume.record_count());
            progress = Instant::now();
        }
        let occupied = volume.occupied(number);
        let record = match result {
            Ok(record) => record,
            Err(error) => {
                report.note("invalid_mft_slot", Some(number), || format!("{error:#}"));
                complete = false;
                return;
            }
        };
        let live = record
            .as_ref()
            .is_some_and(|record| record.header.is_in_use());
        if let Some(allocated) = occupied.filter(|&allocated| allocated != live) {
            let detail = || {
                if let Some(record) = &record {
                    format!(
                        "sequence {}, {} hard links, base reference {}",
                        record.header.sequence_number,
                        record.header.hard_link_count,
                        record.header.base_record_reference
                    )
                } else {
                    "zero-filled FILE slot".into()
                }
            };
            report.note(
                if allocated {
                    "mft_record_marked_allocated"
                } else {
                    "mft_record_marked_free"
                },
                Some(number),
                detail,
            );
            if record.is_none() {
                complete = false;
            }
        }
        let Some(record) = record else { return };
        if !live && occupied != Some(true) {
            return;
        }
        let mut previous_type = 0x10u32;
        for attr in &record.attrs {
            let kind = attr.header.attr_type;
            if kind < previous_type {
                report.note("unordered_mft_attributes", Some(number), || {
                    format!("attribute {kind:#x} follows {previous_type:#x}")
                });
                break;
            }
            previous_type = kind;
        }
        for attr in record.attrs.iter().filter(|attr| attr.header.non_resident) {
            match physical_runs(&record, attr, clusters) {
                Ok(runs) => claims.extend(runs.into_iter().filter(|run| !run.is_sparse).map(
                    |run| Claim {
                        clusters: run.cluster_offset..run.cluster_offset + run.cluster_count,
                        record: number,
                        attribute: attr.header.attribute_id,
                    },
                )),
                Err(error) => {
                    report.note("invalid_cluster_run", Some(number), || {
                        format!(
                            "attribute {:#x} ID {}: {error:#}",
                            attr.header.attr_type, attr.header.attribute_id
                        )
                    });
                    complete = false;
                }
            }
        }
        if live {
            if record.header.is_base_record() && record.header.is_directory() {
                directories.insert(number, record.reference(number));
            }
            if !record.header.is_base_record() {
                extensions.push((number, record.header.base_record_reference));
            }
            let result =
                directory_index::collect_file_names(volume, number, &record, None, |link| {
                    links
                        .entry(link.parent() & RECORD_MASK)
                        .or_default()
                        .push(link);
                });
            if let Err(error) = result {
                report.note("invalid_file_name", Some(number), || format!("{error:#}"));
            }
        }
    })?;

    check_extension_bases(volume, extensions, &mut report);
    log::info!("Comparing cluster claims with the volume bitmap");
    let claimed = cluster_coverage(claims, &mut report);
    match check_bitmap(volume, &claimed, complete, &mut report) {
        Ok(()) => report.allocation_comparison_complete = complete,
        Err(error) => report.note("volume_bitmap_unavailable", Some(6), || {
            format!("{error:#}")
        }),
    }
    log::info!("Checking {} directory indexes", directories.len());
    let mut progress = Instant::now();
    for (&number, &reference) in &directories {
        report.directories_checked += 1;
        if progress.elapsed() >= Duration::from_secs(10) {
            log::info!(
                "Checked {}/{} directories",
                report.directories_checked,
                directories.len()
            );
            progress = Instant::now();
        }
        let mut expected = HashSet::new();
        for link in links.remove(&number).into_iter().flatten() {
            if link.parent() == reference {
                expected.insert(link);
            } else {
                note_invalid_parent(&mut report, &link);
            }
        }
        match directory_index::check_with_backlinks(volume, number, &expected) {
            Ok(index) => {
                for finding in index.findings {
                    report.note(finding.kind, Some(number), || {
                        format!(
                            "{}{} {}",
                            finding.name.unwrap_or_default(),
                            finding
                                .reference
                                .map(|reference| format!(" (target {:#018x})", reference))
                                .unwrap_or_default(),
                            finding.detail
                        )
                        .trim()
                        .to_string()
                    });
                }
            }
            Err(error) => report.note("directory_index_unavailable", Some(number), || {
                format!("{error:#}")
            }),
        }
    }
    for link in links.into_values().flatten() {
        note_invalid_parent(&mut report, &link);
    }
    Ok((report, claimed))
}

impl Report {
    pub(crate) fn require_bitmap_repair_evidence(&self) -> Result<()> {
        ensure!(
            self.allocation_comparison_complete && self.volume_flags == Some(0),
            "cluster ownership is incomplete or NTFS requires journal recovery"
        );
        if let Some(kind) = self.finding_counts.keys().find(|kind| {
            **kind != "claimed_clusters_marked_free" && **kind != "unclaimed_allocated_clusters"
        }) {
            anyhow::bail!("bitmap repair requires consistent metadata: {kind}");
        }
        Ok(())
    }

    pub(crate) fn has_missing_allocations(&self) -> bool {
        self.finding_counts
            .contains_key("claimed_clusters_marked_free")
    }

    pub(crate) fn require_clean_journal(&self) -> Result<()> {
        ensure!(
            matches!(self.logfile.state, LogState::Empty | LogState::Clean),
            "NTFS journal needs recovery or could not be verified"
        );
        Ok(())
    }

    pub(crate) fn require_index_rebuild_evidence(&self, number: u64) -> Result<()> {
        self.require_clean_journal()?;
        ensure!(
            self.allocation_comparison_complete && self.volume_flags == Some(0),
            "directory rebuild requires complete cluster ownership and a clean volume"
        );
        ensure!(
            self.finding_counts.keys().all(|kind| matches!(
                *kind,
                "directory_index_unavailable"
                    | "unordered_index_entry"
                    | "missing index entry"
                    | "duplicate index entry"
                    | "invalid index reference"
                    | "stale reference"
                    | "index target has no matching name"
            )) && self
                .findings
                .iter()
                .all(|finding| finding.record == Some(number)),
            "additional filesystem findings prevent a verified directory rebuild"
        );
        Ok(())
    }
}

fn note_invalid_parent(report: &mut Report, link: &Link) {
    report.note(
        "invalid_file_name_parent",
        Some(link.target() & RECORD_MASK),
        || {
            format!(
                "{} refers to parent {:#018x}, which is not a matching live directory",
                link.display_name(),
                link.parent()
            )
        },
    );
}

fn check_extension_bases(volume: &mut Volume, extensions: Vec<(u64, u64)>, report: &mut Report) {
    let mut checked = HashMap::new();
    for (number, reference) in extensions {
        let base = reference & RECORD_MASK;
        let valid = checked.entry(reference).or_insert_with(|| {
            volume.file_record(base).is_ok_and(|record| {
                record.header.is_in_use()
                    && record.header.is_base_record()
                    && record.reference(base) == reference
            })
        });
        if !*valid {
            report.note("invalid_extension_base", Some(number), || {
                format!("base reference {reference:#018x}")
            });
        }
    }
}

pub(crate) fn read_volume_flags(volume: &mut Volume) -> Result<u16> {
    let record = volume.file_record(3)?;
    ensure!(record.header.is_in_use(), "$Volume record is unused");
    let info = record
        .named(VOLUME_INFORMATION, "")?
        .context("$VOLUME_INFORMATION missing")?;
    Ok(read_u16_le(record.resident(info)?, 10)?)
}

fn check_boot_backup(volume: &mut Volume, report: &mut Report) {
    let sector = usize::from(volume.boot.bytes_per_sector);
    let offset = match volume
        .boot
        .total_sectors
        .checked_mul(u64::from(volume.boot.bytes_per_sector))
    {
        Some(offset) => offset,
        None => {
            report.note("backup_boot_sector_mismatch", None, || {
                "backup boot sector offset overflow".into()
            });
            return;
        }
    };
    let mut primary = vec![0; sector];
    let mut backup = vec![0; sector];
    let read = volume
        .read_raw_at(0, &mut primary)
        .and_then(|_| volume.read_raw_at(offset, &mut backup));
    match read {
        Ok(()) if primary == backup => {}
        Ok(()) => report.note("backup_boot_sector_mismatch", None, || {
            format!("backup boot sector at byte offset {offset:#x} differs from the primary")
        }),
        Err(error) => report.note("backup_boot_sector_mismatch", None, || {
            format!("backup boot sector at byte offset {offset:#x} unavailable: {error:#}")
        }),
    }
}

fn check_mirror(volume: &mut Volume, report: &mut Report) -> Result<()> {
    for number in mirror_mismatches(volume)? {
        report.note("mft_mirror_mismatch", Some(number), || {
            "$MFT and $MFTMirr differ or fail fixup validation".into()
        });
    }
    Ok(())
}

pub(crate) fn mirror_mismatches(volume: &mut Volume) -> Result<Vec<u64>> {
    let record = volume.file_record(1)?;
    ensure!(record.header.is_in_use(), "$MFTMirr record is unused");
    let attr = record
        .named(ATTR_DATA, "")?
        .context("$MFTMirr DATA missing")?;
    let stream = Stream::single(&record, attr, &volume.boot)?;
    let size = u64::from(volume.boot.mft_record_size);
    let expected = 4.max(u64::from(volume.boot.cluster_size) / size);
    ensure!(
        stream.len() == expected * size && expected <= volume.record_count(),
        "invalid $MFTMirr length"
    );
    ensure!(
        volume.stream_ranges(&stream, 0, 1)?[0].0
            == volume
                .boot
                .mft_mirror_start_cluster
                .checked_mul(u64::from(volume.boot.cluster_size))
                .context("$MFTMirr offset overflow")?,
        "$MFTMirr mapping does not match boot sector"
    );
    // Windows and NTFS-3G only maintain and compare the first four mirror
    // records; when the cluster is larger than 4 records the remainder of the
    // one-cluster $MFTMirr stream is format-time data that Windows leaves
    // stale after later user-record allocations.
    let maintained = expected.min(4);
    let mut mismatches = Vec::new();
    for number in 0..maintained {
        let mut mirror = vec![0; size as usize];
        volume.read_stream(&stream, number * size, &mut mirror)?;
        let mut primary = volume.raw_record(number)?;
        match (
            normalized_mirror_record(&mut primary),
            normalized_mirror_record(&mut mirror),
        ) {
            (Ok(primary), Ok(mirror)) if primary == mirror => {}
            _ => mismatches.push(number),
        }
    }
    Ok(mismatches)
}

pub(crate) fn normalized_mirror_record(bytes: &mut [u8]) -> Result<&[u8]> {
    let header = crate::parser::mft_record::parse_mft_record_header(bytes)?;
    let used = header.real_size as usize;
    let start = usize::from(header.usa_offset);
    let first = usize::from(header.first_attribute_offset);
    ensure!(
        first < used && used <= bytes.len(),
        "invalid mirrored record bounds"
    );
    strict_fixups(bytes, if start == 42 { 42 } else { 48 }, first)?;
    // The on-disk transfer protection sequence can differ independently of FILE contents.
    bytes[start..start + 2 * usize::from(header.usa_size)].fill(0);
    Ok(&bytes[..used])
}

pub(crate) fn physical_runs(
    record: &Record,
    attr: &Attribute,
    clusters: u64,
) -> Result<Vec<DataRun>> {
    let desc = attr
        .non_resident
        .as_ref()
        .context("missing nonresident header")?;
    let minimum = if attr.header.name_length == 0 {
        64
    } else {
        usize::from(attr.header.name_offset) + usize::from(attr.header.name_length) * 2
    };
    ensure!(
        usize::from(desc.data_runs_offset) >= minimum,
        "invalid run list offset"
    );
    let runs = decode_data_runs_strict(
        attr.data_run_bytes(&record.bytes)
            .context("missing run list")?,
    )?;
    if runs.is_empty()
        && desc.start_vcn == 0
        && desc.end_vcn == u64::MAX
        && desc.allocated_size == 0
    {
        return Ok(runs);
    }
    let mut count = 0u64;
    for run in &runs {
        ensure!(
            run.is_sparse
                || (run.cluster_offset < clusters
                    && run.cluster_count <= clusters - run.cluster_offset),
            "physical cluster range beyond the volume"
        );
        count = count
            .checked_add(run.cluster_count)
            .context("VCN overflow")?;
    }
    ensure!(
        desc.end_vcn
            .checked_sub(desc.start_vcn)
            .and_then(|n| n.checked_add(1))
            == Some(count),
        "runs disagree with their declared VCN range"
    );
    Ok(runs)
}

fn cluster_coverage(mut claims: Vec<Claim>, report: &mut Report) -> Vec<Range<u64>> {
    claims.sort_unstable_by_key(|claim| {
        (
            claim.clusters.start,
            claim.clusters.end,
            claim.record,
            claim.attribute,
        )
    });
    // NTFS reserves the first cluster for the primary boot sector.
    let mut covered = Vec::new();
    if claims.first().is_none_or(|claim| claim.clusters.start != 0) {
        covered.push(0..1);
    }
    let mut furthest: Option<&Claim> = None;
    for claim in &claims {
        if let Some(previous) =
            furthest.filter(|previous| previous.clusters.end > claim.clusters.start)
        {
            report.note("cross_linked_clusters", Some(claim.record), || {
                format!(
                    "clusters {}..{} claimed by MFT {} attribute {} and MFT {} attribute {}",
                    claim.clusters.start,
                    claim.clusters.end.min(previous.clusters.end),
                    previous.record,
                    previous.attribute,
                    claim.record,
                    claim.attribute
                )
            });
        }
        if furthest.is_none_or(|previous| previous.clusters.end < claim.clusters.end) {
            furthest = Some(claim);
        }
        if let Some(last) = covered
            .last_mut()
            .filter(|last| last.end >= claim.clusters.start)
        {
            last.end = last.end.max(claim.clusters.end);
        } else {
            covered.push(claim.clusters.clone());
        }
    }
    covered
}

pub(crate) fn require_allocated(volume: &mut Volume, offset: u64, len: usize) -> Result<()> {
    let record = volume.record(6)?;
    ensure!(record.header.is_in_use(), "$Bitmap record is unused");
    let attr = record
        .named(ATTR_DATA, "")?
        .context("$Bitmap DATA missing")?;
    let cluster_size = u64::from(volume.boot.cluster_size);
    let first = offset / cluster_size;
    let last = (offset + len as u64).div_ceil(cluster_size);
    ensure!(
        last <= volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster),
        "repair range is outside allocated cluster geometry"
    );
    let start = first / 8;
    let mut bytes = vec![0; (last.div_ceil(8) - start) as usize];
    if attr.header.non_resident {
        let stream = Stream::single(&record, attr, &volume.boot)?;
        volume.read_stream(&stream, start, &mut bytes)?;
    } else {
        bytes.copy_from_slice(
            record
                .resident(attr)?
                .get(start as usize..last.div_ceil(8) as usize)
                .context("short volume bitmap")?,
        );
    }
    ensure!(
        (first..last).all(|cluster| crate::check_volume::bit(&bytes, cluster - start * 8)),
        "repair overlaps a cluster marked free in the volume bitmap"
    );
    Ok(())
}

fn check_bitmap(
    volume: &mut Volume,
    covered: &[Range<u64>],
    check_unclaimed: bool,
    report: &mut Report,
) -> Result<()> {
    let record = volume.file_record(6)?;
    ensure!(record.header.is_in_use(), "$Bitmap record is unused");
    let attr = record
        .named(ATTR_DATA, "")?
        .context("$Bitmap DATA missing")?;
    let length = report.volume_clusters.div_ceil(8);
    let mut comparison = BitmapComparison {
        covered,
        cover_index: 0,
        check_unclaimed,
        expected: Vec::new(),
        free: None,
        unclaimed: None,
    };
    if attr.header.non_resident {
        let stream = Stream::single(&record, attr, &volume.boot)?;
        ensure!(
            stream.len() >= length,
            "$Bitmap is too short for the volume"
        );
        let mut bytes = vec![0; (1024 * 1024).min(length) as usize];
        for offset in (0..length).step_by(bytes.len()) {
            let count = (length - offset).min(bytes.len() as u64) as usize;
            volume.read_stream(&stream, offset, &mut bytes[..count])?;
            comparison.chunk(offset, &bytes[..count], report);
        }
    } else {
        let bytes = record.resident(attr)?;
        ensure!(
            bytes.len() as u64 >= length,
            "$Bitmap is too short for the volume"
        );
        comparison.chunk(0, &bytes[..length as usize], report);
    }
    comparison.finish(report);
    Ok(())
}

struct BitmapComparison<'a> {
    covered: &'a [Range<u64>],
    cover_index: usize,
    check_unclaimed: bool,
    expected: Vec<u8>,
    free: Option<Range<u64>>,
    unclaimed: Option<Range<u64>>,
}

impl BitmapComparison<'_> {
    fn chunk(&mut self, offset: u64, incoming: &[u8], report: &mut Report) {
        let start = offset * 8;
        let end = (start + incoming.len() as u64 * 8).min(report.volume_clusters);
        self.expected.clear();
        self.expected.resize(incoming.len(), 0);
        while let Some(range) = self
            .covered
            .get(self.cover_index)
            .filter(|range| range.start < end)
        {
            set_bits(
                &mut self.expected,
                (range.start.max(start) - start) as usize,
                (range.end.min(end) - start) as usize,
            );
            if range.end > end {
                break;
            }
            self.cover_index += 1;
        }
        for (index, (&actual, &expected)) in incoming.iter().zip(&self.expected).enumerate() {
            let base = start + index as u64 * 8;
            let valid = low_bits((end - base).min(8) as usize);
            note_bits(
                &mut self.free,
                expected & !actual,
                base,
                "claimed_clusters_marked_free",
                report,
            );
            if self.check_unclaimed {
                note_bits(
                    &mut self.unclaimed,
                    actual & !expected & valid,
                    base,
                    "unclaimed_allocated_clusters",
                    report,
                );
            }
        }
    }

    fn finish(self, report: &mut Report) {
        for (range, kind) in [
            (self.free, "claimed_clusters_marked_free"),
            (self.unclaimed, "unclaimed_allocated_clusters"),
        ] {
            if let Some(range) = range {
                note_cluster_range(report, kind, range);
            }
        }
    }
}

fn low_bits(count: usize) -> u8 {
    ((1u16 << count) - 1) as u8
}

pub(crate) fn set_bits(bytes: &mut [u8], start: usize, end: usize) {
    let first = start / 8;
    let last = (end - 1) / 8;
    let low = !low_bits(start % 8);
    let high = low_bits((end - 1) % 8 + 1);
    if first == last {
        bytes[first] |= low & high;
    } else {
        bytes[first] |= low;
        bytes[first + 1..last].fill(0xff);
        bytes[last] |= high;
    }
}

fn note_bits(
    pending: &mut Option<Range<u64>>,
    mut bits: u8,
    base: u64,
    kind: &'static str,
    report: &mut Report,
) {
    while bits != 0 {
        let start = bits.trailing_zeros();
        let width = (bits >> start).trailing_ones();
        let range = base + u64::from(start)..base + u64::from(start + width);
        if let Some(run) = pending.as_mut().filter(|old| old.end == range.start) {
            run.end = range.end;
        } else if let Some(old) = pending.replace(range) {
            note_cluster_range(report, kind, old);
        }
        bits &= !(low_bits(width as usize) << start);
    }
}

fn note_cluster_range(report: &mut Report, kind: &'static str, range: Range<u64>) {
    report.note(kind, None, || {
        format!("clusters {}..{} (end exclusive)", range.start, range.end)
    });
}
