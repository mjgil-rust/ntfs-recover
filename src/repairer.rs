//! Plan a bootstrappable MFT repair and publish a verified partition image.
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;

use crate::check_volume::{geometry, protect_record, read_source_at, source_path, Record, Volume};
use crate::directory_index::TemporaryImage;
use crate::fsck::{mirror_mismatches, normalized_mirror_record};
use crate::parser::attributes::ATTR_DATA;
use crate::parser::boot_sector::{parse_boot_sector, BootSector};
use crate::parser::data_runs::{decode_data_runs_strict, encode_data_runs, DataRun};
use crate::scanner::LoadedScan;
use crate::types::ScannedRecord;

pub struct RepairOptions<'a> {
    pub output: Option<&'a Path>,
    pub backup: Option<&'a Path>,
    pub fix_mirror: bool,
    pub reconstruct: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct Edit {
    offset: u64,
    original: Vec<u8>,
    replacement: Vec<u8>,
}

#[derive(PartialEq, Eq)]
struct Plan {
    edits: Vec<Edit>,
    method: &'static str,
}

pub fn repair_mft(input: &Path, loaded: &LoadedScan, options: &RepairOptions<'_>) -> Result<()> {
    let input = source_path(input)?;
    let metadata = input.metadata()?;
    #[cfg(target_os = "macos")]
    let _claim = if options.output.is_some() && !metadata.is_file() {
        Some(crate::macos_disk::Claim::new(&input)?)
    } else {
        None
    };
    let mut open = OpenOptions::new();
    open.read(true);
    #[cfg(target_os = "linux")]
    if options.output.is_some() && !metadata.is_file() {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux open(2) applies O_EXCL without O_CREAT to block devices.
        // The open fails if the partition is mounted or held by another user.
        open.custom_flags(0x80);
    }
    let mut source = open
        .open(&input)
        .context("open the unmounted repair source")?;
    if options.output.is_some() && metadata.is_file() {
        source
            .try_lock()
            .context("lock the source image while copying")?;
    }
    let identity = loaded
        .source
        .as_ref()
        .context("scan source identity unavailable")?;
    identity.verify(&mut source)?;
    ensure!(
        loaded.end == identity.bytes,
        "MFT repair requires a complete scan"
    );
    let boot =
        parse_boot_sector(&identity.boot).context("MFT repair requires a valid boot sector")?;
    ensure!(
        loaded.scan.cluster_size == boot.cluster_size
            && loaded.scan.mft_record_size == boot.mft_record_size
            && loaded.scan.sector_size == boot.bytes_per_sector,
        "scan geometry disagrees with the boot sector"
    );
    let plan = plan(&mut source, &boot, &loaded.scan.records, options)?;
    println!("MFT repair plan ({})", plan.method);
    for edit in &plan.edits {
        println!(
            "Replace {} bytes at partition offset {:#x}",
            edit.original.len(),
            edit.offset
        );
    }
    let Some(output) = options.output else {
        println!("Preview complete. Use --output to create a verified partition image.");
        return Ok(());
    };
    ensure!(!output.try_exists()?, "output image already exists");
    if let Some(backup) = options.backup {
        ensure!(
            backup != output,
            "backup and output must be different files"
        );
    }
    let (temporary, mut copy) = TemporaryImage::create(output)?;
    source.seek(SeekFrom::Start(0))?;
    let copied = io::copy(&mut (&mut source).take(identity.bytes), &mut copy)?;
    ensure!(
        copied == identity.bytes,
        "short read while copying the source"
    );
    identity.verify(&mut source)?;
    identity.verify(&mut copy)?;
    ensure!(
        plan == self::plan(&mut copy, &boot, &loaded.scan.records, options)?,
        "source changed during copying"
    );
    if let Some(backup) = options.backup {
        write_backup(backup, identity, &plan.edits)?;
    }
    for edit in &plan.edits {
        copy.seek(SeekFrom::Start(edit.offset))?;
        copy.write_all(&edit.replacement)?;
    }
    copy.sync_all()?;
    let mut verified = Volume::open(copy, false)?;
    for edit in &plan.edits {
        let mut raw = vec![0; edit.replacement.len()];
        verified.read_at(edit.offset, &mut raw)?;
        ensure!(
            raw == edit.replacement,
            "repaired sector contents did not persist"
        );
    }
    verify(verified)?;
    fs::hard_link(&temporary.0, output).context("publish verified repaired image")?;
    println!(
        "Verified MFT bootstrap and mirrored records in {}",
        output.display()
    );
    Ok(())
}

fn plan(
    file: &mut File,
    boot: &BootSector,
    records: &[ScannedRecord],
    options: &RepairOptions<'_>,
) -> Result<Plan> {
    let (bytes, block) = geometry(file)?;
    let cluster = u64::from(boot.cluster_size);
    let size = u64::from(boot.mft_record_size);
    let volume_bytes = boot
        .total_sectors
        .checked_mul(u64::from(boot.bytes_per_sector))
        .context("NTFS volume size overflow")?;
    ensure!(
        matches!(boot.bytes_per_sector, 512 | 1024 | 2048 | 4096)
            && cluster.is_power_of_two()
            && cluster >= u64::from(boot.bytes_per_sector)
            && size.is_power_of_two()
            && (512..=65536).contains(&size)
            && volume_bytes <= bytes,
        "unsupported MFT repair geometry"
    );
    let offset = |lcn: u64| -> Result<u64> {
        lcn.checked_mul(cluster)
            .filter(|&start| start >= cluster && size <= volume_bytes.saturating_sub(start))
            .context("MFT copy outside partition geometry")
    };
    let primary_offset = offset(boot.mft_start_cluster)?;
    let mirror_offset = offset(boot.mft_mirror_start_cluster)?;
    ensure!(
        primary_offset.abs_diff(mirror_offset) >= size,
        "MFT copies overlap"
    );

    let mut primary = vec![0; size as usize];
    let mut mirror = primary.clone();
    read_source_at(file, block, bytes, primary_offset, &mut primary)
        .context("read primary record 0")?;
    read_source_at(file, block, bytes, mirror_offset, &mut mirror)
        .context("read mirror record 0")?;
    let bootstrap = |raw: &[u8]| -> Result<()> {
        let volume = Volume::open_with_overlay(
            file.try_clone()?,
            false,
            vec![(primary_offset, raw.to_vec())],
        )?;
        verify_bootstrap(volume)
    };
    let primary_check = bootstrap(&primary);
    let mirror_check = bootstrap(&mirror);
    let primary_ok = primary_check.is_ok();
    let mirror_ok = mirror_check.is_ok();
    if let Err(error) = &primary_check {
        log::info!("Primary MFT record 0 cannot bootstrap: {error:#}");
    }
    if let Err(error) = &mirror_check {
        log::info!("Mirror MFT record 0 cannot bootstrap: {error:#}");
    }

    let (candidate, method) =
        match (primary_ok, mirror_ok) {
            (true, true) => {
                ensure!(
                    equivalent(&primary, &mirror),
                    "primary and mirror can bootstrap but disagree"
                );
                (primary.clone(), "primary and mirror agree")
            }
            (true, false) => (primary.clone(), "verified primary record 0"),
            (false, true) => (mirror.clone(), "verified mirror record 0"),
            (false, false) if options.reconstruct => {
                let primary_template = Record::parse(primary.clone());
                let mirror_template = Record::parse(mirror.clone());
                let mut template = match (primary_template, mirror_template) {
                    (Ok(mut primary), Ok(mut mirror)) => {
                        clear_runlist(&mut primary)?;
                        clear_runlist(&mut mirror)?;
                        protect_record(&mut primary.bytes)?;
                        protect_record(&mut mirror.bytes)?;
                        ensure!(
                            equivalent(&primary.bytes, &mirror.bytes),
                            "damaged MFT copies disagree outside the record-0 runlist"
                        );
                        // Work with decoded bytes for the final edit.
                        Record::parse(primary.bytes)?
                    }
                    (Ok(record), Err(_)) | (Err(_), Ok(record)) => record,
                    (Err(_), Err(_)) => bail!("both record-0 copies have invalid FILE metadata"),
                };
                let attr = template
                    .named(ATTR_DATA, "")?
                    .context("record 0 has no unnamed DATA")?;
                let last_vcn = attr
                    .non_resident
                    .as_ref()
                    .context("record 0 DATA is resident")?
                    .end_vcn;
                let geometry = Reconstruction {
                    boot,
                    block,
                    bytes,
                    mirror_offset,
                    last_vcn,
                };
                let runs = reconstruct(file, records, &geometry)?;
                let encoded = encode_data_runs(&runs);
                let range = clear_runlist(&mut template)?;
                ensure!(
                    encoded.len() <= range.len(),
                    "verified runlist does not fit record 0"
                );
                template.bytes[range.start..range.start + encoded.len()].copy_from_slice(&encoded);
                let decoded = decode_data_runs_strict(&template.bytes[range])?;
                ensure!(
                    decoded.len() == runs.len()
                        && decoded.iter().zip(&runs).all(|(actual, expected)| actual
                            .cluster_offset
                            == expected.cluster_offset
                            && actual.cluster_count == expected.cluster_count
                            && !actual.is_sparse),
                    "runlist round trip changed a mapping"
                );
                protect_record(&mut template.bytes)?;
                (template.bytes, "verified reconstruction of record 0 DATA")
            }
            (false, false) => bail!(
            "neither MFT copy can bootstrap; --reconstruct requires a complete, unambiguous map"
        ),
        };
    let mut edits = Vec::new();
    if !equivalent(&primary, &candidate) {
        edits.push(Edit {
            offset: primary_offset,
            original: primary,
            replacement: candidate.clone(),
        });
    }
    if !equivalent(&mirror, &candidate) {
        ensure!(
            options.fix_mirror,
            "mirror record 0 also needs repair; select --fix-mirror to stage both copies"
        );
        edits.push(Edit {
            offset: mirror_offset,
            original: mirror,
            replacement: candidate,
        });
    }
    verify(Volume::open_with_overlay(
        file.try_clone()?,
        false,
        edits
            .iter()
            .map(|edit| (edit.offset, edit.replacement.clone()))
            .collect(),
    )?)
    .context("validate staged MFT and mirror")?;
    Ok(Plan { edits, method })
}

fn verify_bootstrap(mut volume: Volume) -> Result<()> {
    for number in [0, 1, 2, 3, 5, 6] {
        let record = volume
            .record(number)
            .with_context(|| format!("read bootstrap MFT record {number}"))?;
        ensure!(
            record.header.is_in_use() && record.header.is_base_record(),
            "invalid bootstrap MFT record {number}"
        );
        if number == 5 {
            ensure!(record.header.is_directory(), "NTFS root is not a directory");
        }
    }
    Ok(())
}

fn verify(mut volume: Volume) -> Result<()> {
    let mismatches = mirror_mismatches(&mut volume)?;
    ensure!(
        mismatches.is_empty(),
        "additional MFT mirror records disagree: {mismatches:?}"
    );
    verify_bootstrap(volume)
}

fn equivalent(a: &[u8], b: &[u8]) -> bool {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    match (
        normalized_mirror_record(&mut a),
        normalized_mirror_record(&mut b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn clear_runlist(record: &mut Record) -> Result<std::ops::Range<usize>> {
    let attr = record
        .named(ATTR_DATA, "")?
        .context("missing record 0 DATA")?;
    let desc = attr
        .non_resident
        .as_ref()
        .context("resident record 0 DATA")?;
    let offset = usize::from(desc.data_runs_offset);
    let length = attr.header.length as usize;
    ensure!(
        desc.start_vcn == 0 && offset >= 64 && offset < length,
        "invalid record 0 DATA bounds"
    );
    let start = attr.header.record_offset;
    let range = start + offset..start + length;
    record.bytes[range.clone()].fill(0);
    Ok(range)
}

struct Reconstruction<'a> {
    boot: &'a BootSector,
    block: u64,
    bytes: u64,
    mirror_offset: u64,
    last_vcn: u64,
}

fn reconstruct(
    file: &mut File,
    records: &[ScannedRecord],
    request: &Reconstruction<'_>,
) -> Result<Vec<DataRun>> {
    let boot = request.boot;
    let cs = u64::from(boot.cluster_size);
    let rs = u64::from(boot.mft_record_size);
    let clusters = boot.total_sectors / u64::from(boot.sectors_per_cluster);
    ensure!(
        cs.is_multiple_of(rs) && request.last_vcn < clusters,
        "unsupported reconstruction extent geometry"
    );
    let mirror_end = request.mirror_offset + (4 * rs).max(cs);
    let mut evidence = BTreeMap::new();
    for record in records {
        if record.disk_offset >= request.mirror_offset && record.disk_offset < mirror_end {
            continue;
        }
        let header = crate::parser::mft_record::parse_mft_record_header(&record.raw_data)?;
        // An inferred record number cannot be independent proof of a mapping.
        if header.usa_offset < 48
            || !header.is_in_use()
            || u64::from(header.mft_record_number) != record.mft_record_number
        {
            continue;
        }
        let logical = record
            .mft_record_number
            .checked_mul(rs)
            .context("logical FILE offset overflow")?;
        let vcn = logical / cs;
        if vcn > request.last_vcn {
            continue;
        }
        let lcn = record.disk_offset / cs;
        if logical % cs != record.disk_offset % cs || lcn >= clusters {
            continue;
        }
        let previous = evidence.entry(vcn).or_insert((lcn, record));
        ensure!(
            previous.0 == lcn,
            "competing physical copies for MFT VCN {vcn}"
        );
    }
    let layout: Vec<_> = evidence
        .iter()
        .map(|(&vcn, &(lcn, _))| (vcn, lcn))
        .collect();
    let runs = encode_verified_layout(layout, request.last_vcn, boot.mft_start_cluster, clusters)?;
    let mut raw = vec![0; rs as usize];
    for (_, record) in evidence.into_values() {
        read_source_at(
            file,
            request.block,
            request.bytes,
            record.disk_offset,
            &mut raw,
        )?;
        ensure!(
            Record::parse(raw.clone())?.bytes == record.raw_data,
            "saved MFT reconstruction evidence changed at {:#x}",
            record.disk_offset
        );
    }
    Ok(runs)
}

fn encode_verified_layout(
    layout: impl IntoIterator<Item = (u64, u64)>,
    last_vcn: u64,
    start_lcn: u64,
    volume_clusters: u64,
) -> Result<Vec<DataRun>> {
    ensure!(
        last_vcn < volume_clusters && volume_clusters <= i64::MAX as u64,
        "reconstructed MFT extent exceeds supported volume bounds"
    );
    let mut seen = HashSet::new();
    let mut runs: Vec<DataRun> = Vec::new();
    for (expected, (vcn, lcn)) in layout.into_iter().enumerate() {
        ensure!(
            vcn == expected as u64,
            "missing MFT mapping at VCN {expected}"
        );
        ensure!(
            vcn != 0 || lcn == start_lcn,
            "reconstructed MFT start disagrees with the boot sector"
        );
        ensure!(
            lcn != 0 && lcn < volume_clusters,
            "reconstructed MFT mapping is outside the usable volume clusters"
        );
        ensure!(
            seen.insert(lcn),
            "reconstructed MFT reuses a physical cluster"
        );
        if let Some(last) = runs
            .last_mut()
            .filter(|run| run.cluster_offset + run.cluster_count == lcn)
        {
            last.cluster_count += 1;
        } else {
            runs.push(DataRun {
                cluster_offset: lcn,
                cluster_count: 1,
                is_sparse: false,
            });
        }
    }
    ensure!(
        runs.iter().map(|run| run.cluster_count).sum::<u64>() == last_vcn + 1,
        "reconstruction does not cover the complete record 0 extent"
    );
    Ok(runs)
}

fn write_backup(
    path: &Path,
    source: &crate::scan_cache::SourceIdentity,
    edits: &[Edit],
) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).context("create MFT repair backup")?;
    serde_json::to_writer(&mut file, &(source, edits)).context("serialize MFT repair backup")?;
    file.sync_all().context("sync MFT repair backup")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gap_or_competing_physical_cluster_cannot_be_encoded() {
        assert!(encode_verified_layout([(0, 9), (2, 10)], 2, 9, 20).is_err());
        assert!(encode_verified_layout([(0, 9), (1, 9)], 1, 9, 20).is_err());
        assert!(encode_verified_layout([(0, 17), (1, 18)], 1, 9, 20).is_err());
    }

    #[test]
    fn rejects_an_extent_with_an_unrepresentable_end() {
        assert!(encode_verified_layout([], u64::MAX, 9, 20).is_err());
        assert!(encode_verified_layout([(0, 9)], 0, 9, i64::MAX as u64 + 1).is_err());
        assert!(encode_verified_layout([(0, 9), (1, 20)], 1, 9, 20).is_err());
    }

    #[test]
    fn preserves_short_and_nonadjacent_physical_runs() {
        let runs = encode_verified_layout([(0, 9), (1, 12), (2, 13)], 2, 9, 20).unwrap();
        assert_eq!(
            runs.iter()
                .map(|r| (r.cluster_offset, r.cluster_count))
                .collect::<Vec<_>>(),
            [(9, 1), (12, 2)]
        );
    }

    #[test]
    #[ignore = "run verify/check.sh to generate cases with Dafny and Python"]
    fn dafny_runlist_agrees_with_rust() {
        fn number(fields: &mut std::str::SplitWhitespace<'_>) -> u64 {
            fields.next().unwrap().parse().unwrap()
        }

        fn describe_runs(runs: &[DataRun]) -> Vec<(u64, u64, bool)> {
            runs.iter()
                .map(|run| (run.cluster_offset, run.cluster_count, run.is_sparse))
                .collect()
        }

        let path = std::env::var_os("NTFS_DAFNY_CASES").expect("run verify/check.sh");
        let corpus = fs::read_to_string(path).expect("read Dafny test cases");
        let mut accepted = 0;
        let mut rejected = 0;

        for case in corpus
            .lines()
            .filter_map(|line| line.strip_prefix("MFT-LAYOUT "))
        {
            let mut fields = case.split_whitespace();
            let last_vcn = number(&mut fields);
            let start_lcn = number(&mut fields);
            let volume_clusters = number(&mut fields);
            let layout: Vec<_> = (0..number(&mut fields))
                .map(|_| (number(&mut fields), number(&mut fields)))
                .collect();
            let actual = encode_verified_layout(layout, last_vcn, start_lcn, volume_clusters);

            match fields.next() {
                Some("rejected") => {
                    rejected += 1;
                    assert!(actual.is_err(), "Rust accepted rejected layout {case}");
                }
                Some("accepted") => {
                    accepted += 1;
                    let expected: Vec<_> = (0..number(&mut fields))
                        .map(|_| (number(&mut fields), number(&mut fields), false))
                        .collect();
                    let runs = actual.unwrap_or_else(|err| panic!("Rust rejected {case}: {err}"));
                    assert_eq!(describe_runs(&runs), expected, "layout {case}");
                    let decoded = decode_data_runs_strict(&encode_data_runs(&runs))
                        .unwrap_or_else(|err| panic!("invalid encoded runlist for {case}: {err}"));
                    assert_eq!(describe_runs(&decoded), expected, "encoded layout {case}");
                }
                _ => panic!("invalid Dafny test case {case}"),
            }
            assert!(fields.next().is_none(), "trailing fields in {case}");
        }

        assert!(accepted > 0 && rejected > 0);
        assert_eq!(accepted + rejected, 361);
        println!("Compared {accepted} accepted and {rejected} rejected layouts");
    }
}
