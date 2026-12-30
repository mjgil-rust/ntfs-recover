#[allow(dead_code)]
mod common;

use std::{fs, path::Path, process::Command};

use common::{put16, put64, volume_check_image, Scratch, INDEX, MFT, RECORD};
use serde_json::Value;

fn check(path: &Path, expected_status: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["fsck", "--check", "--json"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected_status),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn checks_a_clean_volume_without_writing() {
    let scratch = Scratch::new();
    let source = scratch.join("clean.img");
    let original = volume_check_image(&source, false, false, false);
    let report = check(&source, 0);
    assert_eq!(report["logfile"]["state"], "empty");
    assert_eq!(report["mft_slots_checked"], 16);
    assert_eq!(report["directories_checked"], 1);
    assert_eq!(report["findings"], serde_json::json!([]));
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn checks_dirty_volume_both_bitmap_directions_and_cross_links() {
    let scratch = Scratch::new();
    let source = scratch.join("dirty.img");
    let original = volume_check_image(&source, true, true, true);
    let report = check(&source, 2);
    assert_eq!(report["dirty"], true);
    assert_eq!(report["logfile"]["state"], "may_need_replay");
    assert_eq!(report["mft_slots_checked"], 16);
    assert!(has(&report, "mft_record_marked_free"), "{report:#}");
    assert!(has(&report, "mft_record_marked_allocated"), "{report:#}");
    assert!(has(&report, "cross_linked_clusters"), "{report:#}");
    assert!(has(&report, "claimed_clusters_marked_free"), "{report:#}");
    assert!(!has(&report, "unclaimed_allocated_clusters"), "{report:#}");
    assert_eq!(fs::read(&source).unwrap(), original);
}

fn check_with_flags(path: &Path, expected_status: i32, extra: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["fsck", "--check", "--json"])
        .args(extra)
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected_status),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn has(report: &Value, kind: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["kind"] == kind)
}

fn repair_bitmap(source: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .arg("repair-bitmap")
        .arg(source)
        .arg("--output")
        .arg(output)
        .output()
        .unwrap()
}

fn replay_journal(source: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .arg("replay-journal")
        .arg(source)
        .arg("--output")
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn refuses_replay_if_restart_pages_disagree() {
    let scratch = Scratch::new();
    let source = scratch.join("uncertain.img");
    let output = scratch.join("fixed.img");
    let mut original = volume_check_image(&source, false, true, false);
    put64(&mut original, 7 * 4096 + 56, 8);
    put16(&mut original, 7 * 4096 + 70, 2);
    fs::write(&source, &original).unwrap();
    let result = replay_journal(&source, &output);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("journal state is indeterminate"));
    assert!(!output.exists());
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn repairs_proven_allocations_on_a_copy_and_preserves_other_bits() {
    let scratch = Scratch::new();
    let source = scratch.join("bitmap.img");
    let output = scratch.join("fixed.img");
    let clean = volume_check_image(&source, false, false, false);
    let bitmap = MFT + 6 * RECORD + 56 + 24;
    let mut damaged = clean.clone();
    damaged[bitmap] ^= 0x80;
    damaged[bitmap + 1] ^= 0x07;
    fs::write(&source, &damaged).unwrap();

    let result = repair_bitmap(&source, &output);
    assert!(result.status.success(), "{result:?}");
    let report = check(&output, 2);
    assert!(!has(&report, "claimed_clusters_marked_free"));
    assert!(has(&report, "unclaimed_allocated_clusters"));
    assert_eq!(fs::read(&source).unwrap(), damaged);
    let repaired = fs::read(&output).unwrap();
    assert_eq!(&repaired[bitmap..bitmap + 2], &[0xff, 0x87]);
    let start = MFT + 6 * RECORD;
    assert_eq!(&repaired[..start], &damaged[..start]);
    assert_eq!(&repaired[start + RECORD..], &damaged[start + RECORD..]);
    let second = repair_bitmap(&output, &scratch.join("second.img"));
    assert!(second.status.success(), "{second:?}");
    assert!(!scratch.join("second.img").exists());
}

#[test]
fn refuses_bitmap_repair_when_ownership_or_journal_is_uncertain() {
    let scratch = Scratch::new();
    let source = scratch.join("unverified.img");
    let output = scratch.join("fixed.img");
    for (pending, conflict) in [(true, false), (false, true)] {
        let original = volume_check_image(&source, false, pending, conflict);
        let result = repair_bitmap(&source, &output);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(!output.exists());
        assert_eq!(fs::read(&source).unwrap(), original);
    }
}

#[test]
fn checks_logfile_independently_of_the_volume_dirty_flag() {
    let scratch = Scratch::new();
    let source = scratch.join("log.img");
    let mut image = volume_check_image(&source, false, true, false);
    let pending = check(&source, 2);
    assert_eq!(pending["dirty"], false);
    assert_eq!(pending["logfile"]["state"], "may_need_replay");
    assert_eq!(pending["allocation_comparison_complete"], false);

    // Only the newer valid restart page needs to mark the log clean.
    put16(&mut image, 8 * MFT + 70, 2);
    fs::write(&source, &image).unwrap();
    let clean = check(&source, 0);
    assert_eq!(clean["logfile"]["state"], "clean");
    assert_eq!(clean["allocation_comparison_complete"], true);

    // A broken older page prevents a clean verdict.
    image[7 * MFT + 510] ^= 0xff;
    fs::write(&source, &image).unwrap();
    let uncertain = check(&source, 2);
    assert_eq!(uncertain["logfile"]["state"], "indeterminate");
    assert_eq!(uncertain["allocation_comparison_complete"], false);
    assert_eq!(fs::read(&source).unwrap(), image);
}

#[test]
fn reports_exact_allocation_ranges_across_bitmap_bytes() {
    let scratch = Scratch::new();
    let source = scratch.join("bitmap.img");
    let mut image = volume_check_image(&source, false, false, false);
    let bitmap = MFT + 6 * RECORD + 56 + 24;
    assert_eq!(&image[bitmap..bitmap + 2], &[0xff, 0x81]);
    // Clear the two $LogFile clusters. Mark two unowned clusters allocated.
    image[bitmap] ^= 0x80;
    image[bitmap + 1] ^= 0x07;
    fs::write(&source, &image).unwrap();
    let report = check(&source, 2);
    assert_eq!(report["allocation_comparison_complete"], true);
    for (kind, range) in [
        (
            "claimed_clusters_marked_free",
            "clusters 7..9 (end exclusive)",
        ),
        (
            "unclaimed_allocated_clusters",
            "clusters 9..11 (end exclusive)",
        ),
    ] {
        assert_eq!(report["finding_counts"][kind], 1, "{report:#}");
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| { finding["kind"] == kind && finding["detail"] == range }),
            "{report:#}"
        );
    }
    assert_eq!(fs::read(&source).unwrap(), image);
}

#[test]
fn never_treats_ambiguous_restart_pages_as_clean() {
    let scratch = Scratch::new();
    let source = scratch.join("restart-pages.img");
    let pending = volume_check_image(&source, false, true, false);
    let older = 7 * 4096;
    let newer = 8 * 4096;

    for (name, first_lsn, first_clean, second_clean, state) in [
        ("newer pending", 7, true, false, "may_need_replay"),
        ("first page newest", 9, false, true, "may_need_replay"),
        ("equal positions disagree", 8, true, false, "indeterminate"),
    ] {
        let mut image = pending.clone();
        put64(&mut image, older + 56, first_lsn);
        put16(&mut image, older + 70, if first_clean { 2 } else { 0 });
        put16(&mut image, newer + 70, if second_clean { 2 } else { 0 });
        fs::write(&source, &image).unwrap();
        let report = check(&source, 2);
        assert_eq!(report["logfile"]["state"], state, "{name}: {report:#}");
        assert_eq!(report["allocation_comparison_complete"], false, "{name}");
        assert_eq!(fs::read(&source).unwrap(), image, "{name}");
    }
}

#[test]
fn scans_remaining_metadata_with_a_bad_index_or_mft_bitmap() {
    let scratch = Scratch::new();
    let source = scratch.join("metadata.img");
    let mut image = volume_check_image(&source, false, false, false);
    image[INDEX] ^= 0xff;
    fs::write(&source, &image).unwrap();
    // The shared helper removes the MFT bitmap without changing the MFT's DATA.
    common::remove_mft_bitmap(&source);
    let original = fs::read(&source).unwrap();
    let report = check(&source, 2);
    assert_eq!(report["mft_slots_checked"], 16);
    assert_eq!(report["directories_checked"], 1);
    for kind in [
        "mft_bitmap_unavailable",
        "mft_mirror_mismatch",
        "directory_index_unavailable",
    ] {
        assert!(has(&report, kind), "{report:#}");
    }
    assert_eq!(report["allocation_comparison_complete"], false);
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn reports_missing_index_links_and_stale_parent_generations() {
    let scratch = Scratch::new();
    let source = scratch.join("backlinks.img");
    let mut image = volume_check_image(&source, false, false, false);
    // Change each FILE_NAME key while leaving its indexed key untouched.
    let file_name = |record| MFT + record * RECORD + 56 + 24;
    put16(&mut image, file_name(8) + 66, 'S' as u16);
    put16(&mut image, file_name(10) + 6, 3);
    fs::write(&source, &image).unwrap();
    let report = check(&source, 2);
    assert!(has(&report, "missing index entry"), "{report:#}");
    assert!(has(&report, "invalid_file_name_parent"), "{report:#}");
    assert_eq!(fs::read(&source).unwrap(), image);
}

#[test]
#[ignore = "run tests/check_journal_sample.sh with ntfsrecover, ntfscat, and ntfsls installed"]
fn compares_real_journal_checkpoints_with_ntfsrecover() {
    fn oracle(program: &str, args: &[&str], path: &Path) -> Vec<u8> {
        let output = Command::new(program).args(args).arg(path).output().unwrap();
        assert!(
            output.status.success(),
            "{program}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        output.stdout
    }

    fn manifest(image: &Path, count: u8) -> Vec<Vec<u8>> {
        let listed = String::from_utf8(oracle("ntfsls", &[], image)).unwrap();
        let mut listed: Vec<_> = listed.lines().collect();
        listed.sort_unstable();
        let files: Vec<_> = (1..=count).map(|i| format!("file{i}.txt")).collect();
        let mut names = vec!["$RECYCLE.BIN"];
        names.extend(files.iter().map(String::as_str));
        assert_eq!(listed, names);
        files
            .iter()
            .map(|file| {
                // ntfscat expects the image before the path within the filesystem.
                let captured = Command::new("ntfscat")
                    .arg(image)
                    .arg(format!("/{file}"))
                    .output()
                    .unwrap();
                assert!(
                    captured.status.success(),
                    "{file}: {}",
                    String::from_utf8_lossy(&captured.stderr)
                );
                captured.stdout
            })
            .collect()
    }

    let scratch = Scratch::new();
    let source = scratch.join("pending.img");
    let fixture =
        std::env::var_os("NTFS_JOURNAL_SAMPLE").expect("run tests/check_journal_sample.sh");
    let pending = fs::read(fixture).unwrap();
    fs::write(&source, &pending).unwrap();
    let report = check(&source, 2);
    assert_eq!(report["dirty"], false);
    assert_eq!(report["logfile"]["state"], "may_need_replay");
    assert_eq!(report["allocation_comparison_complete"], false);
    let contents = manifest(&source, 8);
    assert_eq!(fs::read(&source).unwrap(), pending);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let failing_tool = scratch.join("ntfsrecover");
        fs::write(
            &failing_tool,
            "#!/bin/sh\nprintf failure > \"$2\"\nexit 7\n",
        )
        .unwrap();
        fs::set_permissions(&failing_tool, fs::Permissions::from_mode(0o700)).unwrap();
        let path = std::env::join_paths(
            std::iter::once(failing_tool.parent().unwrap().to_owned()).chain(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
            ),
        )
        .unwrap();
        let output = scratch.join("failed.img");
        let result = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
            .env("PATH", path)
            .arg("replay-journal")
            .arg(&source)
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("ntfsrecover failed"));
        assert!(!output.exists());
        assert!(fs::read(&source).unwrap() == pending);
    }

    let output = scratch.join("replayed.img");
    let result = replay_journal(&source, &output);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(check(&output, 0)["logfile"]["state"], "clean");
    assert!(manifest(&output, 8) == contents);
    let clean_bytes = fs::read(&output).unwrap();
    let second = scratch.join("already-clean.img");
    assert!(replay_journal(&output, &second).status.success());
    assert!(!second.exists());
    assert_eq!(fs::read(&output).unwrap(), clean_bytes);

    // The sample contains a pending checkpoint and historical file transactions.
    // Play each scenario on a fresh copy with the independent NTFS-3G driver tool.
    for (case, args, count, unchanged) in [
        ("sync pending checkpoint", &[][..], 8, 8),
        ("undo historical file creation", &["-u", "3"][..], 4, 4),
        ("redo historical file creation", &["-p", "3"][..], 8, 4),
    ] {
        let image = scratch.join("oracle.img");
        fs::write(&image, &pending).unwrap();
        oracle("ntfsrecover", args, &image);
        let report = check(&image, 0);
        assert_eq!(report["logfile"]["state"], "clean", "{case}");
        assert_eq!(report["allocation_comparison_complete"], true, "{case}");
        // The historical redo reconstructs names and metadata. Compare data
        // only for the files that survived the historical undo.
        let observed = manifest(&image, count);
        assert!(
            observed[..unchanged] == contents[..unchanged],
            "{case}: existing file contents changed"
        );
    }
    assert_eq!(fs::read(source).unwrap(), pending);
}

fn cached_check(path: &Path, cache: &Path, expected_status: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["fsck", "--check", "--json", "--cache"])
        .arg(cache)
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected_status),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn fsck_cache_serves_repeated_checks_without_rereading_the_source() {
    let scratch = Scratch::new();
    let source = scratch.join("clean.img");
    let cache = scratch.join("reads.cache");
    volume_check_image(&source, false, false, false);
    let first = cached_check(&source, &cache, 0);
    assert_eq!(first["findings"], serde_json::json!([]));
    assert!(fs::metadata(&cache).unwrap().len() > 0);

    // Change an MFT record fsck reads but that is not part of the source identity.
    let mut disk = fs::read(&source).unwrap();
    put16(&mut disk, MFT + 8 * RECORD + 22, 0);
    fs::write(&source, &disk).unwrap();

    let cached = cached_check(&source, &cache, 0);
    assert_eq!(cached["findings"], serde_json::json!([]));
    let fresh = check(&source, 2);
    assert!(has(&fresh, "mft_record_marked_allocated"), "{fresh:#}");
}

#[test]
fn fsck_cache_refuses_a_changed_source_volume() {
    let scratch = Scratch::new();
    let source = scratch.join("clean.img");
    let cache = scratch.join("reads.cache");
    volume_check_image(&source, false, false, false);
    cached_check(&source, &cache, 0);

    let mut disk = fs::read(&source).unwrap();
    put64(&mut disk, 72, 0x1111222233334444);
    fs::write(&source, &disk).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["fsck", "--check", "--json", "--cache"])
        .arg(&cache)
        .arg(&source)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cache"), "{stderr}");
}

#[test]
fn diag_unclaimed_reports_unreferenced_allocated_clusters() {
    let scratch = Scratch::new();
    let source = scratch.join("unclaimed.img");
    let mut image = volume_check_image(&source, false, false, false);
    // Mark free cluster 10 allocated in $Bitmap without any metadata owner.
    let bitmap = MFT + 6 * RECORD + 56 + 24;
    image[bitmap + 1] |= 1 << 2;
    fs::write(&source, &image).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["diag-unclaimed"])
        .arg(&source)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["unclaimed"]["ranges"], 1, "{report:#}");
    assert_eq!(report["unclaimed"]["list"][0]["start"], 10, "{report:#}");
    assert_eq!(report["referenced_ranges"], 0, "{report:#}");
    assert_eq!(
        report["unclaimed"]["list"][0]["references"],
        serde_json::json!([])
    );
}

#[test]
fn reports_unordered_index_entries_without_writing() {
    let scratch = Scratch::new();
    let source = scratch.join("unordered-index.img");
    common::clean_volume_with_upcase(&source);
    let clean = check(&source, 0);
    assert_eq!(clean["findings"], serde_json::json!([]));
    common::reverse_index_entries(&source, common::INDEX);
    let original = fs::read(&source).unwrap();
    let report = check(&source, 2);
    assert!(
        has(&report, "unordered_index_entry"),
        "{report:#}"
    );
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn reports_unordered_mft_attributes_without_writing() {
    let scratch = Scratch::new();
    let source = scratch.join("unordered-attrs.img");
    volume_check_image(&source, false, false, false);
    common::swap_first_two_attributes(&source, 5);
    let original = fs::read(&source).unwrap();
    let report = check(&source, 2);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["kind"] == "unordered_mft_attributes"
                && finding["record"] == 5),
        "{report:#}"
    );
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn reports_unordered_attributes_on_non_directory_records() {
    let scratch = Scratch::new();
    let source = scratch.join("unordered-attrs-record8.img");
    volume_check_image(&source, false, false, false);
    common::swap_first_two_attributes(&source, 8);
    let original = fs::read(&source).unwrap();
    let report = check(&source, 2);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["kind"] == "unordered_mft_attributes"
                && finding["record"] == 8),
        "{report:#}"
    );
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn reports_malformed_attribute_list_as_unavailable_directory_index() {
    let scratch = Scratch::new();
    let source = scratch.join("bad-attribute-list.img");
    volume_check_image(&source, false, false, false);
    common::move_directory_index_to_extension(&source);

    let mut disk = fs::read(&source).unwrap();
    let record = MFT + 5 * RECORD;
    let mut pos = usize::from(u16::from_le_bytes([disk[record + 20], disk[record + 21]]));
    loop {
        let kind = u32::from_le_bytes(disk[record + pos..record + pos + 4].try_into().unwrap());
        if kind == 0x20 {
            break;
        }
        let length = u32::from_le_bytes(disk[record + pos + 4..record + pos + 8].try_into().unwrap());
        assert!(length > 0);
        pos += length as usize;
    }
    let content_offset = usize::from(u16::from_le_bytes([
        disk[record + pos + 20],
        disk[record + pos + 21],
    ]));
    let list = record + pos + content_offset;
    // Unaligned entry length 27: accepted by the lenient parser, rejected by
    // the strict attribute-list parser used for directory metadata.
    put16(&mut disk, list + 4, 27);
    fs::write(&source, &disk).unwrap();
    let original = fs::read(&source).unwrap();
    let report = check(&source, 2);
    assert!(
        has(&report, "directory_index_unavailable"),
        "{report:#}"
    );
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn accepts_repeated_attribute_types_in_non_decreasing_order() {
    let scratch = Scratch::new();
    let source = scratch.join("hardlink-attrs.img");
    common::image_with_hard_link(&source, true);
    let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["fsck", "--check", "--json"])
        .arg(&source)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        !has(&report, "unordered_mft_attributes"),
        "two FILE_NAME attributes with the same type must not be unordered: {report:#}"
    );
}

#[test]
fn corrupt_upcase_table_falls_back_without_ignoring_invalid_input() {
    let scratch = Scratch::new();
    let source = scratch.join("bad-upcase.img");
    common::clean_volume_with_upcase(&source);
    let clean = check(&source, 0);
    assert_eq!(clean["findings"], serde_json::json!([]));

    let mut disk = fs::read(&source).unwrap();
    // Corrupt the $UpCase entry for 'a' (0x61): the table is no longer a valid
    // Windows ASCII upcase mapping, so the checker must fall back to ASCII
    // folding instead of using the broken table.
    let table = 16 * 4096;
    put16(&mut disk, table + 0x61 * 2, 0);
    fs::write(&source, &disk).unwrap();
    let report = check(&source, 0);
    assert_eq!(report["findings"], serde_json::json!([]));
    assert_eq!(fs::read(&source).unwrap(), disk);
}

#[test]
fn backup_boot_sector_check_is_opt_in() {
    let scratch = Scratch::new();
    let source = scratch.join("backup-opt-in.img");
    volume_check_image(&source, false, false, false);
    common::corrupt_backup_boot_sector(&source);
    let original = fs::read(&source).unwrap();

    // Default checker stays Windows-compatible: backup mismatch is ignored.
    let default = check(&source, 0);
    assert!(!has(&default, "backup_boot_sector_mismatch"), "{default:#}");
    assert_eq!(fs::read(&source).unwrap(), original);

    // Explicit opt-in reports the finding without writing.
    let opt_in = check_with_flags(&source, 2, &["--check-backup-boot"]);
    assert!(has(&opt_in, "backup_boot_sector_mismatch"), "{opt_in:#}");
    assert_eq!(fs::read(&source).unwrap(), original);
}

#[test]
fn backup_boot_sector_check_accepts_matching_sector() {
    let scratch = Scratch::new();
    let source = scratch.join("backup-matching.img");
    volume_check_image(&source, false, false, false);
    let report = check_with_flags(&source, 0, &["--check-backup-boot"]);
    assert!(!has(&report, "backup_boot_sector_mismatch"), "{report:#}");
}

#[test]
fn backup_boot_sector_check_is_opt_in_for_unavailable_sector() {
    let scratch = Scratch::new();
    let source = scratch.join("backup-missing.img");
    let mut disk = volume_check_image(&source, false, false, false);
    let sector = usize::from(u16::from_le_bytes([disk[11], disk[12]]));
    let total = u64::from_le_bytes(disk[40..48].try_into().unwrap()) as usize;
    disk.truncate(total * sector);
    fs::write(&source, &disk).unwrap();
    let original = fs::read(&source).unwrap();

    let default = check(&source, 0);
    assert!(!has(&default, "backup_boot_sector_mismatch"), "{default:#}");
    let opt_in = check_with_flags(&source, 2, &["--check-backup-boot"]);
    assert!(has(&opt_in, "backup_boot_sector_mismatch"), "{opt_in:#}");
    assert_eq!(fs::read(&source).unwrap(), original);
}
