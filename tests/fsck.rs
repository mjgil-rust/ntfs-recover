#[allow(dead_code)]
mod common;

use std::{fs, path::Path, process::Command};

use common::{put16, volume_check_image, Scratch, INDEX, MFT, RECORD};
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

fn has(report: &Value, kind: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["kind"] == kind)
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
fn reports_unclaimed_allocations_with_a_clean_journal() {
    let scratch = Scratch::new();
    let source = scratch.join("unclaimed.img");
    let mut image = volume_check_image(&source, false, false, false);
    image[MFT + 6 * RECORD + 56 + 24 + 1] |= 0b0110;
    fs::write(&source, &image).unwrap();
    let report = check(&source, 2);
    assert!(has(&report, "unclaimed_allocated_clusters"), "{report:#}");
    assert_eq!(report["allocation_comparison_complete"], true);
    assert_eq!(report["finding_counts"]["unclaimed_allocated_clusters"], 1);
    assert_eq!(fs::read(&source).unwrap(), image);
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
