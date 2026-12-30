#[allow(dead_code)]
mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use common::{inject_stale_alias, Scratch};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(args)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn format_image(image: &Path) {
    if Command::new("mkntfs").arg("--version").output().is_err() {
        return;
    }
    fs::File::create(image)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let result = Command::new("mkntfs")
        .args(["-F", "-Q", "-s", "512", "-c", "4096", path(image)])
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", text(&result));
}

#[test]
fn repair_all_plans_and_rebuilds_a_stale_index_on_an_image() {
    if !Path::new("/opt/homebrew/sbin/mkntfs").exists()
        && Command::new("mkntfs").arg("--version").output().is_err()
    {
        return;
    }
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let payload = scratch.join("payload.txt");
    let fixed = scratch.join("fixed.img");
    let backup = scratch.join("backup.json");

    format_image(&input);
    if !input.exists() {
        return;
    }
    fs::write(&payload, b"repair-all oracle\n").unwrap();
    let copied = Command::new("ntfscp")
        .args([path(&input), path(&payload), "/Keep.txt"])
        .output()
        .unwrap();
    assert!(copied.status.success(), "{}", text(&copied));
    inject_stale_alias(&input);
    let damaged = fs::read(&input).unwrap();

    let dry = run(&["repair-all", path(&input), "--json"]);
    assert!(dry.status.success(), "{}", text(&dry));
    let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(plan["dry_run"], true);
    assert!(plan["planned_edits"].as_u64().unwrap() > 0);
    assert_eq!(fs::read(&input).unwrap(), damaged);

    let apply = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
        "--backup",
        path(&backup),
    ]);
    assert!(apply.status.success(), "{}", text(&apply));
    let check = run(&["fsck", "--check", path(&fixed), "--json"]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), damaged);
    assert!(!text(&apply).contains("Hush.txt"));

    let in_place = scratch.join("in-place.img");
    fs::write(&in_place, &damaged).unwrap();
    let refused = run(&["repair-all", path(&in_place), "--execute"]);
    assert!(!refused.status.success());
    assert!(text(&refused).contains("--backup"));
    let no_confirm = run(&["repair-all", path(&in_place), "--execute", "--no-backup"]);
    assert!(!no_confirm.status.success());
    assert!(text(&no_confirm).contains("--yes-no-backup"));

    let backup_path = scratch.join("in-place-backup.json");
    let applied = run(&[
        "repair-all",
        path(&in_place),
        "--execute",
        "--backup",
        path(&backup_path),
    ]);
    assert!(applied.status.success(), "{}", text(&applied));
    let restored = run(&[
        "restore-repair",
        path(&in_place),
        "--backup",
        path(&backup_path),
    ]);
    assert!(restored.status.success(), "{}", text(&restored));
    assert_eq!(fs::read(&in_place).unwrap(), damaged);
}

#[test]
fn repair_all_clears_dirty_flag_when_logfile_is_unverified() {
    let scratch = Scratch::new();
    let input = scratch.join("dirty.img");
    let fixed = scratch.join("dirty-fixed.img");
    let original = common::volume_check_image(&input, true, false, false);
    let preflight = run(&["fsck", "--check", path(&input), "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&preflight.stdout).unwrap();
    assert_eq!(report["dirty"], true, "{report:#}");

    let refused = run(&["repair-all", path(&input)]);
    assert_eq!(refused.status.code(), Some(2), "{}", text(&refused));
    assert!(
        text(&refused).contains("logfile_unverified"),
        "{}",
        text(&refused)
    );

    let plan = run(&[
        "repair-all",
        path(&input),
        "--allow-unverified-log",
        "--json",
    ]);
    assert!(plan.status.success(), "{}", text(&plan));
    let planned: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert!(
        planned["planned_edits"].as_u64().unwrap() > 0,
        "{planned:#}"
    );
    assert_eq!(fs::read(&input).unwrap(), original);

    let execute = run(&[
        "repair-all",
        path(&input),
        "--allow-unverified-log",
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed)]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), original);
    assert_ne!(fs::read(&fixed).unwrap(), original);
}

#[test]
fn repair_all_repairs_claimed_clusters_marked_free() {
    let scratch = Scratch::new();
    let input = scratch.join("bitmap.img");
    let fixed = scratch.join("bitmap-fixed.img");
    let original = common::volume_check_image(&input, false, false, false);
    let mut damaged = original.clone();
    let bitmap = common::MFT + 6 * common::RECORD + 56 + 24;
    damaged[bitmap] &= !0x80;
    fs::write(&input, &damaged).unwrap();
    let preflight = run(&["fsck", "--check", path(&input), "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&preflight.stdout).unwrap();
    assert!(
        report["finding_counts"]
            .as_object()
            .unwrap()
            .contains_key("claimed_clusters_marked_free"),
        "{report:#}"
    );
    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let fixed_bytes = fs::read(&fixed).unwrap();
    assert_eq!(
        &fixed_bytes[bitmap..bitmap + 2],
        &original[bitmap..bitmap + 2]
    );
    let check = run(&["fsck", "--check", path(&fixed)]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repair_all_keep_first_sparsifies_the_later_cross_linked_claim() {
    let scratch = Scratch::new();
    let input = scratch.join("cross.img");
    let fixed = scratch.join("cross-fixed.img");
    common::volume_check_image(&input, false, false, false);
    common::cross_link_index_cluster(&input);
    let original = fs::read(&input).unwrap();

    let preflight = run(&["fsck", "--check", path(&input), "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&preflight.stdout).unwrap();
    assert!(
        report["finding_counts"]
            .as_object()
            .unwrap()
            .contains_key("cross_linked_clusters"),
        "{report:#}"
    );
    let blocked = run(&["repair-all", path(&input)]);
    assert_eq!(blocked.status.code(), Some(2), "{}", text(&blocked));
    assert!(
        text(&blocked).contains("cross_linked_clusters"),
        "{}",
        text(&blocked)
    );

    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
        "--cross-link-policy",
        "keep-first",
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed), "--json"]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn repair_all_can_release_unclaimed_allocations_only_with_flag() {
    let scratch = Scratch::new();
    let input = scratch.join("unclaimed.img");
    let fixed = scratch.join("unclaimed-fixed.img");
    let original = common::volume_check_image(&input, false, false, false);
    let mut damaged = original.clone();
    let bitmap = common::MFT + 6 * common::RECORD + 56 + 24;
    damaged[bitmap] ^= 0x80;
    damaged[bitmap + 1] ^= 0x07;
    fs::write(&input, &damaged).unwrap();

    let blocked = run(&["repair-all", path(&input)]);
    assert_eq!(blocked.status.code(), Some(2), "{}", text(&blocked));
    assert!(
        text(&blocked).contains("unclaimed_allocated_clusters"),
        "{}",
        text(&blocked)
    );

    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
        "--release-unclaimed",
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed)]);
    assert!(check.status.success(), "{}", text(&check));
    let fixed_bytes = fs::read(&fixed).unwrap();
    assert_eq!(
        &fixed_bytes[bitmap..bitmap + 2],
        &original[bitmap..bitmap + 2]
    );
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repair_all_rebuilds_index_extents_listed_in_directory_attribute_list() {
    let scratch = Scratch::new();
    let input = scratch.join("attrlist.img");
    let fixed = scratch.join("attrlist-fixed.img");
    common::move_directory_index_to_extension(&input);
    let mut damaged = fs::read(&input).unwrap();
    // Break the INDX signature in the extension-owned allocation stream.
    damaged[common::INDEX] = b'X';
    fs::write(&input, &damaged).unwrap();

    let preflight = run(&["fsck", "--check", path(&input), "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&preflight.stdout).unwrap();
    assert!(
        report["finding_counts"]
            .as_object()
            .unwrap()
            .contains_key("directory_index_unavailable"),
        "{report:#}"
    );
    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed), "--json"]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repair_all_quarantine_copy_reallocates_the_later_cross_linked_claim() {
    let scratch = Scratch::new();
    let input = scratch.join("cross-copy.img");
    let fixed = scratch.join("cross-copy-fixed.img");
    common::volume_check_image(&input, false, false, false);
    common::cross_link_index_cluster(&input);
    let original = fs::read(&input).unwrap();
    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
        "--cross-link-policy",
        "quarantine-copy",
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed), "--json"]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn repair_all_quarantine_copy_moves_the_index_when_the_later_run_list_cannot_grow() {
    let scratch = Scratch::new();
    let input = scratch.join("cross-copy-full.img");
    let fixed = scratch.join("cross-copy-fixed.img");
    let backup = scratch.join("cross-copy-backup.json");
    common::cross_link_with_full_later_record(&input);
    let original = fs::read(&input).unwrap();

    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
        "--backup",
        path(&backup),
        "--cross-link-policy",
        "quarantine-copy",
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed), "--json"]);
    assert!(check.status.success(), "{}", text(&check));
    let backup_json: serde_json::Value = serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
    let bitmap_edits: Vec<_> = backup_json["edits"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edit| edit["phase"] == "cluster-bitmap")
        .collect();
    assert_eq!(bitmap_edits.len(), 1);
    assert_eq!(bitmap_edits[0]["original"].as_array().unwrap().len(), 4096);

    let repaired = fs::read(&fixed).unwrap();
    let later = common::MFT + 8 * common::RECORD;
    assert_eq!(
        repaired[later..later + common::RECORD],
        original[later..later + common::RECORD],
    );
    assert_eq!(
        repaired[common::INDEX..common::INDEX + 4096],
        original[common::INDEX..common::INDEX + 4096],
    );
    let restored = run(&["restore-repair", path(&fixed), "--backup", path(&backup)]);
    assert!(restored.status.success(), "{}", text(&restored));
    assert_eq!(fs::read(&fixed).unwrap(), original);

    let mut damaged = original;
    damaged[common::INDEX] = 0;
    fs::write(&input, damaged).unwrap();
    let dry = run(&[
        "repair-all",
        path(&input),
        "--cross-link-policy",
        "quarantine-copy",
        "--json",
    ]);
    assert_eq!(dry.status.code(), Some(2), "{}", text(&dry));
    let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert!(plan["phases"]["directory-index"].is_null(), "{}", text(&dry));
    assert!(
        text(&dry).contains("index rebuild touches cross-linked clusters"),
        "{}",
        text(&dry)
    );
}

#[test]
fn repair_all_grows_the_index_root_and_sets_the_shifted_bitmap() {
    let scratch = Scratch::new();
    let input = scratch.join("bad-child.img");
    let fixed = scratch.join("fixed-child.img");
    let cache = scratch.join("diagnostics.cache");
    common::index_with_bad_child_and_later_slot(&input);

    let before = run(&["fsck", "--check", path(&input)]);
    assert_eq!(before.status.code(), Some(2), "{}", text(&before));
    assert!(text(&before).contains("index child VCN 3 points outside allocated blocks"));
    let dry = run(&["repair-all", path(&input), "--json"]);
    assert!(dry.status.success(), "{}", text(&dry));
    let execute = run(&["repair-all", path(&input), "--execute", "--output", path(&fixed)]);
    assert!(execute.status.success(), "{}", text(&execute));

    let diagnostic = run(&[
        "diag-index", path(&fixed), "--record", "5", "--cache", path(&cache), "--json",
    ]);
    assert!(diagnostic.status.success(), "{}", text(&diagnostic));
    assert!(cache.exists());
    let json: serde_json::Value = serde_json::from_slice(&diagnostic.stdout).unwrap();
    assert_eq!(json["records"][0]["bitmap_slots"], serde_json::json!([0, 1]));
    assert_eq!(json["records"][0]["root"]["children_list"], serde_json::json!([0, 1]));
}

#[test]
fn repair_all_reports_pending_journal_replay_in_dry_run() {
    let scratch = Scratch::new();
    let input = scratch.join("pending.img");
    common::volume_check_image(&input, false, true, false);
    let original = fs::read(&input).unwrap();
    let dry = run(&["repair-all", path(&input)]);
    assert_eq!(dry.status.code(), Some(2), "{}", text(&dry));
    assert!(
        text(&dry).contains("pending NTFS journal replay"),
        "{}",
        text(&dry)
    );
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn repair_all_in_place_updates_the_read_cache_after_edits() {
    let scratch = Scratch::new();
    let input = scratch.join("cached.img");
    let cache = scratch.join("reads.cache");
    let backup = scratch.join("backup.json");
    common::volume_check_image(&input, true, false, false);
    // Corrupt $MFTMirr record 0 so mirror repair changes the source identity.
    let mut disk = fs::read(&input).unwrap();
    disk[5 * 4096 + 22] ^= 1;
    fs::write(&input, &disk).unwrap();
    let preflight = run(&[
        "fsck",
        "--check",
        "--json",
        "--cache",
        path(&cache),
        path(&input),
    ]);
    assert_eq!(preflight.status.code(), Some(2), "{}", text(&preflight));

    let execute = run(&[
        "repair-all",
        path(&input),
        "--allow-unverified-log",
        "--execute",
        "--backup",
        path(&backup),
        "--cache",
        path(&cache),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let cached = run(&[
        "fsck",
        "--check",
        "--json",
        "--cache",
        path(&cache),
        path(&input),
    ]);
    assert!(cached.status.success(), "{}", text(&cached));

    // A later change outside the cached identity is not observed from the cache.
    let mut disk = fs::read(&input).unwrap();
    common::put16(&mut disk, common::MFT + 8 * common::RECORD + 22, 0);
    fs::write(&input, &disk).unwrap();
    let stale = run(&[
        "fsck",
        "--check",
        "--json",
        "--cache",
        path(&cache),
        path(&input),
    ]);
    assert!(stale.status.success(), "{}", text(&stale));
    let fresh = run(&["fsck", "--check", path(&input)]);
    assert_eq!(fresh.status.code(), Some(2), "{}", text(&fresh));
}

#[test]
fn repair_all_caches_parsed_directory_indexes() {
    let scratch = Scratch::new();
    let input = scratch.join("parent.img");
    let cache = scratch.join("reads.cache");
    let sidecar = scratch.join("reads.cache.index");
    let mut image = common::volume_check_image(&input, false, false, false);
    let file_name = |record: usize| common::MFT + record * common::RECORD + 56 + 24;
    // Point record 10's parent at a dead directory, so only a live directory
    // index entry can prove the real parent during inference.
    common::put64(&mut image, file_name(10), 9u64 | (1u64 << 48));
    fs::write(&input, &image).unwrap();

    let first = run(&["repair-all", path(&input), "--json", "--cache", path(&cache)]);
    let plan: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert!(
        plan["phases"]["file-name-parent"]["edits"].as_u64().unwrap() > 0,
        "{}",
        text(&first)
    );
    assert!(sidecar.exists(), "{}", text(&first));

    // Break the directory index entry that proves record 10's parent.
    let mut damaged = fs::read(&input).unwrap();
    let needle: Vec<u8> = "Other.txt"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let index_end = common::INDEX + 4096;
    let pos = common::INDEX
        + damaged[common::INDEX..index_end]
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("Other.txt index entry");
    damaged[pos + 2] ^= 0x01;
    fs::write(&input, &damaged).unwrap();

    // Drop only the read cache: the index sidecar still serves the parsed root
    // entries even though the rebuilt read cache now sees the changed index.
    fs::remove_file(&cache).unwrap();
    let cached = run(&["repair-all", path(&input), "--json", "--cache", path(&cache)]);
    let cached_plan: serde_json::Value = serde_json::from_slice(&cached.stdout).unwrap();
    assert!(
        cached_plan["phases"]["file-name-parent"]["edits"]
            .as_u64()
            .unwrap()
            > 0,
        "{}",
        text(&cached)
    );
    let fresh = run(&["repair-all", path(&input), "--json"]);
    let fresh_plan: serde_json::Value = serde_json::from_slice(&fresh.stdout).unwrap();
    assert!(
        fresh_plan["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocked| blocked["kind"] == "invalid_file_name_parent"),
        "{}",
        text(&fresh)
    );
}


#[test]
fn repair_all_sets_empty_index_bitmap_from_root_children() {
    let scratch = Scratch::new();
    let input = scratch.join("empty-bitmap.img");
    let fixed = scratch.join("empty-bitmap-fixed.img");
    common::move_directory_index_to_extension(&input);
    let mut disk = fs::read(&input).unwrap();
    // Zero the resident $I30 bitmap (0xb0) in extension record 11.
    let record = common::MFT + 11 * common::RECORD;
    let mut pos = record + 56;
    let mut patched = false;
    while pos + 16 <= record + common::RECORD {
        let kind = u32::from_le_bytes(disk[pos..pos + 4].try_into().unwrap());
        let len = u32::from_le_bytes(disk[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if kind == 0xffff_ffff || len < 16 {
            break;
        }
        if kind == 0xb0 {
            let content_off = u16::from_le_bytes(disk[pos + 20..pos + 22].try_into().unwrap()) as usize;
            disk[pos + content_off] = 0;
            patched = true;
            break;
        }
        pos += len;
    }
    assert!(patched, "bitmap attribute found");
    fs::write(&input, &disk).unwrap();
    let broken = run(&["fsck", "--check", path(&input)]);
    assert_eq!(broken.status.code(), Some(2), "{}", text(&broken));
    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let clean = run(&["fsck", "--check", path(&fixed)]);
    assert!(clean.status.success(), "{}", text(&clean));
}

#[test]
fn repair_all_orphan_detach_policy_detaches_unprovable_parent_records() {
    let scratch = Scratch::new();
    let input = scratch.join("orphan.img");
    let fixed = scratch.join("orphan-fixed.img");
    let mut image = common::volume_check_image_with_missing(&input, false, false, false, true);
    let file_name = |record: usize| common::MFT + record * common::RECORD + 56 + 24;
    // Point record 10's parent at a dead directory; its root index entry is
    // absent (missing=true), so no live directory can prove a parent.
    common::put64(&mut image, file_name(10), 9u64 | (1u64 << 48));
    fs::write(&input, &image).unwrap();

    let report = run(&["repair-all", path(&input), "--json"]);
    let plan: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert!(
        plan["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocked| blocked["kind"] == "invalid_file_name_parent"),
        "{}",
        text(&report)
    );

    let dry_detach = run(&["repair-all", path(&input), "--json", "--orphan-policy", "detach"]);
    let detach_plan: serde_json::Value = serde_json::from_slice(&dry_detach.stdout).unwrap();
    assert!(
        detach_plan["phases"]["orphan-detach"]["edits"]
            .as_u64()
            .unwrap()
            > 0,
        "{}",
        text(&dry_detach)
    );
    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
        "--orphan-policy",
        "detach",
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let clean = run(&["fsck", "--check", path(&fixed)]);
    assert!(clean.status.success(), "{}", text(&clean));
}

#[test]
fn repair_all_rebuilds_an_unordered_directory_index() {
    let scratch = Scratch::new();
    let input = scratch.join("unordered-index.img");
    let fixed = scratch.join("unordered-index-fixed.img");
    common::clean_volume_with_upcase(&input);
    common::reverse_index_entries(&input, common::INDEX);
    let damaged = fs::read(&input).unwrap();

    let preflight = run(&["fsck", "--check", path(&input), "--json"]);
    assert_eq!(preflight.status.code(), Some(2), "{}", text(&preflight));
    let report: serde_json::Value = serde_json::from_slice(&preflight.stdout).unwrap();
    assert!(
        report["finding_counts"]
            .as_object()
            .unwrap()
            .contains_key("unordered_index_entry"),
        "{report:#}"
    );

    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    let check = run(&["fsck", "--check", path(&fixed)]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repair_all_blocks_unordered_mft_attributes() {
    let scratch = Scratch::new();
    let input = scratch.join("unordered-attrs.img");
    let fixed = scratch.join("unordered-attrs-fixed.img");
    common::volume_check_image(&input, false, false, false);
    common::swap_first_two_attributes(&input, 5);
    let damaged = fs::read(&input).unwrap();

    let dry = run(&["repair-all", path(&input), "--json"]);
    assert_eq!(dry.status.code(), Some(2), "{}", text(&dry));
    let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert!(
        plan["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocked| blocked["kind"] == "unordered_mft_attributes"),
        "{plan:#}"
    );
    assert_eq!(fs::read(&input).unwrap(), damaged);

    let execute = run(&[
        "repair-all",
        path(&input),
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(!execute.status.success(), "{}", text(&execute));
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repair_all_rejects_unknown_orphan_policy() {
    let scratch = Scratch::new();
    let input = scratch.join("bad-orphan-policy.img");
    let original = common::volume_check_image(&input, false, false, false);
    let output = run(&[
        "repair-all",
        path(&input),
        "--orphan-policy",
        "delete-everything",
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(
        text(&output).contains("unknown orphan policy"),
        "{}",
        text(&output)
    );
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn repair_all_backup_boot_sector_repair_is_opt_in() {
    let scratch = Scratch::new();
    let input = scratch.join("backup-boot.img");
    let fixed = scratch.join("backup-boot-fixed.img");
    let clean = common::volume_check_image(&input, false, false, false);
    common::corrupt_backup_boot_sector(&input);
    let damaged = fs::read(&input).unwrap();

    // Without the flag repair-all behaves as for Windows: no backup-boot phase.
    let default = run(&["repair-all", path(&input), "--json"]);
    assert!(default.status.success(), "{}", text(&default));
    let default_plan: serde_json::Value = serde_json::from_slice(&default.stdout).unwrap();
    assert_eq!(default_plan["planned_edits"], 0, "{default_plan:#}");
    assert!(
        default_plan["phases"].get("boot-backup").is_none(),
        "{default_plan:#}"
    );
    assert_eq!(fs::read(&input).unwrap(), damaged);

    let dry = run(&[
        "repair-all",
        path(&input),
        "--check-backup-boot",
        "--json",
    ]);
    assert_eq!(dry.status.code(), Some(0), "{}", text(&dry));
    let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(plan["phases"]["boot-backup"]["edits"], 1, "{plan:#}");
    assert_eq!(fs::read(&input).unwrap(), damaged);

    let execute = run(&[
        "repair-all",
        path(&input),
        "--check-backup-boot",
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(execute.status.success(), "{}", text(&execute));
    assert_eq!(fs::read(&fixed).unwrap(), clean);
    let check = run(&["fsck", "--check", path(&fixed), "--check-backup-boot"]);
    assert!(check.status.success(), "{}", text(&check));
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repair_all_blocks_unavailable_backup_boot_sector_only_when_opted_in() {
    let scratch = Scratch::new();
    let input = scratch.join("backup-outside.img");
    let fixed = scratch.join("backup-outside-fixed.img");
    let mut disk = common::volume_check_image(&input, false, false, false);
    let sector = usize::from(u16::from_le_bytes([disk[11], disk[12]]));
    let total = u64::from_le_bytes(disk[40..48].try_into().unwrap()) as usize;
    disk.truncate(total * sector);
    fs::write(&input, &disk).unwrap();
    let damaged = fs::read(&input).unwrap();

    let default = run(&["repair-all", path(&input), "--json"]);
    assert!(default.status.success(), "{}", text(&default));
    let default_plan: serde_json::Value = serde_json::from_slice(&default.stdout).unwrap();
    assert_eq!(default_plan["planned_edits"], 0, "{default_plan:#}");

    let dry = run(&[
        "repair-all",
        path(&input),
        "--check-backup-boot",
        "--json",
    ]);
    assert_eq!(dry.status.code(), Some(2), "{}", text(&dry));
    let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert!(
        plan["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocked| blocked["kind"] == "backup_boot_sector_mismatch"),
        "{plan:#}"
    );
    assert_eq!(fs::read(&input).unwrap(), damaged);

    let execute = run(&[
        "repair-all",
        path(&input),
        "--check-backup-boot",
        "--execute",
        "--output",
        path(&fixed),
    ]);
    assert!(!execute.status.success(), "{}", text(&execute));
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), damaged);
}
