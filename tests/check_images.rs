mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use common::{image, put16, put32, Scratch, INDEX, MFT, RECORD};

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

fn format_image(image: &Path, sector_size: &str) {
    format_image_with(image, sector_size, "4096");
}

fn format_image_with(image: &Path, sector_size: &str, cluster_size: &str) {
    fs::File::create(image)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let formatter = std::env::var_os("NTFS_MKNTFS").unwrap_or_else(|| "mkntfs".into());
    let result = Command::new(formatter)
        .args([
            "-F",
            "-Q",
            "-s",
            sector_size,
            "-c",
            cluster_size,
            path(image),
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", text(&result));
}

fn first_stream_cluster(image: &Path, record: &str) -> usize {
    let result = Command::new("ntfscluster")
        .args(["-I", record, path(image)])
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", text(&result));
    let mapping = String::from_utf8(result.stdout).unwrap();
    mapping
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "0" {
                return None;
            }
            fields.next()?.parse::<usize>().ok()
        })
        .expect("ntfscluster's first nonresident mapping")
}

#[test]
fn healthy_resident_and_allocated_indexes_are_read_only() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    for external in [false, true] {
        let original = image(&input, external, false, false);
        let result = run(&["check", path(&input)]);
        assert!(result.status.success(), "{}", text(&result));
        assert!(text(&result).contains("clean"));
        assert_eq!(fs::read(&input).unwrap(), original);
    }
}

#[test]
fn distinguishes_a_missing_hard_link_from_a_missing_file() {
    let scratch = Scratch::new();
    let input = scratch.join("hard-links.img");
    let output = scratch.join("repaired.img");
    let healthy = common::image_with_hard_link(&input, true);
    let result = run(&["check", path(&input), "--json"]);
    assert!(result.status.success(), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["entries"], 3);
    assert_eq!(fs::read(&input).unwrap(), healthy);

    let damaged = common::image_with_hard_link(&input, false);
    let result = run(&["check", path(&input), "--json"]);
    assert_eq!(result.status.code(), Some(2), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(report["entries"], 2);
    assert_eq!(findings.len(), 1, "{report:#}");
    assert_eq!(findings[0]["kind"], "missing index entry");
    assert_eq!(findings[0]["name"], "Alias-é.txt");
    let result = run(&["repair-index", path(&input), "--output", path(&output)]);
    assert_eq!(result.status.code(), Some(1), "{}", text(&result));
    assert!(!output.exists());
    assert_eq!(fs::read(&input).unwrap(), damaged);
}

#[test]
fn repairs_a_stale_leaf_on_a_verified_copy_and_keeps_the_reused_record() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let fixed = scratch.join("fixed.img");
    let original = image(&input, false, true, false);
    let result = run(&["check", path(&input)]);
    assert_eq!(result.status.code(), Some(2), "{}", text(&result));
    assert!(text(&result).contains("stale reference") && text(&result).contains("._sample.mkv"));
    let preview = run(&["repair-index", path(&input)]);
    assert!(preview.status.success(), "{}", text(&preview));
    assert!(text(&preview).contains("._sample.mkv"));
    let apply = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(apply.status.success(), "{}", text(&apply));
    assert!(run(&["check", path(&fixed)]).status.success());
    assert_eq!(fs::read(&input).unwrap(), original);
    let patched = fs::read(&fixed).unwrap();
    let root_offset = MFT + 5 * RECORD;
    assert_eq!(&patched[..root_offset], &original[..root_offset]);
    assert_eq!(
        &patched[root_offset + RECORD..],
        &original[root_offset + RECORD..]
    );
    let duplicate = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(!duplicate.status.success());
    assert_eq!(fs::read(&fixed).unwrap(), patched);
}

#[test]
fn refuses_repair_when_a_live_name_is_missing() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let fixed = scratch.join("fixed.img");
    let original = image(&input, false, true, true);
    let result = run(&["check", path(&input)]);
    assert_eq!(result.status.code(), Some(2), "{}", text(&result));
    assert!(
        text(&result).contains("missing index entry"),
        "{}",
        text(&result)
    );
    let result = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(!result.status.success());
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn detects_corrupt_indx_signature_fixup_and_child_pointer() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    for (offset, message) in [(INDEX, "INDX"), (INDEX + 510, "fixup")] {
        let mut data = image(&input, true, false, false);
        data[offset] ^= 0xff;
        fs::write(&input, &data).unwrap();
        let result = run(&["check", path(&input)]);
        assert!(!result.status.success());
        assert!(text(&result).contains(message), "{}", text(&result));
        assert_eq!(fs::read(&input).unwrap(), data);
    }

    let mut data = image(&input, true, false, false);
    // Add another child pointer to a valid INDX slot and make it point to itself.
    let child_node = INDEX + 24;
    put32(&mut data, child_node + 4, 64);
    data[child_node + 12] = 1;
    data[child_node + 40..child_node + 64].fill(0);
    put16(&mut data, child_node + 48, 24);
    put16(&mut data, child_node + 52, 3);
    fs::write(&input, &data).unwrap();
    let result = run(&["check", path(&input)]);
    assert!(!result.status.success());
    assert!(
        text(&result).contains("repeated child"),
        "{}",
        text(&result)
    );
}

#[test]
fn repairs_an_allocated_leaf_without_rewriting_its_parent() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let fixed = scratch.join("fixed.img");
    let original = image(&input, true, true, false);
    let result = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(result.status.success(), "{}", text(&result));
    let patched = fs::read(&fixed).unwrap();
    assert_eq!(fs::read(&input).unwrap(), original);
    assert_eq!(&patched[..INDEX], &original[..INDEX]);
    assert_eq!(&patched[INDEX + 4096..], &original[INDEX + 4096..]);
    assert_ne!(
        &patched[INDEX..INDEX + 4096],
        &original[INDEX..INDEX + 4096]
    );
    let result = run(&["check", path(&fixed), "--json"]);
    assert!(result.status.success(), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["entries"], 2);
    assert_eq!(report["index_blocks"], 1);
}

#[test]
fn refuses_to_edit_if_the_mft_bitmap_lies_about_a_live_record() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let fixed = scratch.join("fixed.img");
    let mut original = image(&input, false, true, false);
    // The MFT bitmap is the second attribute in record 0. Mark a live record as free.
    original[MFT + 56 + 72 + 24 + 1] &= !(1 << 2);
    fs::write(&input, &original).unwrap();
    let result = run(&["check", path(&input)]);
    assert_eq!(result.status.code(), Some(2), "{}", text(&result));
    assert!(
        text(&result).contains("unverified free index target"),
        "{}",
        text(&result)
    );
    let result = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(!result.status.success());
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn forward_only_check_reports_its_scope_in_json() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    image(&input, false, false, true);
    let result = run(&[
        "check",
        path(&input),
        "--json",
        "--forward-only",
        "--record",
        "5",
    ]);
    assert!(result.status.success(), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["checked_backlinks"], false);
    assert_eq!(report["entries"], 1);
    assert_eq!(report["findings"], serde_json::json!([]));
    let result = run(&["check", path(&input), "--record", "10"]);
    assert!(!result.status.success());
    assert!(
        text(&result).contains("not a live directory"),
        "{}",
        text(&result)
    );
}

#[test]
fn handles_untrusted_boot_and_index_geometry() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    for (offset, value, message) in [(64, 0x80, "record size"), (3, b'X', "NTFS")] {
        let mut data = image(&input, false, false, false);
        data[offset] = value;
        fs::write(&input, &data).unwrap();
        let result = run(&["check", path(&input)]);
        assert_eq!(result.status.code(), Some(1), "{}", text(&result));
        assert!(text(&result).contains(message), "{}", text(&result));
        assert!(!text(&result).contains("panicked"), "{}", text(&result));
    }
}

#[test]
fn existing_scan_list_and_extract_keep_working_on_an_image() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let scan = scratch.join("scan.rntfs");
    let out = scratch.join("recovered");
    image(&input, false, false, false);
    let scanned = run(&[
        "scan",
        path(&input),
        "--scan-file",
        path(&scan),
        "--threads",
        "2",
    ]);
    assert!(scanned.status.success(), "{}", text(&scanned));
    let listed = run(&["list", "--scan-file", path(&scan), "--pattern", "*.txt"]);
    assert!(listed.status.success(), "{}", text(&listed));
    assert!(text(&listed).contains("Keep.txt"), "{}", text(&listed));
    let extracted = run(&[
        "extract",
        path(&input),
        "--scan-file",
        path(&scan),
        "--pattern",
        "Keep.txt",
        "--no-dirs",
        "--output",
        path(&out),
    ]);
    assert!(extracted.status.success(), "{}", text(&extracted));
    assert_eq!(fs::read(out.join("Keep.txt")).unwrap(), b"keep me");
}

#[test]
#[ignore = "requires mkntfs, ntfscp, ntfscluster, ntfscat, and ntfsls"]
fn checks_independently_formatted_ntfs_images() {
    let scratch = Scratch::new();
    let input = scratch.join("formatted.img");
    let payload = scratch.join("payload.txt");
    fs::write(&payload, b"external formatter oracle\n").unwrap();
    for sector in ["512", "4096"] {
        format_image(&input, sector);
        let copied = Command::new("ntfscp")
            .args([path(&input), path(&payload), "/Keep.txt"])
            .output()
            .unwrap();
        assert!(copied.status.success(), "{}", text(&copied));
        let original = fs::read(&input).unwrap();
        let result = run(&["check", path(&input), "--json"]);
        assert!(
            result.status.success(),
            "{sector}-byte sectors: {}",
            text(&result)
        );
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["index_blocks"], 1);
        assert_eq!(fs::read(&input).unwrap(), original);

        let result = run(&["fsck", "--check", path(&input), "--json"]);
        assert!(
            result.status.success(),
            "{sector}-byte sectors: {}",
            text(&result)
        );
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["allocation_comparison_complete"], true);
        assert_eq!(report["directories_checked"], 2);
        assert_eq!(fs::read(&input).unwrap(), original);

        let cluster = first_stream_cluster(&input, "6");
        let bitmap_damage = scratch.join(&format!("bitmap-damaged-{sector}.img"));
        let bitmap_fixed = scratch.join(&format!("bitmap-fixed-{sector}.img"));
        let mut corrupted = original.clone();
        assert_ne!(corrupted[cluster * 4096] & 1, 0);
        corrupted[cluster * 4096] &= !1;
        fs::write(&bitmap_damage, &corrupted).unwrap();
        let result = run(&[
            "repair-bitmap",
            path(&bitmap_damage),
            "--output",
            path(&bitmap_fixed),
        ]);
        assert!(result.status.success(), "{}", text(&result));
        assert!(
            fs::read(&bitmap_fixed).unwrap() == original,
            "unexpected $Bitmap repair bytes"
        );
        assert!(
            fs::read(&bitmap_damage).unwrap() == corrupted,
            "source image changed"
        );

        let cache = scratch.join(&format!("scan-{sector}.rntfs"));
        let recovered = scratch.join(&format!("extracted-{sector}"));
        let result = run(&["scan", path(&input), "--scan-file", path(&cache)]);
        assert!(
            result.status.success(),
            "{sector}-byte sectors: {}",
            text(&result)
        );
        let result = run(&[
            "extract",
            path(&input),
            "--scan-file",
            path(&cache),
            "--pattern",
            "Keep.txt",
            "--no-dirs",
            "--output",
            path(&recovered),
        ]);
        assert!(
            result.status.success(),
            "{sector}-byte sectors: {}",
            text(&result)
        );
        assert_eq!(
            fs::read(recovered.join("Keep.txt")).unwrap(),
            b"external formatter oracle\n"
        );

        let damaged = scratch.join(&format!("damaged-{sector}.img"));
        let repaired = scratch.join(&format!("repaired-{sector}.img"));
        fs::write(&damaged, original).unwrap();
        common::inject_stale_alias(&damaged);
        let result = run(&["check", path(&damaged)]);
        assert_eq!(result.status.code(), Some(2), "{}", text(&result));
        assert!(text(&result).contains("stale reference Hush.txt"));
        let result = run(&["repair-index", path(&damaged), "--output", path(&repaired)]);
        assert!(
            result.status.success(),
            "{sector}-byte sectors: {}",
            text(&result)
        );

        let read_back = Command::new("ntfscat")
            .args([path(&repaired), "/Keep.txt"])
            .output()
            .unwrap();
        assert!(read_back.status.success(), "{}", text(&read_back));
        assert_eq!(read_back.stdout, b"external formatter oracle\n");
        for image in [&input, &repaired] {
            let list = Command::new("ntfsls")
                .args(["-a", "-s", path(image)])
                .output()
                .unwrap();
            assert!(list.status.success(), "{}", text(&list));
            assert!(text(&list).contains("Keep.txt"));
            assert!(!text(&list).contains("Hush.txt"));
        }
    }
}

#[test]
#[ignore = "requires mkntfs, ntfscluster, and ntfsls"]
fn rebuilds_a_resident_index_without_changing_other_records() {
    let scratch = Scratch::new();
    let source = scratch.join("original.img");
    let damaged = scratch.join("damaged.img");
    let output = scratch.join("rebuilt.img");
    format_image(&source, "512");
    let mut image = fs::read(&source).unwrap();
    let record = first_stream_cluster(&source, "0") * 4096 + 11 * RECORD;
    let name: Vec<_> = "$ObjId".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let byte = image[record..record + RECORD]
        .windows(name.len())
        .position(|bytes| bytes == name)
        .expect("mkntfs resident $Extend index entry");
    assert!(byte % 512 < 510);
    image[record + byte] = b'X';
    fs::write(&damaged, &image).unwrap();
    let check = run(&["check", path(&damaged), "--record", "11"]);
    assert_eq!(check.status.code(), Some(2), "{}", text(&check));
    let repair = run(&[
        "rebuild-index",
        path(&damaged),
        "--record",
        "11",
        "--output",
        path(&output),
    ]);
    assert!(repair.status.success(), "{}", text(&repair));

    let rebuilt = fs::read(&output).unwrap();
    assert!(rebuilt[..record] == image[..record]);
    assert!(rebuilt[record + RECORD..] == image[record + RECORD..]);
    assert!(fs::read(&damaged).unwrap() == image);
    for path in [&source, &output] {
        let entries = Command::new("ntfsls")
            .args(["-a", "-s", "-p", "/$Extend"])
            .arg(path)
            .output()
            .unwrap();
        assert!(entries.status.success(), "{}", text(&entries));
        let listing = String::from_utf8(entries.stdout).unwrap();
        let mut names: Vec<_> = listing
            .lines()
            .filter(|name| *name != "." && *name != "..")
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["$ObjId", "$Quota", "$Reparse"]);
    }
}

#[test]
#[ignore = "requires mkntfs, ntfscp, ntfscat, and ntfsls"]
fn rebuilds_multiblock_directories_with_unreadable_leaves() {
    fn ntfs_tool(program: &str, args: &[&str]) -> Vec<u8> {
        let result = Command::new(program)
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{program}: {}", text(&result));
        result.stdout
    }

    let scratch = Scratch::new();
    let input = scratch.join("multiblock.img");
    let damaged = scratch.join("damaged.img");
    let output = scratch.join("repaired.img");
    let payload = scratch.join("payload.txt");
    let names: Vec<_> = (0..72).map(|i| format!("entry-{i:03}-雪.txt")).collect();

    for sector_size in ["512", "4096"] {
        format_image(&input, sector_size);
        for name in &names {
            fs::write(&payload, format!("contents for {name}\n")).unwrap();
            ntfs_tool(
                "ntfscp",
                &[path(&input), path(&payload), &format!("/{name}")],
            );
        }
        let original = fs::read(&input).unwrap();
        let result = run(&["check", path(&input), "--json"]);
        assert!(result.status.success(), "{}", text(&result));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report["index_blocks"].as_u64().unwrap() > 1, "{report:#}");

        let encoded_name: Vec<_> = names[0].encode_utf16().flat_map(u16::to_le_bytes).collect();
        let block_size = 4096;
        let leaf = original
            .chunks_exact(block_size)
            .position(|block| {
                block.starts_with(b"INDX")
                    && block[36] == 0
                    && block
                        .windows(encoded_name.len())
                        .any(|bytes| bytes == encoded_name)
            })
            .expect("the first user filename should be indexed in an allocated leaf");
        let mut corrupted = original.clone();
        // Break a protected sector trailer without changing the index payload.
        corrupted[leaf * block_size + 510] ^= 1;
        fs::write(&damaged, &corrupted).unwrap();

        let result = run(&["fsck", "--check", path(&damaged), "--json"]);
        assert_eq!(result.status.code(), Some(2), "{}", text(&result));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["kind"] == "directory_index_unavailable"
                        && finding["record"] == 5
                        && finding["detail"]
                            .as_str()
                            .unwrap()
                            .contains("invalid INDX fixup")
                }),
            "{report:#}"
        );
        let result = run(&["repair-index", path(&damaged), "--output", path(&output)]);
        assert_eq!(result.status.code(), Some(1), "{}", text(&result));
        assert!(
            text(&result).contains("invalid INDX fixup"),
            "{}",
            text(&result)
        );
        assert!(!output.exists());
        assert_eq!(fs::read(&damaged).unwrap(), corrupted);

        let result = run(&["rebuild-index", path(&damaged), "--output", path(&output)]);
        assert!(result.status.success(), "{}", text(&result));
        let result = run(&["fsck", "--check", path(&output)]);
        assert!(result.status.success(), "{}", text(&result));
        for image in [&input, &output] {
            let listed = String::from_utf8(ntfs_tool("ntfsls", &[path(image)])).unwrap();
            let mut listed: Vec<_> = listed.lines().collect();
            listed.sort_unstable();
            assert_eq!(listed, names);
            for name in &names {
                assert_eq!(
                    ntfs_tool("ntfscat", &[path(image), &format!("/{name}")]),
                    format!("contents for {name}\n").as_bytes()
                );
            }
        }
        fs::remove_file(&output).unwrap();
        assert_eq!(fs::read(&damaged).unwrap(), corrupted);
        assert_eq!(fs::read(&input).unwrap(), original);
    }
}

#[test]
fn refuses_to_patch_a_cross_linked_index_block() {
    let scratch = Scratch::new();
    let input = scratch.join("input.img");
    let fixed = scratch.join("fixed.img");
    image(&input, true, true, false);
    common::cross_link_index_cluster(&input);
    let original = fs::read(&input).unwrap();
    let result = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(!result.status.success());
    assert!(
        text(&result).contains("overlaps another attribute"),
        "{}",
        text(&result)
    );
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn reads_mft_bitmaps_in_extension_records() {
    let scratch = Scratch::new();
    let input = scratch.join("mft-extensions.img");
    for split in [false, true] {
        image(&input, true, false, false);
        common::move_mft_bitmap(&input, split, false);
        let original = fs::read(&input).unwrap();
        let result = run(&["check", path(&input), "--json"]);
        assert!(result.status.success(), "split={split}: {}", text(&result));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["entries"], 2);
        assert_eq!(report["findings"], serde_json::json!([]));
        assert_eq!(fs::read(&input).unwrap(), original);
    }
}

#[test]
fn rejects_a_stale_mft_bitmap_extension_reference() {
    let scratch = Scratch::new();
    let input = scratch.join("stale-extension.img");
    image(&input, false, false, false);
    common::move_mft_bitmap(&input, false, true);
    let result = run(&["check", path(&input)]);
    assert_eq!(result.status.code(), Some(1), "{}", text(&result));
    assert!(
        text(&result).contains("incorrect MFT extension reference"),
        "{}",
        text(&result)
    );
}

#[test]
fn forward_only_check_inspects_indexes_without_an_mft_allocation_bitmap() {
    let scratch = Scratch::new();
    let input = scratch.join("missing-bitmap.img");
    let fixed = scratch.join("fixed.img");
    image(&input, true, true, false);
    common::remove_mft_bitmap(&input);
    let original = fs::read(&input).unwrap();

    let result = run(&["check", path(&input), "--forward-only", "--json"]);
    assert_eq!(result.status.code(), Some(2), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["entries"], 3);
    let kinds: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"MFT allocation bitmap unavailable"));
    assert!(kinds.contains(&"index target sequence mismatch"));
    assert!(!kinds.contains(&"stale reference"));

    let strict = run(&["check", path(&input)]);
    assert_eq!(strict.status.code(), Some(1), "{}", text(&strict));
    assert!(text(&strict).contains("MFT allocation bitmap missing"));
    let repair = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(!repair.status.success());
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn reads_bitmap_in_an_extension_with_a_legacy_mft_header() {
    let scratch = Scratch::new();
    let input = scratch.join("legacy-extension-header.img");
    image(&input, true, false, false);
    common::move_mft_bitmap(&input, false, false);
    common::use_legacy_mft_extension_header(&input);
    let original = fs::read(&input).unwrap();
    let result = run(&["check", path(&input)]);
    assert!(result.status.success(), "{}", text(&result));
    assert!(text(&result).contains("directory index clean"));
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn diagnoses_mft_record_header_and_bitmap_mismatches() {
    let scratch = Scratch::new();
    let input = scratch.join("mft-conflict.img");
    image(&input, true, true, false);
    common::mark_reused_record_unused(&input);
    let result = run(&["check", path(&input), "--forward-only", "--json"]);
    assert_eq!(result.status.code(), Some(2), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["kind"] == "MFT allocation mismatch"
                    && finding["name"] == "._sample.mkv"
                    && finding["detail"].as_str().unwrap().contains("sequence 2")
            }),
        "{}",
        text(&result)
    );
}

#[test]
fn detaches_the_only_stale_index_link_to_a_reserved_record() {
    let scratch = Scratch::new();
    let input = scratch.join("one-stale-link.img");
    let fixed = scratch.join("fixed.img");
    image(&input, true, true, true);
    common::sole_stale_link_to_reserved_record(&input, true);
    let original = fs::read(&input).unwrap();

    let result = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(result.status.success(), "{}", text(&result));
    assert!(text(&result).contains("MFT record 10 remains reserved"));
    let result = run(&["check", path(&fixed), "--forward-only", "--json"]);
    assert!(result.status.success(), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["entries"], 0);
    assert_eq!(report["index_blocks"], 0);

    let root = MFT + 5 * RECORD;
    let patched = fs::read(&fixed).unwrap();
    assert_eq!(&patched[..root], &original[..root]);
    assert_ne!(
        &patched[root..root + RECORD],
        &original[root..root + RECORD]
    );
    assert_eq!(&patched[root + RECORD..], &original[root + RECORD..]);
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn keeps_a_link_to_a_reserved_record_with_the_same_sequence() {
    let scratch = Scratch::new();
    let input = scratch.join("same-sequence.img");
    let fixed = scratch.join("fixed.img");
    image(&input, true, true, true);
    common::sole_stale_link_to_reserved_record(&input, false);
    let original = fs::read(&input).unwrap();

    let result = run(&["repair-index", path(&input), "--output", path(&fixed)]);
    assert!(!result.status.success(), "{}", text(&result));
    assert!(!fixed.exists());
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
#[ignore = "requires mkntfs, ntfscp, and ntfscluster"]
fn checks_large_cluster_encodings_across_sectors() {
    let scratch = Scratch::new();
    let input = scratch.join("large-cluster.img");
    let payload = scratch.join("payload.txt");
    fs::write(&payload, b"large clusters\n").unwrap();
    for (sector, cluster) in [
        ("512", "131072"),
        ("1024", "131072"),
        ("2048", "131072"),
        ("4096", "131072"),
        ("1024", "2097152"),
        ("4096", "2097152"),
    ] {
        fs::File::create(&input)
            .unwrap()
            .set_len(128 * 1024 * 1024)
            .unwrap();
        let formatter = std::env::var_os("NTFS_MKNTFS").unwrap_or_else(|| "mkntfs".into());
        let result = Command::new(formatter)
            .args(["-F", "-Q", "-s", sector, "-c", cluster, path(&input)])
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", text(&result));
        let copied = Command::new("ntfscp")
            .args([path(&input), path(&payload), "/Keep.txt"])
            .output()
            .unwrap();
        assert!(copied.status.success(), "{}", text(&copied));
        let result = run(&["check", path(&input), "--json"]);
        assert!(
            result.status.success(),
            "{sector}/{cluster}: {}",
            text(&result)
        );
        let result = run(&["fsck", "--check", path(&input), "--json"]);
        assert!(
            result.status.success(),
            "{sector}/{cluster}: {}",
            text(&result)
        );
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["allocation_comparison_complete"], true);
    }
}

#[test]
#[ignore = "requires mkntfs, ntfscp, and ntfscluster"]
fn checks_multiblock_directories_on_4k_sectors_with_large_clusters() {
    let scratch = Scratch::new();
    let input = scratch.join("multiblock-large-cluster.img");
    let payload = scratch.join("payload.txt");
    fs::File::create(&input)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let formatter = std::env::var_os("NTFS_MKNTFS").unwrap_or_else(|| "mkntfs".into());
    let result = Command::new(formatter)
        .args(["-F", "-Q", "-s", "4096", "-c", "65536", path(&input)])
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", text(&result));
    for index in 0..46 {
        let name = format!("/file-{index:02}-with-a-longish-name.txt");
        fs::write(&payload, format!("contents for {index}\n")).unwrap();
        let copied = Command::new("ntfscp")
            .args([path(&input), path(&payload), &name])
            .output()
            .unwrap();
        assert!(copied.status.success(), "{}", text(&copied));
    }
    let result = run(&["check", path(&input), "--json"]);
    assert!(result.status.success(), "{}", text(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(
        report["index_blocks"].as_u64().unwrap() > 1,
        "{report:#}"
    );
    let result = run(&["fsck", "--check", path(&input), "--json"]);
    assert!(result.status.success(), "{}", text(&result));
}
