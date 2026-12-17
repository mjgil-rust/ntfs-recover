#[allow(dead_code)]
mod common;

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use common::{image, put64, volume_check_image, Scratch, MFT, RECORD};

fn run(action: &str, source: &Path, scan: &Path, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .arg(action)
        .arg(source)
        .arg("--scan-file")
        .arg(scan)
        .args(options)
        .output()
        .unwrap()
}

fn message(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ok(output: Output) {
    assert!(output.status.success(), "{}", message(&output));
}

#[test]
fn refuses_to_reuse_a_scan_on_an_equal_sized_different_volume() {
    let dir = Scratch::new();
    let original = dir.join("original.img");
    let other = dir.join("other.img");
    let cache = dir.join("scan.rntfs");
    let recovered = dir.join("recovered");
    let mut other_bytes = image(&original, false, false, false);
    put64(&mut other_bytes, 72, 0xfedcba9876543210);
    fs::write(&other, &other_bytes).unwrap();
    ok(run("scan", &original, &cache, &[]));
    let saved = fs::read(&cache).unwrap();
    for (action, args) in [
        ("scan", vec![]),
        ("repair", vec!["--dry-run"]),
        ("extract", vec!["--output", recovered.to_str().unwrap()]),
    ] {
        let output = run(action, &other, &cache, &args);
        assert!(
            !output.status.success() && message(&output).contains("scan source"),
            "{}",
            message(&output)
        );
        assert_eq!(fs::read(&other).unwrap(), other_bytes);
        assert_eq!(fs::read(&cache).unwrap(), saved);
        assert!(!recovered.exists());
    }
    ok(run("list", &original, &cache, &[]));
}

#[test]
fn resumes_from_the_last_complete_checkpoint() {
    let dir = Scratch::new();
    let source = dir.join("source.img");
    let cache = dir.join("scan.rntfs");
    image(&source, false, false, false);
    ok(run("scan", &source, &cache, &[]));
    let complete = fs::read(&cache).unwrap();
    fs::write(&cache, &complete[..complete.len() - 3]).unwrap();
    ok(run("scan", &source, &cache, &[]));
    assert_eq!(fs::read(&cache).unwrap(), complete);
}

#[test]
fn repair_defaults_to_preview_and_recovers_from_a_verified_mirror() {
    let dir = Scratch::new();
    let source = dir.join("damaged.img");
    let cache = dir.join("scan.rntfs");
    let output = dir.join("repaired.img");
    let clean = volume_check_image(&source, false, false, false);
    let mut damaged = clean.clone();
    // Destroy the primary signature, leaving the independently readable mirror.
    damaged[MFT] ^= 0xff;
    fs::write(&source, &damaged).unwrap();
    ok(run("scan", &source, &cache, &[]));
    ok(run("repair", &source, &cache, &[]));
    assert_eq!(fs::read(&source).unwrap(), damaged);
    ok(run(
        "repair",
        &source,
        &cache,
        &["--output", output.to_str().unwrap()],
    ));
    let fixed = fs::read(&output).unwrap();
    assert_eq!(fixed, clean);
    assert_eq!(fs::read(&source).unwrap(), damaged);
}

#[test]
fn extraction_refuses_a_nonempty_file_with_short_allocation() {
    let dir = Scratch::new();
    let source = dir.join("short.img");
    let cache = dir.join("scan.rntfs");
    let out = dir.join("recovered");
    let mut bytes = volume_check_image(&source, false, false, true);
    // Record 8 claims one 4 KiB run yet declares an 8 KiB logical size.
    let data = MFT + 8 * RECORD + 56 + 112;
    assert_eq!(&bytes[data..data + 4], &[0x80, 0, 0, 0]);
    put64(&mut bytes, data + 48, 8192);
    fs::write(&source, &bytes).unwrap();
    ok(run("scan", &source, &cache, &[]));
    let result = run(
        "extract",
        &source,
        &cache,
        &["--pattern", "Keep.txt", "--output", out.to_str().unwrap()],
    );
    assert!(!result.status.success(), "{}", message(&result));
    assert!(!out.join("Keep.txt").exists());
}

#[test]
fn extracts_split_data_only_with_a_matching_extension_generation() {
    let dir = Scratch::new();
    let source = dir.join("split.img");
    let out = dir.join("recovered");
    let args = [
        "--pattern",
        "Keep.txt",
        "--no-dirs",
        "--output",
        out.to_str().unwrap(),
    ];
    let bad_cache = dir.join("stale.rntfs");
    common::split_recovery_file(&source, true);
    ok(run("scan", &source, &bad_cache, &[]));
    let refusal = run("extract", &source, &bad_cache, &args);
    assert!(
        !refusal.status.success() && message(&refusal).contains("missing DATA extension"),
        "{}",
        message(&refusal)
    );
    assert!(!out.join("Keep.txt").exists());

    let cache = dir.join("complete.rntfs");
    common::split_recovery_file(&source, false);
    ok(run("scan", &source, &cache, &[]));
    ok(run("extract", &source, &cache, &args));
    let recovered = fs::read(out.join("Keep.txt")).unwrap();
    assert_eq!(recovered.len(), 8192);
    assert!(recovered[..4096].iter().all(|&byte| byte == b'A'));
    assert!(recovered[4096..].iter().all(|&byte| byte == b'B'));
}

#[test]
fn refuses_extraction_from_a_record_changed_after_the_scan() {
    let dir = Scratch::new();
    let source = dir.join("source.img");
    let cache = dir.join("scan.rntfs");
    let out = dir.join("recovered");
    let mut bytes = image(&source, false, false, false);
    ok(run("scan", &source, &cache, &[]));
    bytes[MFT + 8 * RECORD + 16] += 1;
    fs::write(&source, bytes).unwrap();
    let output = run(
        "extract",
        &source,
        &cache,
        &["--pattern", "Keep.txt", "--output", out.to_str().unwrap()],
    );
    assert!(
        !output.status.success() && message(&output).contains("changed since the scan"),
        "{}",
        message(&output)
    );
    assert!(!out.join("Keep.txt").exists());
}

#[test]
fn refuses_a_repair_if_two_bootstrappable_copies_disagree() {
    let dir = Scratch::new();
    let source = dir.join("ambiguous.img");
    let cache = dir.join("scan.rntfs");
    let output = dir.join("repaired.img");
    let mut bytes = volume_check_image(&source, false, false, false);
    // A different record generation remains structurally bootstrappable.
    bytes[5 * MFT + 16] += 1;
    fs::write(&source, &bytes).unwrap();
    ok(run("scan", &source, &cache, &[]));
    let result = run(
        "repair",
        &source,
        &cache,
        &["--output", output.to_str().unwrap(), "--fix-mirror"],
    );
    assert!(
        !result.status.success() && message(&result).contains("disagree"),
        "{}",
        message(&result)
    );
    assert!(!output.exists());
    assert!(fs::read(&source).unwrap() == bytes);
}

#[test]
fn reconstruction_requires_evidence_for_every_cluster_in_record_zero() {
    let dir = Scratch::new();
    let source = dir.join("damaged.img");
    let output = dir.join("repaired.img");
    let options = [
        "--reconstruct",
        "--fix-mirror",
        "--output",
        output.to_str().unwrap(),
    ];
    let gap_cache = dir.join("gap.rntfs");
    let before = common::damaged_mft_runs(&source, false);
    ok(run("scan", &source, &gap_cache, &[]));
    let refused = run("repair", &source, &gap_cache, &options);
    assert!(
        !refused.status.success() && message(&refused).contains("complete record 0 extent"),
        "{}",
        message(&refused)
    );
    assert!(!output.exists());
    assert!(fs::read(&source).unwrap() == before);

    let cache = dir.join("complete.rntfs");
    let before = common::damaged_mft_runs(&source, true);
    ok(run("scan", &source, &cache, &[]));
    ok(run("repair", &source, &cache, &options));
    let repaired = fs::read(&output).unwrap();
    for offset in [MFT, 5 * MFT] {
        assert_eq!(repaired[offset + 56 + 65], 4);
    }
    assert!(fs::read(&source).unwrap() == before);
    ok(run("fsck", &output, &cache, &["--check"]));
}

#[test]
fn legacy_cache_remains_listable_but_cannot_direct_repairs() {
    let dir = Scratch::new();
    let source = dir.join("source.img");
    let cache = dir.join("legacy.rntfs");
    let size = image(&source, false, false, false).len() as u64;
    let mut bytes = [0; 68];
    bytes[..8].copy_from_slice(b"RNTFS004");
    common::put16(&mut bytes, 8, 512);
    common::put32(&mut bytes, 10, 4096);
    common::put32(&mut bytes, 14, 1024);
    put64(&mut bytes, 18, size);
    put64(&mut bytes, 26, size);
    put64(&mut bytes, 38, MFT as u64);
    fs::write(&cache, bytes).unwrap();
    ok(run("list", &source, &cache, &[]));
    let result = run("repair", &source, &cache, &[]);
    assert!(
        !result.status.success() && message(&result).contains("source identity unavailable"),
        "{}",
        message(&result)
    );
    assert_eq!(fs::read(&cache).unwrap(), bytes);
}
