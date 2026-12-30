//! Invalid-input coverage for the stricter boot and volume geometry rules.
//!
//! The previous parser multiplied `bytes_per_sector` by every sectors-per-cluster
//! byte and let whole-volume geometry reject non-power-of-two clusters. These
//! tests pin the new encoded-cluster support (128 KiB, 2 MiB), every rejected
//! byte/record-size gap value, and the newly enforced MFT/MFTMirr placement
//! rules. Rejection cases use a minimal sparse image and assert the specific
//! geometry error; acceptance cases assert that geometry passed far enough to
//! fail later while reading the (zero-filled) MFT instead.
mod common;

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};

use common::{put16, put64, Scratch};

const FILE_BYTES: u64 = 16 * 1024 * 1024;

fn write_boot(
    path: &Path,
    bytes_per_sector: u16,
    spc: u8,
    mft_lcn: u64,
    mirror_lcn: u64,
    mft_record: i8,
    index_record: i8,
) {
    let mut boot = vec![0u8; 512];
    boot[0x03..0x0B].copy_from_slice(b"NTFS    ");
    put16(&mut boot, 0x0B, bytes_per_sector);
    boot[0x0D] = spc;
    let total_sectors = FILE_BYTES / u64::from(bytes_per_sector);
    put64(&mut boot, 0x28, total_sectors);
    put64(&mut boot, 0x30, mft_lcn);
    put64(&mut boot, 0x38, mirror_lcn);
    boot[0x40] = mft_record as u8;
    boot[0x44] = index_record as u8;
    put64(&mut boot, 0x48, 0x0123_4567_89AB_CDEF);
    put16(&mut boot, 0x1FE, 0xAA55);
    let mut file = File::create(path).unwrap();
    file.write_all(&boot).unwrap();
    file.set_len(FILE_BYTES).unwrap();
}

fn fsck(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .args(["fsck", "--check", "--json"])
        .arg(path)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_geometry_rejected(
    scratch: &Scratch,
    name: &str,
    bytes_per_sector: u16,
    spc: u8,
    mft_lcn: u64,
    mirror_lcn: u64,
    mft_record: i8,
    index_record: i8,
    expected: &str,
) {
    let path = scratch.join(name);
    write_boot(
        &path,
        bytes_per_sector,
        spc,
        mft_lcn,
        mirror_lcn,
        mft_record,
        index_record,
    );
    let output = fsck(&path);
    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{name}: {error}");
    assert!(
        error.contains(expected),
        "{name}: expected {expected:?} in {error}"
    );
}

#[test]
fn rejects_cluster_sizes_above_two_mebibytes() {
    let scratch = Scratch::new();
    // 512-byte sectors: encoded byte 243 = 8192 sectors = 4 MiB.
    assert_geometry_rejected(
        &scratch,
        "four-mib.img",
        512,
        243,
        1,
        2,
        -10,
        -12,
        "invalid NTFS volume geometry",
    );
    // 512-byte sectors: encoded byte 240 = 65536 sectors = 32 MiB.
    let path = scratch.join("thirty-two-mib.img");
    let mut boot = vec![0u8; 512];
    boot[0x03..0x0B].copy_from_slice(b"NTFS    ");
    put16(&mut boot, 0x0B, 512);
    boot[0x0D] = 240;
    let total = 128 * 1024 * 1024u64 / 512;
    put64(&mut boot, 0x28, total);
    put64(&mut boot, 0x30, 1);
    put64(&mut boot, 0x38, 2);
    boot[0x40] = (-10i8) as u8;
    boot[0x44] = (-12i8) as u8;
    let mut file = File::create(&path).unwrap();
    file.write_all(&boot).unwrap();
    file.set_len(128 * 1024 * 1024).unwrap();
    let output = fsck(&path);
    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(error.contains("invalid NTFS volume geometry"), "{error}");

    // 4096-byte sectors: encoded byte 244 = 4096 sectors = 16 MiB.
    let path = scratch.join("sixteen-mib.img");
    let mut boot = vec![0u8; 512];
    boot[0x03..0x0B].copy_from_slice(b"NTFS    ");
    put16(&mut boot, 0x0B, 4096);
    boot[0x0D] = 244;
    let total = 64 * 1024 * 1024u64 / 4096;
    put64(&mut boot, 0x28, total);
    put64(&mut boot, 0x30, 1);
    put64(&mut boot, 0x38, 2);
    boot[0x40] = (-12i8) as u8;
    boot[0x44] = (-12i8) as u8;
    let mut file = File::create(&path).unwrap();
    file.write_all(&boot).unwrap();
    file.set_len(64 * 1024 * 1024).unwrap();
    let output = fsck(&path);
    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(error.contains("invalid NTFS volume geometry"), "{error}");
}

#[test]
fn rejects_unsupported_sector_sizes() {
    let scratch = Scratch::new();
    assert_geometry_rejected(
        &scratch,
        "sector-256.img",
        256,
        16,
        1,
        2,
        -10,
        -12,
        "invalid NTFS volume geometry",
    );
    assert_geometry_rejected(
        &scratch,
        "sector-8192.img",
        8192,
        1,
        1,
        2,
        -12,
        -12,
        "invalid NTFS volume geometry",
    );
}

#[test]
fn rejects_every_spc_byte_rejected_by_the_parser() {
    let scratch = Scratch::new();
    // Every value the previous parser accepted but whole-volume geometry
    // already rejected: non-power-of-two products, values encoding more than
    // 2 MiB per cluster, and noncanonical duplicate encodings 254/255.
    for spc in [0u8, 3, 5, 7, 15, 129, 200, 239, 254, 255] {
        let name = format!("spc-{spc}.img");
        let path = scratch.join(&name);
        write_boot(&path, 512, spc, 1, 2, -10, -12);
        let output = fsck(&path);
        let error = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{name}: {error}");
        assert!(
            error.contains("invalid sectors per cluster value"),
            "{name}: {error}"
        );
    }
    // Encoded 249 (2^7 = 128 sectors = 64 KiB with 512-byte sectors) parses as
    // a valid power-of-two cluster size, though it duplicates direct byte 128;
    // the parser accepts it and geometry accepts the 64 KiB cluster.
    let path = scratch.join("spc-249.img");
    write_boot(&path, 512, 249, 1, 2, -10, -12);
    let output = fsck(&path);
    let error = stderr(&output);
    assert!(!error.contains("invalid sectors per cluster value"), "{error}");
    assert!(!error.contains("invalid NTFS volume geometry"), "{error}");
}

#[test]
fn rejects_mft_mirror_placement_that_previous_geometry_accepted() {
    let scratch = Scratch::new();
    // Base geometry: 512-byte sectors, 4 KiB clusters, 16 MiB file = 4096
    // clusters. The previous check only validated the $MFT start cluster.
    for (name, mft, mirror) in [
        ("mirror-zero.img", 1u64, 0u64),
        ("mirror-same-as-mft.img", 1, 1),
        ("mirror-outside-volume.img", 1, 4096),
        ("mirror-u64-max.img", 1, u64::MAX),
    ] {
        assert_geometry_rejected(
            &scratch,
            name,
            512,
            8,
            mft,
            mirror,
            -10,
            -12,
            "invalid NTFS volume geometry",
        );
    }
    // A distinct, in-volume mirror passes geometry and fails later on the
    // zero-filled MFT record instead.
    let path = scratch.join("mirror-valid.img");
    write_boot(&path, 512, 8, 1, 2, -10, -12);
    let output = fsck(&path);
    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(!error.contains("invalid NTFS volume geometry"), "{error}");
}

#[test]
fn rejects_record_size_gap_values_and_over_cap_records() {
    let scratch = Scratch::new();
    for (name, mft_record, index_record, expected) in [
        ("record-zero-mft.img", 0i8, -12i8, "invalid mft record size encoding"),
        ("record-zero-index.img", -10, 0, "invalid index record size encoding"),
        ("record-three-clusters.img", 3, -12, "invalid mft record size cluster count"),
        ("record-127-clusters.img", 127, -12, "invalid mft record size cluster count"),
        ("record-shift-minus-3.img", -3, -12, "invalid mft record size encoding"),
        ("record-shift-minus-31-index.img", -10, -31, "unsupported NTFS record geometry"),
        ("record-too-large.img", 64, -12, "unsupported NTFS record geometry"),
    ] {
        assert_geometry_rejected(
            &scratch,
            name,
            512,
            8,
            1,
            2,
            mft_record,
            index_record,
            expected,
        );
    }
    // Direct record sizes below the 512-byte protection stride are invalid.
    assert_geometry_rejected(
        &scratch,
        "record-shift-minus-8.img",
        512,
        8,
        1,
        2,
        -8,
        -12,
        "invalid mft record size encoding",
    );
    // Raw positive 64 clusters is 64 KiB at a 1 KiB cluster size (the parser
    // allows it); at 4 KiB clusters it becomes 256 KiB and geometry rejects it.
    let path = scratch.join("record-64-at-1k.img");
    write_boot(&path, 512, 2, 1, 2, 64, -12);
    let output = fsck(&path);
    let error = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(!error.contains("unsupported NTFS record geometry"), "{error}");
}

#[test]
fn accepts_valid_128kib_and_2mib_cluster_geometry() {
    let scratch = Scratch::new();
    // Geometry passes when the error is the later zero-filled MFT record,
    // never the geometry check.
    for (name, bps, spc, cluster) in [
        ("s512-c128k.img", 512u16, 248u8, 131072u32),
        ("s512-c2m.img", 512, 244, 2 * 1024 * 1024),
        ("s1024-c128k.img", 1024, 249, 131072),
        ("s1024-c2m.img", 1024, 245, 2 * 1024 * 1024),
        ("s2048-c128k.img", 2048, 250, 131072),
        ("s2048-c2m.img", 2048, 246, 2 * 1024 * 1024),
        ("s4096-c128k.img", 4096, 251, 131072),
        ("s4096-c2m.img", 4096, 247, 2 * 1024 * 1024),
    ] {
        let path = scratch.join(name);
        write_boot(&path, bps, spc, 1, 2, -10, -12);
        assert_eq!(
            u32::from(bps) * (1u32 << (256 - u32::from(spc))),
            cluster,
            "{name}"
        );
        let output = fsck(&path);
        let error = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{name}: {error}");
        assert!(
            !error.contains("invalid NTFS volume geometry")
                && !error.contains("invalid sectors per cluster")
                && !error.contains("unsupported NTFS record geometry"),
            "{name}: {error}"
        );
        // The minimal image has no FILE record, so it must fail on the MFT.
        assert!(
            error.to_lowercase().contains("record") || error.to_lowercase().contains("mft"),
            "{name}: {error}"
        );
    }
}
