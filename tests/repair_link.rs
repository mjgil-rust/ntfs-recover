#[allow(dead_code)]
mod common;

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use common::{put16, sole_stale_link_to_reserved_record, volume_check_image, Scratch, MFT, RECORD};

const REFERENCE: &str = "281474976710666";
const NAME: &str = "._sample.mkv";

fn fixture(path: &Path, pending: bool) -> Vec<u8> {
    volume_check_image(path, true, pending, false);
    sole_stale_link_to_reserved_record(path, true);
    let mut bytes = fs::read(path).unwrap();
    put16(&mut bytes, MFT + 3 * RECORD + 56 + 24 + 10, 0x0201);
    fs::write(path, &bytes).unwrap();
    bytes
}

fn run(action: &str, image: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
        .arg(action)
        .arg(image)
        .args(args)
        .output()
        .unwrap()
}

fn repair(image: &Path, name: &str, reference: &str, args: &[&str]) -> Output {
    let mut options = vec!["--record", "5", "--name", name, "--reference", reference];
    options.extend(args);
    run("repair-link", image, &options)
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn refused(output: Output, reason: &str) {
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains(reason), "{error}");
}

#[test]
fn repairs_the_exact_link_on_a_dirty_volume_and_can_restore_it() {
    let scratch = Scratch::new();
    let path = scratch.join("source.img");
    let backup = scratch.join("backup.json");
    let args = ["--backup", backup.to_str().unwrap()];
    let original = fixture(&path, false);

    success(repair(&path, NAME, REFERENCE, &[]));
    assert_eq!(fs::read(&path).unwrap(), original);
    success(repair(&path, NAME, REFERENCE, &args));
    let repaired = fs::read(&path).unwrap();
    let offset = MFT + 5 * RECORD;
    assert_ne!(
        repaired[offset..offset + RECORD],
        original[offset..offset + RECORD]
    );
    assert_eq!(repaired[..offset], original[..offset]);
    assert_eq!(repaired[offset + RECORD..], original[offset + RECORD..]);
    success(run("check", &path, &["--forward-only"]));

    success(run("restore-link", &path, &args));
    assert_eq!(fs::read(&path).unwrap(), original);
    success(run("restore-link", &path, &args));
    assert_eq!(fs::read(&path).unwrap(), original);
    refused(repair(&path, NAME, REFERENCE, &args), "create backup");
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn preserves_allocated_zero_filled_slots_and_rejects_unreadable_records() {
    let scratch = Scratch::new();
    let path = scratch.join("source.img");
    let backup = scratch.join("backup.json");
    let mut original = fixture(&path, false);
    let slot = MFT + 8 * RECORD;
    assert!(original[slot..slot + RECORD].iter().all(|&byte| byte == 0));
    // Set the allocation bit for the zero-filled FILE slot 8.
    original[MFT + 56 + 72 + 25] |= 1;
    let mut unreadable = original.clone();
    unreadable[slot] = 0xff;
    fs::write(&path, &unreadable).unwrap();
    let args = ["--backup", backup.to_str().unwrap()];
    refused(
        repair(&path, NAME, REFERENCE, &args),
        "verify ownership and backlinks at MFT record 8",
    );
    assert_eq!(fs::read(&path).unwrap(), unreadable);
    assert!(!backup.exists());

    fs::write(&path, &original).unwrap();
    success(repair(&path, NAME, REFERENCE, &args));
    let repaired = fs::read(&path).unwrap();
    let edited = MFT + 5 * RECORD;
    assert_eq!(repaired[..edited], original[..edited]);
    assert_eq!(repaired[edited + RECORD..], original[edited + RECORD..]);
    success(run("restore-link", &path, &args));
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn rejects_the_wrong_reference_or_pending_journal_before_writing() {
    let scratch = Scratch::new();
    let path = scratch.join("source.img");
    let backup = scratch.join("backup.json");
    let args = ["--backup", backup.to_str().unwrap()];
    let original = fixture(&path, false);
    refused(
        repair(&path, NAME, "562949953421322", &args),
        "exact stale link",
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!backup.exists());

    let original = fixture(&path, true);
    refused(repair(&path, NAME, REFERENCE, &args), "journal");
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!backup.exists());
}

#[test]
fn restores_every_persisted_sector_combination_and_rejects_unrelated_bytes() {
    let scratch = Scratch::new();
    let path = scratch.join("source.img");
    let backup = scratch.join("backup.json");
    let args = ["--backup", backup.to_str().unwrap()];
    let original = fixture(&path, false);
    success(repair(&path, NAME, REFERENCE, &args));
    let repaired = fs::read(&path).unwrap();
    let offset = MFT + 5 * RECORD;
    let sector_size = 512;
    let sectors = RECORD / sector_size;
    assert_eq!(sectors, 2);
    for sector in 0..sectors {
        let start = offset + sector * sector_size;
        assert_ne!(
            original[start..start + sector_size],
            repaired[start..start + sector_size]
        );
    }
    for persisted in 0..(1 << sectors) {
        let mut interrupted = original.clone();
        for sector in 0..sectors {
            if persisted & (1 << sector) != 0 {
                let start = offset + sector * sector_size;
                interrupted[start..start + sector_size]
                    .copy_from_slice(&repaired[start..start + sector_size]);
            }
        }
        for sector in 0..sectors {
            let mut changed = interrupted.clone();
            changed[offset + sector * sector_size + 300] ^= 1;
            fs::write(&path, &changed).unwrap();
            refused(run("restore-link", &path, &args), "original or replacement");
            assert_eq!(fs::read(&path).unwrap(), changed, "mask {persisted:b}");
        }

        fs::write(&path, &interrupted).unwrap();
        for _ in 0..2 {
            success(run("restore-link", &path, &args));
            assert_eq!(fs::read(&path).unwrap(), original, "mask {persisted:b}");
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn repair_restores_after_a_failed_flush_or_an_interrupted_write() {
    let scratch = Scratch::new();
    let library = scratch.join("repair-faults.so");
    let faults = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/common/repair_faults.c");
    success(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&library)
            .arg(faults)
            .arg("-ldl")
            .output()
            .unwrap(),
    );

    let reference = scratch.join("reference.img");
    let reference_backup = scratch.join("reference.json");
    let original = fixture(&reference, false);
    success(repair(
        &reference,
        NAME,
        REFERENCE,
        &["--backup", reference_backup.to_str().unwrap()],
    ));
    let repaired = fs::read(&reference).unwrap();

    let path = scratch.join("source.img");
    for mode in ["crash-after-sector", "fail-flush"] {
        let backup = scratch.join(&format!("{mode}.json"));
        fs::write(&path, &original).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_rust-ntfs-recover"))
            .env("LD_PRELOAD", &library)
            .env("NTFS_TEST_FAULT_IMAGE", &path)
            .env("NTFS_TEST_FAULT_MODE", mode)
            .arg("repair-link")
            .arg(&path)
            .args([
                "--record",
                "5",
                "--name",
                NAME,
                "--reference",
                REFERENCE,
                "--backup",
            ])
            .arg(&backup)
            .output()
            .unwrap();
        assert!(
            backup.is_file(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if mode == "crash-after-sector" {
            assert_eq!(output.status.code(), Some(75), "{output:?}");
            let offset = MFT + 5 * RECORD;
            let mut interrupted = original.clone();
            interrupted[offset..offset + 512].copy_from_slice(&repaired[offset..offset + 512]);
            assert_eq!(fs::read(&path).unwrap(), interrupted);
        } else {
            refused(output, "sync repaired image");
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        success(run(
            "restore-link",
            &path,
            &["--backup", backup.to_str().unwrap()],
        ));
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[test]
fn rejects_overlapping_claims_from_bitmap_free_live_records() {
    let scratch = Scratch::new();
    let path = scratch.join("source.img");
    let backup = scratch.join("backup.json");
    fixture(&path, false);
    common::add_unlisted_cluster_claim(&path);
    let original = fs::read(&path).unwrap();
    refused(
        repair(
            &path,
            NAME,
            REFERENCE,
            &["--backup", backup.to_str().unwrap()],
        ),
        "repair overlaps another attribute",
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!backup.exists());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires diskutil image attach and write access to a disposable attached image"]
fn repairs_and_restores_a_disposable_macos_partition_device() {
    struct Attachment(String);
    impl Drop for Attachment {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/hdiutil")
                .args(["detach", &self.0])
                .output();
        }
    }

    // Put the fixture inside an MBR partition so the test exercises the same
    // raw partition-device path as a connected NTFS drive.
    let scratch = Scratch::new();
    let partition = scratch.join("partition.img");
    let disk = scratch.join("disposable.img");
    let backup = scratch.join("backup.json");
    let original = fixture(&partition, false);
    let partition_start = 1024 * 1024;
    let mut raw_image = vec![0; partition_start];
    raw_image[446 + 4] = 7;
    common::put32(&mut raw_image, 446 + 8, (partition_start / 512) as u32);
    common::put32(&mut raw_image, 446 + 12, (original.len() / 512) as u32);
    put16(&mut raw_image, 510, 0xaa55);
    raw_image.extend_from_slice(&original);
    fs::write(&disk, &raw_image).unwrap();

    let attach = Command::new("/usr/sbin/diskutil")
        .args(["image", "attach", "--mountPolicy", "autoMount"])
        .arg(&disk)
        .output()
        .unwrap();
    assert!(
        attach.status.success(),
        "{}",
        String::from_utf8_lossy(&attach.stderr)
    );
    let output = String::from_utf8(attach.stdout).unwrap();
    let mut devices = output
        .lines()
        .filter_map(|line| line.split_whitespace().next());
    let whole = Attachment(devices.next().unwrap().to_string());
    let slice = format!("{}s1", whole.0);
    assert!(devices.any(|device| device == slice), "{output}");
    let unmount = Command::new("/usr/sbin/diskutil")
        .args(["unmount", &slice])
        .output()
        .unwrap();
    assert!(
        unmount.status.success()
            || String::from_utf8_lossy(&unmount.stderr).contains("already unmounted"),
        "{}",
        String::from_utf8_lossy(&unmount.stderr)
    );
    let raw = slice.replacen("/dev/disk", "/dev/rdisk", 1);
    let binary = env!("CARGO_BIN_EXE_rust-ntfs-recover");
    let writable = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&raw)
        .is_ok();
    let run = |args: &[&str]| {
        let mut command = if writable {
            Command::new(binary)
        } else {
            let mut command = Command::new("/usr/bin/sudo");
            command.args(["-n", binary]);
            command
        };
        success(command.args(args).output().unwrap());
    };
    let backup = backup.to_str().unwrap();
    run(&[
        "repair-link",
        &raw,
        "--record",
        "5",
        "--name",
        NAME,
        "--reference",
        REFERENCE,
        "--backup",
        backup,
    ]);
    run(&["check", &raw, "--forward-only"]);
    run(&["restore-link", &raw, "--backup", backup]);
    drop(whole);
    assert_eq!(fs::read(&disk).unwrap(), raw_image);
}
