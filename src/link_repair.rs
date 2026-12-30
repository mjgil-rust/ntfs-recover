//! In-place repair of one verified stale link, with a durable undo record.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::check_volume::{source_path, Volume};
use crate::directory_index::{plan_link_repair, verify_link_repair};

const BACKUP_VERSION: u8 = 1;
const BACKUP_LIMIT: u64 = 1024 * 1024;

#[derive(Deserialize, Serialize)]
struct Backup {
    version: u8,
    serial: u64,
    bytes: u64,
    directory: u64,
    name: String,
    reference: u64,
    offset: u64,
    original: Vec<u8>,
    replacement: Vec<u8>,
}

pub(crate) fn repair(
    source: &Path,
    directory: u64,
    name: &str,
    reference: u64,
    backup_path: Option<&Path>,
) -> Result<()> {
    let mut target = Target::open(source, backup_path.is_some())?;
    let mut volume = Volume::open(target.file.try_clone()?, false)?;
    let plan = plan_link_repair(&mut volume, directory, name, reference)?;
    println!("Remove {name:?}, reference {reference:#018x}, from directory MFT {directory}");
    println!(
        "Verified {} bytes at partition offset {:#x}",
        plan.original.len(),
        plan.offset
    );

    let Some(backup_path) = backup_path else {
        return Ok(());
    };
    let backup = Backup {
        version: BACKUP_VERSION,
        serial: volume.boot.volume_serial,
        bytes: volume.size(),
        directory,
        name: name.into(),
        reference,
        offset: plan.offset,
        original: plan.original,
        replacement: plan.replacement,
    };
    target.check_ready()?;
    let before = read_range(&mut volume, &backup)?;
    ensure!(
        before == backup.original,
        "repair sectors changed during planning"
    );
    backup.save(backup_path)?;
    eprintln!("Recovery backup saved at {}", backup_path.display());

    let applied = (|| -> Result<()> {
        target.write(backup.offset, &backup.replacement)?;
        let mut reread = Volume::open(target.file.try_clone()?, false)?;
        ensure!(
            read_range(&mut reread, &backup)? == backup.replacement,
            "repair bytes did not persist"
        );
        verify_link_repair(&mut reread, directory, &plan.reserved, &plan.backlinks)
    })();
    if let Err(error) = applied {
        if let Err(rollback) = target
            .write(backup.offset, &backup.original)
            .and_then(|_| verify_bytes(&target, &backup, &backup.original))
        {
            return Err(anyhow!("repair failed: {error:#}; automatic restore failed: {rollback:#}; recovery backup {}", backup_path.display()));
        }
        return Err(error).context("repair failed and the original sectors were restored");
    }
    println!("Verified stale link removal");
    Ok(())
}

pub(crate) fn restore(source: &Path, backup_path: &Path) -> Result<()> {
    let backup = Backup::load(backup_path)?;
    let mut target = Target::open(source, true)?;
    let mut volume = Volume::open(target.file.try_clone()?, false)?;
    ensure!(
        backup.serial == volume.boot.volume_serial && backup.bytes == volume.size(),
        "backup volume identity does not match the source"
    );
    let sector = usize::from(volume.boot.bytes_per_sector).max(volume.device_block() as usize);
    ensure!(
        backup.offset.is_multiple_of(sector as u64) && backup.original.len().is_multiple_of(sector),
        "backup range is not sector aligned"
    );
    let current = read_range(&mut volume, &backup)?;
    ensure!(
        current
            .chunks_exact(sector)
            .zip(backup.original.chunks_exact(sector))
            .zip(backup.replacement.chunks_exact(sector))
            .all(|((actual, old), new)| actual == old || actual == new),
        "current sectors do not match the original or replacement bytes in the backup"
    );

    // A backup is an input file. Re-derive the allowed change from the source
    // metadata before letting that file direct any write.
    volume.overlay(Some((backup.offset, backup.original.clone())));
    let plan = plan_link_repair(
        &mut volume,
        backup.directory,
        &backup.name,
        backup.reference,
    )?;
    ensure!(
        plan.offset == backup.offset
            && plan.original == backup.original
            && plan.replacement == backup.replacement,
        "backup does not match the verified repair plan"
    );
    if current != backup.original {
        ensure!(
            read_range(&mut volume, &backup)? == current,
            "sectors changed during restore planning"
        );
        target.write(backup.offset, &backup.original)?;
        verify_bytes(&target, &backup, &backup.original)?;
    }
    println!("Original sectors verified");
    Ok(())
}

fn read_range(volume: &mut Volume, backup: &Backup) -> Result<Vec<u8>> {
    let mut bytes = vec![0; backup.original.len()];
    volume.read_at(backup.offset, &mut bytes)?;
    Ok(bytes)
}

fn verify_bytes(target: &Target, backup: &Backup, expected: &[u8]) -> Result<()> {
    let mut volume = Volume::open(target.file.try_clone()?, false)?;
    ensure!(
        read_range(&mut volume, backup)? == expected,
        "restored bytes did not persist"
    );
    Ok(())
}

impl Backup {
    fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).context("open recovery backup")?;
        ensure!(file.metadata()?.is_file(), "backup must be a regular file");
        let mut bytes = Vec::new();
        file.take(BACKUP_LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= BACKUP_LIMIT,
            "recovery backup is too large"
        );
        let backup: Self = serde_json::from_slice(&bytes).context("parse recovery backup")?;
        ensure!(
            backup.version == BACKUP_VERSION
                && (512..=65536).contains(&backup.original.len())
                && backup.original.len() == backup.replacement.len(),
            "invalid recovery backup layout"
        );
        Ok(backup)
    }

    fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).context("create backup")?;
        serde_json::to_writer(&mut file, self).context("write recovery backup")?;
        file.sync_all().context("sync recovery backup")?;
        // Opening a directory as a File is supported on Unix but fails with
        // ERROR_ACCESS_DENIED on Windows; directory fsync is also Unix-only.
        #[cfg(unix)]
        File::open(parent)?
            .sync_all()
            .context("sync recovery backup directory")?;
        #[cfg(target_os = "macos")]
        crate::macos_disk::sync_backup(&file)?;
        Ok(())
    }
}

struct Target {
    // Close the writable handle before releasing the partition claim.
    file: File,
    #[cfg(target_os = "macos")]
    claim: Option<crate::macos_disk::Claim>,
}

impl Target {
    fn open(source: &Path, write: bool) -> Result<Self> {
        let path = source_path(source)?;
        let info = path.metadata()?;
        #[cfg(not(target_os = "macos"))]
        ensure!(!write || info.is_file(), "physical link repair requires macOS Disk Arbitration");
        #[cfg(target_os = "macos")]
        let claim = if write && !info.is_file() {
            Some(crate::macos_disk::Claim::new(&path)?)
        } else {
            None
        };
        let file = OpenOptions::new().read(true).write(write).open(&path)?;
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
        // Windows byte-range locks also block reads through the cloned handle
        // used by Volume, so the advisory lock only applies on Unix where
        // flock descriptors share access with duplicated handles.
        #[cfg(unix)]
        if write && info.is_file() {
            file.try_lock().context("lock partition image for repair")?;
        }
        let target = Self {
            file,
            #[cfg(target_os = "macos")]
            claim,
        };
        if write {
            target.check_ready()?;
        }
        Ok(target)
    }

    fn check_ready(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(claim) = &self.claim {
            claim.ensure_unmounted()?;
            crate::macos_disk::sync_device(&self.file)?;
        }
        Ok(())
    }

    fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        self.check_ready()?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file
            .write_all(bytes)
            .context("write protected record")?;
        #[cfg(target_os = "macos")]
        if self.claim.is_some() {
            return crate::macos_disk::sync_device(&self.file);
        }
        self.file.sync_all().context("sync repaired image")
    }
}
