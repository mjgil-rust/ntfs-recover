//! Run NTFS-3G journal recovery on a staged partition image.
use std::path::Path;
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};

use std::fs::File;

use crate::check_volume::{open_source, source_path, Volume};
use crate::fsck;
use crate::fsck_log::{self, LogState};
use crate::image_repair;

pub(crate) fn replay(source: &Path, output: &Path) -> Result<()> {
    if !needs_replay(&mut Volume::open(open_source(source)?, false)?)? {
        println!("The NTFS journal has no pending replay.");
        return Ok(());
    }
    let (temporary, copy) = image_repair::stage(source, output)?;
    let mut volume = Volume::open(copy.try_clone()?, false)?;
    ensure!(
        needs_replay(&mut volume)?,
        "journal state changed while staging the image"
    );

    let size = volume.size();
    let mut original_boot = [0; 512];
    volume.read_at(0, &mut original_boot)?;
    drop(volume);
    let path = temporary.0.canonicalize()?;
    let result = Command::new("ntfsrecover")
        .arg("-s")
        .arg(&path)
        .status()
        .context("start ntfsrecover from NTFS-3G")?;
    ensure!(result.success(), "ntfsrecover failed with {result}");

    copy.sync_all()?;
    let mut volume = Volume::open(copy, false)?;
    let mut boot = [0; 512];
    volume.read_at(0, &mut boot)?;
    ensure!(
        volume.size() == size && boot == original_boot,
        "journal replay changed the image geometry or boot sector"
    );
    let (report, _) = fsck::inspect(&mut volume)?;
    report.require_clean_journal()?;
    ensure!(
        !report.has_findings(),
        "journal replay did not pass the volume consistency check"
    );
    image_repair::publish(&temporary, output)?;
    println!("Verified journal replay in {}", output.display());
    Ok(())
}

pub(crate) fn needs_replay(volume: &mut Volume) -> Result<bool> {
    let log = fsck_log::inspect(volume);
    let flags = fsck::read_volume_flags(volume)?;
    match replay_action(log.state, flags) {
        Action::Skip => Ok(false),
        Action::Replay => Ok(true),
        Action::Unverified => bail!("journal state is indeterminate: {}", log.detail),
        Action::Unsupported => bail!("unsupported NTFS volume flags {flags:#06x}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Skip,
    Replay,
    Unverified,
    Unsupported,
}

pub(crate) fn replay_action(state: LogState, flags: u16) -> Action {
    match state {
        LogState::Indeterminate => Action::Unverified,
        _ if flags > 1 => Action::Unsupported,
        LogState::Empty | LogState::Clean => Action::Skip,
        LogState::MayNeedReplay => Action::Replay,
    }
}

/// Run `ntfsrecover` on an existing regular image or claimed unmounted device.
pub(crate) fn replay_file(path: &Path) -> Result<()> {
    let mut volume = Volume::open(File::open(path)?, false)?;
    if !needs_replay(&mut volume)? {
        return Ok(());
    }
    drop(volume);
    let result = Command::new("ntfsrecover")
        .arg("-s")
        .arg(path)
        .status()
        .context("start ntfsrecover from NTFS-3G")?;
    ensure!(result.success(), "ntfsrecover failed with {result}");
    let mut volume = Volume::open(File::open(path)?, false)?;
    let log = fsck_log::inspect(&mut volume);
    ensure!(
        matches!(log.state, LogState::Empty | LogState::Clean),
        "journal replay left an unclean journal: {}",
        log.detail
    );
    Ok(())
}

/// Replay a pending journal directly on an unmounted macOS partition or regular image.
pub(crate) fn replay_in_place(source: &Path) -> Result<()> {
    let path = source_path(source)?;
    let info = path.metadata()?;
    #[cfg(not(target_os = "macos"))]
    ensure!(
        info.is_file(),
        "in-place journal replay on a device requires macOS Disk Arbitration"
    );
    #[cfg(target_os = "macos")]
    let claim = if !info.is_file() {
        Some(crate::macos_disk::Claim::new(&path)?)
    } else {
        None
    };
    replay_file(&path)?;
    #[cfg(target_os = "macos")]
    drop(claim);
    Ok(())
}
