use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use glob::Pattern;
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, info, warn};

use crate::check_volume::{geometry, read_source_at, Record};
use crate::directory_index::TemporaryImage;
use crate::types::{DirectoryTree, FileEntry, ScannedRecord};

/// Options for file extraction.
pub struct ExtractOptions {
    pub output_dir: PathBuf,
    pub patterns: Vec<Pattern>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub list_only: bool,
    pub no_dirs: bool,
    pub dry_run: bool,
    pub include_deleted: bool,
}

/// Phase 3: Extract files from the raw disk using the reconstructed tree.
pub fn extract_files(
    source: Option<File>,
    tree: &DirectoryTree,
    records: &[ScannedRecord],
    cluster_size: u32,
    opts: &ExtractOptions,
) -> Result<()> {
    // Collect files to extract, applying filters.
    let mut files_to_extract: Vec<&FileEntry> = Vec::new();

    for entry in tree.entries.values() {
        if entry.is_directory {
            continue;
        }
        if entry.is_deleted && !opts.include_deleted {
            continue;
        }
        if !matches_filters(entry, &opts.patterns, opts.min_size, opts.max_size) {
            continue;
        }
        files_to_extract.push(entry);
    }

    // Sort by first data run cluster to minimize seeking.
    files_to_extract.sort_by_key(|e| {
        e.data_runs
            .first()
            .map(|r| r.cluster_offset)
            .unwrap_or(u64::MAX)
    });

    info!(
        "Phase 3: {} files to {}",
        files_to_extract.len(),
        if opts.list_only {
            "list"
        } else if opts.dry_run {
            "dry-run"
        } else {
            "extract"
        }
    );

    if opts.list_only {
        list_files(&files_to_extract);
        return Ok(());
    }

    if opts.dry_run {
        for entry in &files_to_extract {
            let path = entry.full_path.as_deref().unwrap_or(&entry.filename);
            println!("[dry-run] {} ({} bytes)", path, entry.file_size);
        }
        return Ok(());
    }

    // Create output directory.
    fs::create_dir_all(&opts.output_dir).context("failed to create output directory")?;

    // Open the device/image once.
    let mut device = source.context("extraction requires a verified source")?;
    let (bytes, block) = geometry(&device)?;

    let pb = ProgressBar::new(files_to_extract.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len} files ({eta}) {msg}")
            .unwrap()
            .progress_chars("#>-"),
    );

    let mut extracted = 0u64;
    let mut failed = 0u64;

    for entry in &files_to_extract {
        let bounds = (bytes, block);
        match verify_file_records(&mut device, bounds, entry, records).and_then(|()| {
            extract_single_file(
                &mut device,
                bounds,
                entry,
                cluster_size,
                &opts.output_dir,
                opts.no_dirs,
            )
        }) {
            Ok(()) => extracted += 1,
            Err(e) => {
                warn!(
                    "Failed to extract '{}': {}",
                    entry.full_path.as_deref().unwrap_or(&entry.filename),
                    e
                );
                failed += 1;
            }
        }
        pb.inc(1);
    }

    pb.finish_with_message(format!("Extracted: {}, Failed: {}", extracted, failed));

    info!(
        "Extraction complete: {} extracted, {} failed",
        extracted, failed
    );
    ensure!(
        failed == 0,
        "extraction incomplete: {failed} files could not be recovered"
    );
    Ok(())
}

fn verify_file_records(
    device: &mut File,
    (size, block): (u64, u64),
    entry: &FileEntry,
    records: &[ScannedRecord],
) -> Result<()> {
    for &offset in &entry.record_offsets {
        let index = records
            .binary_search_by_key(&offset, |record| record.disk_offset)
            .map_err(|_| anyhow::anyhow!("missing saved FILE evidence at {offset:#x}"))?;
        let cached = &records[index].raw_data;
        let mut raw = vec![0; cached.len()];
        read_source_at(device, block, size, offset, &mut raw)?;
        let current = Record::parse(raw)
            .with_context(|| format!("FILE record at {offset:#x} changed since the scan"))?;
        ensure!(
            &current.bytes == cached,
            "FILE record at {offset:#x} changed since the scan"
        );
    }
    Ok(())
}

/// Extract a single file to the output directory.
fn extract_single_file(
    device: &mut File,
    (device_bytes, block): (u64, u64),
    entry: &FileEntry,
    cluster_size: u32,
    output_dir: &Path,
    flatten: bool,
) -> Result<()> {
    ensure!(
        !entry.is_compressed && !entry.is_encrypted,
        "compressed or encrypted DATA is unsupported"
    );
    if let Some(error) = &entry.data_error {
        anyhow::bail!("{error}");
    }

    let rel_path = if flatten {
        sanitize_filename(&entry.filename)
    } else {
        sanitize_path(entry.full_path.as_deref().unwrap_or(&entry.filename))
    };
    let rel_path = if rel_path.is_empty() || rel_path == "." || rel_path == ".." {
        format!("record-{}", entry.mft_record_number)
    } else {
        rel_path
    };
    let output_path = ensure_unique_path(&output_dir.join(rel_path));
    let root = output_dir.canonicalize()?;
    let mut parent = root;
    if let Some(relative) = output_path.strip_prefix(output_dir)?.parent() {
        for component in relative.components() {
            parent.push(component.as_os_str());
            match fs::create_dir(&parent) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error).context("create recovery directory"),
            }
            ensure!(
                fs::symlink_metadata(&parent)?.is_dir(),
                "recovery path contains a symlink or nondirectory"
            );
        }
    }

    let (temporary, mut file) = TemporaryImage::create(&output_path)?;
    if let Some(resident) = &entry.resident_data {
        file.write_all(resident)?;
    } else {
        let cluster = u64::from(cluster_size);
        let mut remaining = entry.initialized_size;
        let mut buffer = vec![0u8; 1024 * 1024];
        for run in &entry.data_runs {
            if remaining == 0 {
                break;
            }
            let length = run
                .cluster_count
                .checked_mul(cluster)
                .context("DATA run length overflow")?;
            let offset = run
                .cluster_offset
                .checked_mul(cluster)
                .context("DATA run offset overflow")?;
            let count = length.min(remaining);
            if !run.is_sparse {
                ensure!(
                    offset <= device_bytes && length <= device_bytes - offset,
                    "DATA run extends beyond the source"
                );
            }
            for pos in (0..count).step_by(buffer.len()) {
                let size = (count - pos).min(buffer.len() as u64) as usize;
                let chunk = &mut buffer[..size];
                if run.is_sparse {
                    chunk.fill(0);
                } else {
                    read_source_at(device, block, device_bytes, offset + pos, chunk)
                        .context("incomplete DATA run")?;
                }
                file.write_all(chunk)?;
            }
            remaining -= count;
        }
        ensure!(
            remaining == 0,
            "DATA runs do not cover all initialized file bytes"
        );
        if entry.initialized_size < entry.file_size {
            file.set_len(entry.file_size)?;
        }
    }
    ensure!(
        file.metadata()?.len() == entry.file_size,
        "extracted file length differs from the declared size"
    );
    file.sync_all()?;
    fs::hard_link(&temporary.0, &output_path).context("publish complete recovered file")?;
    debug!("Extracted: {}", output_path.display());
    Ok(())
}

/// List files without extracting.
fn list_files(files: &[&FileEntry]) {
    for entry in files {
        let path = entry.full_path.as_deref().unwrap_or(&entry.filename);
        let flags = format!(
            "{}{}{}{}",
            if entry.is_deleted { "D" } else { " " },
            if entry.is_compressed { "C" } else { " " },
            if entry.is_encrypted { "E" } else { " " },
            if entry.is_sparse { "S" } else { " " },
        );
        println!("{} {:>12}  {}", flags, entry.file_size, path);
    }
    println!("\nTotal: {} files", files.len());
}

/// Check if a file matches the filter criteria.
fn matches_filters(
    entry: &FileEntry,
    patterns: &[Pattern],
    min_size: Option<u64>,
    max_size: Option<u64>,
) -> bool {
    // Size filters.
    if let Some(min) = min_size {
        if entry.file_size < min {
            return false;
        }
    }
    if let Some(max) = max_size {
        if entry.file_size > max {
            return false;
        }
    }

    // Pattern filters.
    if patterns.is_empty() {
        return true;
    }

    let path = entry.full_path.as_deref().unwrap_or(&entry.filename);
    let name = &entry.filename;

    patterns.iter().any(|p| p.matches(name) || p.matches(path))
}

/// Sanitize a filename for the target filesystem.
fn sanitize_filename(name: &str) -> String {
    name.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|', '\0'], "_")
        .trim_end_matches('.')
        .trim()
        .to_string()
}

/// Sanitize a relative path.
fn sanitize_path(path: &str) -> String {
    path.split('/')
        .map(|component| sanitize_filename(component))
        .filter(|c| !c.is_empty() && c != "." && c != "..")
        .collect::<Vec<_>>()
        .join("/")
}

/// Ensure a unique output path by appending _N if it already exists.
fn ensure_unique_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }

    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str());
    let parent = path.parent().unwrap_or(Path::new("."));

    for i in 1..10000 {
        let new_name = if let Some(ext) = ext {
            format!("{}_{}.{}", stem, i, ext)
        } else {
            format!("{}_{}", stem, i)
        };
        let new_path = parent.join(&new_name);
        if !new_path.exists() {
            return new_path;
        }
    }

    // Fallback: just append a lot of underscores.
    path.with_file_name(format!("{}_overflow", stem))
}

/// Parse a human-readable size string like "1K", "50M", "2G".
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim().to_uppercase();
    let (num_part, multiplier) = if s.ends_with("GB") || s.ends_with('G') {
        let n = s.trim_end_matches("GB").trim_end_matches('G');
        (n, 1024u64 * 1024 * 1024)
    } else if s.ends_with("MB") || s.ends_with('M') {
        let n = s.trim_end_matches("MB").trim_end_matches('M');
        (n, 1024u64 * 1024)
    } else if s.ends_with("KB") || s.ends_with('K') {
        let n = s.trim_end_matches("KB").trim_end_matches('K');
        (n, 1024u64)
    } else if s.ends_with('B') {
        let n = s.trim_end_matches('B');
        (n, 1u64)
    } else {
        (s.as_str(), 1u64)
    };

    let num: u64 = num_part
        .trim()
        .parse()
        .context(format!("invalid size: '{}'", s))?;
    Ok(num * multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_size() {
        assert_eq!(parse_size("1K").unwrap(), 1024);
        assert_eq!(parse_size("1M").unwrap(), 1048576);
        assert_eq!(parse_size("2G").unwrap(), 2147483648);
        assert_eq!(parse_size("500").unwrap(), 500);
        assert_eq!(parse_size("100KB").unwrap(), 102400);
    }

    #[test]
    fn test_sanitize_filename() {
        assert_eq!(sanitize_filename("hello.txt"), "hello.txt");
        assert_eq!(sanitize_filename("file:name?.txt"), "file_name_.txt");
        assert_eq!(sanitize_filename("path\\to\\file"), "path_to_file");
    }
}
