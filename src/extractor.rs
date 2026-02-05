use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use glob::Pattern;
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, info, warn};

use crate::types::{DirectoryTree, FileEntry};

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
    device_path: &Path,
    tree: &DirectoryTree,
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
    let mut device = File::open(device_path).context("failed to open device/image for reading")?;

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
        match extract_single_file(&mut device, entry, cluster_size, &opts.output_dir, opts.no_dirs)
        {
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

    pb.finish_with_message(format!(
        "Extracted: {}, Failed: {}",
        extracted, failed
    ));

    info!(
        "Extraction complete: {} extracted, {} failed",
        extracted, failed
    );
    Ok(())
}

/// Extract a single file to the output directory.
fn extract_single_file(
    device: &mut File,
    entry: &FileEntry,
    cluster_size: u32,
    output_dir: &Path,
    flatten: bool,
) -> Result<()> {
    let rel_path = entry.full_path.as_deref().unwrap_or(&entry.filename);

    let output_path = if flatten {
        // Flatten: use just the filename, handling conflicts.
        output_dir.join(sanitize_filename(&entry.filename))
    } else {
        let sanitized = sanitize_path(rel_path);
        output_dir.join(&sanitized)
    };

    // Handle filename conflicts.
    let output_path = ensure_unique_path(&output_path);

    // Create parent directories.
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent).context("failed to create parent directories")?;
    }

    let mut out_file = File::create(&output_path).context("failed to create output file")?;

    if let Some(resident) = &entry.resident_data {
        // Resident data: write directly.
        out_file
            .write_all(resident)
            .context("failed to write resident data")?;
    } else if !entry.data_runs.is_empty() {
        // Non-resident data: read from disk using data runs.
        let mut remaining = entry.file_size;
        let cs = cluster_size as u64;

        for run in &entry.data_runs {
            if remaining == 0 {
                break;
            }

            if run.is_sparse {
                // Sparse run: write zeros.
                let bytes = (run.cluster_count * cs).min(remaining);
                let zeros = vec![0u8; bytes.min(1024 * 1024) as usize];
                let mut written = 0u64;
                while written < bytes {
                    let chunk = (bytes - written).min(zeros.len() as u64) as usize;
                    out_file.write_all(&zeros[..chunk])?;
                    written += chunk as u64;
                }
                remaining -= bytes;
                continue;
            }

            let disk_offset = run.cluster_offset * cs;
            device.seek(SeekFrom::Start(disk_offset))?;

            let total_bytes = run.cluster_count * cs;
            let to_read = total_bytes.min(remaining);

            // Read in 1 MB chunks.
            let mut buf = vec![0u8; (1024 * 1024).min(to_read as usize)];
            let mut read_so_far = 0u64;

            while read_so_far < to_read {
                let chunk_size = (to_read - read_so_far).min(buf.len() as u64) as usize;
                let n = device.read(&mut buf[..chunk_size])?;
                if n == 0 {
                    warn!("Unexpected EOF reading data run");
                    break;
                }
                out_file.write_all(&buf[..n])?;
                read_so_far += n as u64;
            }

            remaining -= read_so_far;
        }
    }
    // else: empty file, nothing to write.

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

    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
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
