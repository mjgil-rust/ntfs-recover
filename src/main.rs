mod allocation_repair;
mod check_volume;
mod diag;
mod directory_index;
#[allow(dead_code)]
mod extractor;
mod fsck;
mod fsck_log;
mod image_repair;
mod index_cache;
mod journal_repair;
mod link_repair;
#[cfg(target_os = "macos")]
mod macos_disk;
#[allow(dead_code)]
mod parser;
mod read_cache;
#[allow(dead_code)]
mod rebuilder;
#[allow(dead_code)]
mod repair_all;
mod repair_plan;
mod repairer;
#[allow(dead_code)]
mod scan_cache;
mod scanner;
#[allow(dead_code)]
mod types;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use glob::Pattern;
use log::info;

use extractor::{parse_size, ExtractOptions};
use repairer::RepairOptions;

#[derive(Parser)]
#[command(
    name = "rust-ntfs-recover",
    about = "NTFS data recovery tool — brute-force MFT scanning for corrupted volumes",
    version = concat!(env!("CARGO_PKG_VERSION"), " (revision ", env!("NTFS_RECOVER_REVISION"), ")")
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Path to raw device (/dev/nvme1n1p1) or disk image.
    #[arg(global = true)]
    device: Option<String>,

    /// Path to save/load scan results.
    #[arg(short = 's', long, default_value = "./scan.rntfs", global = true)]
    scan_file: PathBuf,

    /// Override cluster size auto-detection (bytes).
    #[arg(long, global = true)]
    cluster_size: Option<u32>,

    /// Number of threads for scanning.
    #[arg(long, default_value_t = num_cpus(), global = true)]
    threads: usize,

    /// Persistent read cache for fsck, repair-all, and record/index diagnostics.
    #[arg(long, global = true)]
    cache: Option<PathBuf>,

    /// Verbose output.
    #[arg(short, long, global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Check consistency across an unmounted NTFS partition or image (read-only).
    Fsck {
        /// NTFS partition image or macOS partition device.
        source: PathBuf,
        /// Run read-only checks (the default).
        #[arg(long)]
        check: bool,
        /// Print findings and counts as JSON.
        #[arg(long)]
        json: bool,
        /// Also compare the backup boot sector with the primary boot sector.
        /// Windows chkdsk ignores this mismatch; opt in for ntfs-3g-style checks.
        #[arg(long)]
        check_backup_boot: bool,
    },

    /// Mark clusters with verified owners allocated in a new image.
    RepairBitmap {
        /// NTFS partition image.
        source: PathBuf,
        /// Write a verified new image. Omit to preview.
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Replay a pending journal on a new image using NTFS-3G's ntfsrecover.
    ReplayJournal {
        /// NTFS partition image.
        source: PathBuf,
        /// Write a verified new image.
        #[arg(long)]
        output: PathBuf,
    },

    /// Check an NTFS directory index without writing to the volume.
    Check {
        /// NTFS partition image or macOS partition device.
        source: PathBuf,
        /// MFT directory record number (5 is the root directory).
        #[arg(long, default_value_t = 5)]
        record: u64,
        /// Skip scanning the MFT for missing index entries.
        #[arg(long)]
        forward_only: bool,
        /// Print findings as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Preview removal of stale index leaf entries, or repair an image copy.
    RepairIndex {
        /// NTFS partition image or macOS partition device for a read-only preview.
        source: PathBuf,
        /// MFT directory record number (5 is the root directory).
        #[arg(long, default_value_t = 5)]
        record: u64,
        /// Write a verified new image. Omit to preview.
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Rebuild a directory's leaf entries from verified MFT names on an image copy.
    RebuildIndex {
        /// NTFS partition image.
        source: PathBuf,
        /// MFT directory record number (5 is the root directory).
        #[arg(long, default_value_t = 5)]
        record: u64,
        /// Write a verified new image.
        #[arg(long)]
        output: PathBuf,
    },

    /// Preview or remove one stale directory link to a reserved MFT record.
    RepairLink {
        /// NTFS partition image or unmounted macOS partition device.
        source: PathBuf,
        /// Directory MFT record number.
        #[arg(long)]
        record: u64,
        /// Exact spelling of the stale index entry.
        #[arg(long)]
        name: String,
        /// Full decimal NTFS file reference, including its sequence number.
        #[arg(long)]
        reference: u64,
        /// Create this recovery backup and apply the verified repair. Omit to preview.
        #[arg(long)]
        backup: Option<PathBuf>,
    },

    /// Restore the original sectors from a repair-link recovery backup.
    RestoreLink {
        /// The same NTFS partition image or unmounted macOS partition device.
        source: PathBuf,
        #[arg(long)]
        backup: PathBuf,
    },

    /// Plan or execute a full-volume metadata repair (dry-run by default).
    RepairAll {
        /// NTFS partition image or unmounted macOS partition device.
        source: PathBuf,
        /// Apply the planned repairs (default is a read-only dry run).
        #[arg(long)]
        execute: bool,
        /// Write a verified repaired partition image (regular image source only).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Save original/replacement sectors before an in-place repair.
        #[arg(long)]
        backup: Option<PathBuf>,
        /// In-place mode: skip the backup file (requires --yes-no-backup).
        #[arg(long)]
        no_backup: bool,
        /// Explicitly confirm a no-backup in-place repair.
        #[arg(long)]
        yes_no_backup: bool,
        /// Allow repairing a dirty volume whose $LogFile is filled with 0xff.
        #[arg(long)]
        allow_unverified_log: bool,
        /// Apply planned edits even when some findings remain blocked.
        #[arg(long)]
        allow_partial: bool,
        /// Clear $Bitmap bits for allocated clusters with no metadata owner.
        #[arg(long)]
        release_unclaimed: bool,
        /// Cross-link policy: report (default) or keep-first (sparsify later claim).
        #[arg(long, default_value = "report")]
        cross_link_policy: String,
        /// Orphan parent policy: report (default) or detach (delete unreachable
        /// records whose FILE_NAME has no provable live parent; use --backup).
        #[arg(long, default_value = "report")]
        orphan_policy: String,
        /// Bound the number of directory records planned in this run.
        #[arg(long)]
        max_records: Option<usize>,
        /// Refuse to plan/execute more than this many sector edits.
        #[arg(long)]
        max_edits: Option<usize>,
        /// Print the plan/result as JSON.
        #[arg(long)]
        json: bool,
        /// Also check and repair the backup boot sector against the primary
        /// (Windows chkdsk ignores this mismatch; opt in for ntfs-3g-style repair).
        #[arg(long)]
        check_backup_boot: bool,
    },

    /// Dump structural facts about individual MFT records without writing.
    DiagRecord {
        /// NTFS partition image or macOS partition device.
        source: PathBuf,
        /// MFT record numbers to inspect (repeatable).
        #[arg(long = "record", required = true)]
        records: Vec<u64>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Dump a directory's $I30 tree and live key volume without writing.
    DiagIndex {
        /// NTFS partition image or macOS partition device.
        source: PathBuf,
        /// MFT directory record numbers to inspect (repeatable).
        #[arg(long = "record", required = true)]
        records: Vec<u64>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Dump extension-record base checks without writing.
    DiagUnclaimed {
        /// NTFS partition image or macOS partition device.
        source: PathBuf,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },

    DiagExtension {
        /// NTFS partition image or macOS partition device.
        source: PathBuf,
        /// MFT record numbers to inspect (repeatable).
        #[arg(long = "record", required = true)]
        records: Vec<u64>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Restore original sectors from a repair-all backup file.
    RestoreRepair {
        /// The same NTFS partition image or unmounted macOS partition device.
        source: PathBuf,
        #[arg(long)]
        backup: PathBuf,
    },

    /// Scan disk for MFT records.
    Scan {
        /// Path to raw device or disk image.
        #[arg(value_name = "DEVICE_OR_IMAGE")]
        device: String,
    },

    /// List found files (requires prior scan).
    List {
        /// Path to raw device or disk image (optional, used for context).
        #[arg(value_name = "DEVICE_OR_IMAGE")]
        device: Option<String>,

        /// File pattern to match (repeatable).
        #[arg(short, long)]
        pattern: Vec<String>,

        /// Minimum file size (e.g., 1K, 1M, 1G).
        #[arg(long)]
        min_size: Option<String>,

        /// Maximum file size.
        #[arg(long)]
        max_size: Option<String>,

        /// Include deleted file records.
        #[arg(long)]
        include_deleted: bool,
    },

    /// Extract files to output directory.
    Extract {
        /// Path to raw device or disk image.
        #[arg(value_name = "DEVICE_OR_IMAGE")]
        device: String,

        /// Output directory for recovered files.
        #[arg(short, long, default_value = "./recovered")]
        output: PathBuf,

        /// File pattern to recover (repeatable).
        #[arg(short, long)]
        pattern: Vec<String>,

        /// Minimum file size (e.g., 1K, 1M, 1G).
        #[arg(long)]
        min_size: Option<String>,

        /// Maximum file size.
        #[arg(long)]
        max_size: Option<String>,

        /// List files without extracting.
        #[arg(long)]
        list_only: bool,

        /// Flatten output (no directory structure).
        #[arg(long)]
        no_dirs: bool,

        /// Include deleted file records.
        #[arg(long)]
        include_deleted: bool,

        /// Show what would be extracted without writing.
        #[arg(long)]
        dry_run: bool,
    },

    /// Preview MFT repair or publish a verified new partition image.
    Repair {
        /// NTFS partition device or image read as the source.
        #[arg(value_name = "DEVICE_OR_IMAGE")]
        device: String,

        /// Preview the repair. This is the default.
        #[arg(long, conflicts_with = "output")]
        dry_run: bool,

        /// Publish a verified repaired image at a new path.
        #[arg(long)]
        output: Option<PathBuf>,

        /// Save the original and replacement sectors in a new backup file.
        #[arg(long, requires = "output")]
        backup: Option<PathBuf>,

        /// Include mirror record 0 in the plan if it also requires repair.
        #[arg(long)]
        fix_mirror: bool,

        /// Reconstruct record 0 DATA from scan evidence when both copies fail.
        #[arg(long)]
        reconstruct: bool,
    },
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging.
    let log_level = if cli.verbose { "debug" } else { "info" };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(log_level))
        .format_timestamp_secs()
        .init();

    match cli.command {
        Commands::Fsck {
            source,
            check: _,
            json,
            check_backup_boot,
        } => {
            let report =
                fsck::check_with_options(&source, cli.cache.as_deref(), check_backup_boot)?;
            report.print(json)?;
            if report.has_findings() {
                std::process::exit(2);
            }
        }

        Commands::RepairBitmap { source, output } => {
            allocation_repair::repair(&source, output.as_deref())?;
        }

        Commands::ReplayJournal { source, output } => {
            journal_repair::replay(&source, &output)?;
        }

        Commands::Check {
            source,
            record,
            forward_only,
            json,
        } => {
            let report = directory_index::check(&source, record, forward_only)?;
            report.print(json)?;
            if !report.findings.is_empty() {
                std::process::exit(2);
            }
        }

        Commands::RepairIndex {
            source,
            record,
            output,
        } => {
            directory_index::repair_copy(&source, record, output.as_deref())?;
        }

        Commands::RebuildIndex {
            source,
            record,
            output,
        } => {
            directory_index::rebuild_copy(&source, record, &output)?;
        }

        Commands::RepairLink {
            source,
            record,
            name,
            reference,
            backup,
        } => {
            link_repair::repair(&source, record, &name, reference, backup.as_deref())?;
        }

        Commands::RestoreLink { source, backup } => {
            link_repair::restore(&source, &backup)?;
        }

        Commands::RepairAll {
            source,
            execute,
            output,
            backup,
            no_backup,
            yes_no_backup,
            allow_unverified_log,
            allow_partial,
            release_unclaimed,
            cross_link_policy,
            orphan_policy,
            max_records,
            max_edits,
            json,
            check_backup_boot,
        } => {
            let clean = repair_all::run(
                &source,
                &repair_all::Options {
                    execute,
                    output,
                    backup,
                    no_backup,
                    yes_no_backup,
                    allow_unverified_log,
                    allow_partial,
                    release_unclaimed,
                    cross_link_policy,
                    orphan_policy,
                    max_records,
                    max_edits,
                    json,
                    cache: cli.cache.clone(),
                    check_backup_boot,
                },
            )?;
            if !clean {
                std::process::exit(2);
            }
        }

        Commands::DiagUnclaimed { source, json } => {
            diag::diagnose_unclaimed(&source, cli.cache.as_deref(), json)?;
        }

        Commands::DiagExtension {
            source,
            records,
            json,
        } => {
            diag::diagnose_extension(&source, &records, cli.cache.as_deref(), json)?;
        }

        Commands::DiagIndex {
            source,
            records,
            json,
        } => {
            diag::diagnose_index(&source, &records, cli.cache.as_deref(), json)?;
        }

        Commands::DiagRecord {
            source,
            records,
            json,
        } => {
            diag::diagnose(&source, &records, cli.cache.as_deref(), json)?;
        }

        Commands::RestoreRepair { source, backup } => {
            repair_all::restore_backup(&source, &backup, cli.cache.as_deref())?;
        }

        Commands::Scan { device } => {
            let device_path = PathBuf::from(&device);
            info!("Starting scan of {}", device_path.display());

            let result =
                scanner::scan_device(&device_path, &cli.scan_file, cli.cluster_size, cli.threads)?;

            println!(
                "\nScan complete: {} MFT records found. Saved to {}",
                result.scan.records.len(),
                cli.scan_file.display()
            );
        }

        Commands::List {
            device: _,
            pattern,
            min_size,
            max_size,
            include_deleted,
        } => {
            // Load scan results.
            let scan = scanner::load_scan(&cli.scan_file)
                .context("No scan file found. Run 'scan' first.")?;

            // Rebuild tree.
            let tree = rebuilder::rebuild_tree(&scan.scan, include_deleted, None)?;

            // Parse filters.
            let patterns = parse_patterns(&pattern)?;
            let min = min_size.as_ref().map(|s| parse_size(s)).transpose()?;
            let max = max_size.as_ref().map(|s| parse_size(s)).transpose()?;

            // List with filters applied.
            let opts = ExtractOptions {
                output_dir: PathBuf::new(), // unused for list
                patterns,
                min_size: min,
                max_size: max,
                list_only: true,
                no_dirs: false,
                dry_run: false,
                include_deleted,
            };

            extractor::extract_files(None, &tree, &[], scan.scan.cluster_size, &opts)?;
        }

        Commands::Extract {
            device,
            output,
            pattern,
            min_size,
            max_size,
            list_only,
            no_dirs,
            include_deleted,
            dry_run,
        } => {
            let device_path = PathBuf::from(&device);

            // Try to load existing scan, or perform a new one.
            let scan = if cli.scan_file.exists() {
                info!("Loading existing scan from {}", cli.scan_file.display());
                scanner::load_scan(&cli.scan_file)?
            } else {
                info!(
                    "No existing scan found, scanning {}...",
                    device_path.display()
                );
                scanner::scan_device(&device_path, &cli.scan_file, cli.cluster_size, cli.threads)?
            };

            // Rebuild tree.
            let mut source = scan.open_source(&device_path)?;
            let tree = rebuilder::rebuild_tree(&scan.scan, include_deleted, Some(&mut source))?;

            // Parse filters.
            let patterns = parse_patterns(&pattern)?;
            let min = min_size.as_ref().map(|s| parse_size(s)).transpose()?;
            let max = max_size.as_ref().map(|s| parse_size(s)).transpose()?;

            let opts = ExtractOptions {
                output_dir: output,
                patterns,
                min_size: min,
                max_size: max,
                list_only,
                no_dirs,
                dry_run,
                include_deleted,
            };

            extractor::extract_files(
                Some(source),
                &tree,
                &scan.scan.records,
                scan.scan.cluster_size,
                &opts,
            )?;
        }

        Commands::Repair {
            device,
            dry_run: _,
            output,
            backup,
            fix_mirror,
            reconstruct,
        } => {
            let scan = scanner::load_scan(&cli.scan_file)
                .context("Cannot load scan file. Run 'scan' first.")?;
            repairer::repair_mft(
                std::path::Path::new(&device),
                &scan,
                &RepairOptions {
                    output: output.as_deref(),
                    backup: backup.as_deref(),
                    fix_mirror,
                    reconstruct,
                },
            )?;
        }
    }

    Ok(())
}

fn parse_patterns(strings: &[String]) -> Result<Vec<Pattern>> {
    strings
        .iter()
        .map(|s| Pattern::new(s).context(format!("invalid glob pattern: '{}'", s)))
        .collect()
}
