mod check_volume;
mod directory_index;
#[allow(dead_code)]
mod extractor;
mod fsck;
mod fsck_log;
mod link_repair;
#[cfg(target_os = "macos")]
mod macos_disk;
#[allow(dead_code)]
mod parser;
#[allow(dead_code)]
mod rebuilder;
#[allow(dead_code)]
mod repairer;
#[allow(dead_code)]
mod scanner;
#[allow(dead_code)]
mod types;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use glob::Pattern;
use log::{info, warn};

use extractor::{parse_size, ExtractOptions};
use repairer::RepairOptions;

#[derive(Parser)]
#[command(
    name = "rust-ntfs-recover",
    about = "NTFS data recovery tool — brute-force MFT scanning for corrupted volumes",
    version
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

    /// Repair the $MFT by rewriting record 0 with correct data runs from the scan.
    Repair {
        /// Path to raw device or disk image.
        #[arg(value_name = "DEVICE_OR_IMAGE")]
        device: String,

        /// Show what would be written without modifying the disk.
        #[arg(long)]
        dry_run: bool,

        /// Path to save backup of original record 0.
        #[arg(long)]
        backup: Option<String>,

        /// Also repair $MFTMirr (mirror of first 4 MFT records).
        #[arg(long)]
        fix_mirror: bool,

        /// Reconstruct fragment map from all scanned records instead of
        /// using the partial map from $MFT record 0's data runs.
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
        } => {
            let report = fsck::check(&source)?;
            report.print(json)?;
            if report.has_findings() {
                std::process::exit(2);
            }
        }

        Commands::Check { source, record, forward_only, json } => {
            let report = directory_index::check(&source, record, forward_only)?;
            report.print(json)?;
            if !report.findings.is_empty() {
                std::process::exit(2);
            }
        }

        Commands::RepairIndex { source, record, output } => {
            directory_index::repair_copy(&source, record, output.as_deref())?;
        }

        Commands::RepairLink { source, record, name, reference, backup } => {
            link_repair::repair(&source, record, &name, reference, backup.as_deref())?;
        }

        Commands::RestoreLink { source, backup } => {
            link_repair::restore(&source, &backup)?;
        }

        Commands::Scan { device } => {
            let device_path = PathBuf::from(&device);
            info!("Starting scan of {}", device_path.display());

            let result = scanner::scan_device(
                &device_path,
                &cli.scan_file,
                cli.cluster_size,
                cli.threads,
            )?;

            println!(
                "\nScan complete: {} MFT records found. Saved to {}",
                result.records.len(),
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
            let tree = rebuilder::rebuild_tree(&scan, include_deleted)?;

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

            // Use a dummy path since we're just listing.
            extractor::extract_files(std::path::Path::new("/dev/null"), &tree, scan.cluster_size, &opts)?;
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
                info!("No existing scan found, scanning {}...", device_path.display());
                scanner::scan_device(
                    &device_path,
                    &cli.scan_file,
                    cli.cluster_size,
                    cli.threads,
                )?
            };

            // Rebuild tree.
            let tree = rebuilder::rebuild_tree(&scan, include_deleted)?;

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

            extractor::extract_files(&device_path, &tree, scan.cluster_size, &opts)?;
        }

        Commands::Repair {
            device,
            dry_run,
            backup,
            fix_mirror,
            reconstruct,
        } => {
            let device_path = PathBuf::from(&device);

            // Load existing scan.
            let mut scan = scanner::load_scan(&cli.scan_file)
                .context("No scan file found. Run 'scan' first.")?;

            info!(
                "Loaded scan: {} records, {} MFT fragments",
                scan.records.len(),
                scan.mft_fragments.len()
            );

            if reconstruct {
                let original_frags = scan.mft_fragments.clone();

                // Determine the VCN boundary for record 0. The MFT's $DATA
                // may be split across record 0 and extension records (e.g.
                // record 15). We only reconstruct record 0's portion.
                // end_vcn from record 0's $DATA = 1,154,035 → records 0 through 4,616,143.
                let rpc = scan.cluster_size as u64 / scan.mft_record_size as u64;
                let max_record = if !original_frags.is_empty() {
                    // Use the end VCN from the original: the scanner stored
                    // fragments covering VCN 0 through the parsed extent.
                    // The total clusters in original_frags is a lower bound
                    // (may be truncated by corruption). Read the actual end_vcn
                    // from the $DATA attribute header on disk.
                    let orig_total: u64 = original_frags.iter().map(|f| f.cluster_count).sum();
                    info!("Original fragments cover {} clusters ({} records)", orig_total, orig_total * rpc);
                    info!("Searching scan data for record 0's $DATA end VCN...");

                    // Find record 0 in the scan data and parse its $DATA end_vcn.
                    let end_vcn = scan.records.iter()
                        .find(|r| r.mft_record_number == 0 && r.base_record == 0)
                        .and_then(|r| {
                            use crate::parser::attributes::{iterate_attributes, ATTR_DATA};
                            let first_attr = u16::from_le_bytes([r.raw_data[0x14], r.raw_data[0x15]]);
                            let attrs = iterate_attributes(&r.raw_data, first_attr);
                            attrs.iter()
                                .find(|a| a.header.attr_type == ATTR_DATA && a.header.name_length == 0 && a.header.non_resident)
                                .and_then(|a| a.non_resident.as_ref())
                                .map(|nr| nr.end_vcn)
                        });

                    if let Some(evcn) = end_vcn {
                        let max_rec = (evcn + 1) * rpc - 1;
                        info!("Record 0 $DATA end VCN = {} → reconstructing records 0-{}", evcn, max_rec);
                        Some(max_rec)
                    } else {
                        warn!("Could not find record 0's $DATA end VCN, reconstructing all");
                        None
                    }
                } else {
                    None
                };

                let reconstructed = repairer::reconstruct_fragments(
                    &scan.records,
                    scan.cluster_size,
                    scan.mft_record_size,
                    max_record,
                );

                repairer::print_fragment_comparison(
                    "Original (from record 0)",
                    &original_frags,
                    "Reconstructed (from scan)",
                    &reconstructed,
                    scan.cluster_size,
                    scan.mft_record_size,
                );

                // Use the reconstructed map.
                scan.mft_fragments = reconstructed;
            }

            let opts = RepairOptions {
                dry_run,
                backup_path: backup,
                fix_mirror,
                fit_record: false,
            };

            if !dry_run {
                // Safety confirmation.
                eprintln!(
                    "\n⚠️  WARNING: This will overwrite MFT record 0 on {}.",
                    device_path.display()
                );
                eprintln!("   The original record will be backed up first.");
                eprintln!("   Make sure you have a full disk image backup before proceeding.");
                eprint!("\n   Type 'yes' to continue: ");

                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            repairer::repair_mft(&device_path, &scan, &opts)?;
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
