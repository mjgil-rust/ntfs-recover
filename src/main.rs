#[allow(dead_code)]
mod extractor;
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
use log::info;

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
        } => {
            let device_path = PathBuf::from(&device);

            // Load existing scan.
            let scan = scanner::load_scan(&cli.scan_file)
                .context("No scan file found. Run 'scan' first.")?;

            info!(
                "Loaded scan: {} records, {} MFT fragments",
                scan.records.len(),
                scan.mft_fragments.len()
            );

            let opts = RepairOptions {
                dry_run,
                backup_path: backup,
                fix_mirror,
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
