use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use log::{info, warn};

use crate::parser::boot_sector::BootSector;
use crate::parser::data_runs::{encode_data_runs, DataRun};
use crate::scanner::read_boot_sector;
use crate::types::{MftFragment, ScanResult, ScannedRecord};

/// Options for the repair command.
pub struct RepairOptions {
    pub dry_run: bool,
    pub backup_path: Option<String>,
    pub fix_mirror: bool,
    pub fit_record: bool,
}

/// Phase 4: Repair the $MFT by writing a new record 0 with correct data runs
/// derived from the scan results.
///
/// This reconstructs the $MFT's $DATA attribute run list from the fragment map
/// built during scanning, then writes a valid MFT record 0 to the disk. After
/// this, the volume should be mountable and chkdsk/ntfsfix can handle the rest.
pub fn repair_mft(
    device_path: &Path,
    scan: &ScanResult,
    opts: &RepairOptions,
) -> Result<()> {
    // Validate we have enough information to proceed.
    if scan.mft_fragments.is_empty() {
        bail!(
            "No MFT fragments found in scan results. The scan must have found \
             MFT record 0 with parseable data runs, or fragments must be \
             reconstructed from the scan. Cannot repair without fragment map."
        );
    }

    if scan.mft_start_offset == 0 {
        bail!(
            "MFT start offset is 0 — boot sector was likely unreadable. \
             Cannot determine where to write the repaired record."
        );
    }

    let boot = read_boot_sector(device_path)?
        .context("Boot sector is required for repair — cannot determine disk geometry")?;

    info!("Repair target: {}", device_path.display());
    info!(
        "  MFT start: cluster {} (byte {:#x})",
        boot.mft_start_cluster, scan.mft_start_offset
    );
    info!(
        "  Geometry: sector={}, cluster={}, record={}",
        boot.bytes_per_sector, boot.cluster_size, scan.mft_record_size
    );
    info!("  MFT fragments: {}", scan.mft_fragments.len());

    // Convert MftFragments to DataRuns for encoding.
    let data_runs = fragments_to_data_runs(&scan.mft_fragments);
    let total_clusters: u64 = data_runs.iter().map(|r| r.cluster_count).sum();
    let total_mft_bytes = total_clusters * scan.cluster_size as u64;
    let recs_per_cluster = scan.cluster_size as u64 / scan.mft_record_size as u64;
    let total_records = total_clusters * recs_per_cluster;

    info!(
        "  Total MFT size: {} clusters ({} bytes, {} records)",
        total_clusters, total_mft_bytes, total_records
    );

    // Encode the data runs.
    let encoded_runs = encode_data_runs(&data_runs);
    info!("  Encoded data runs: {} bytes", encoded_runs.len());

    // Patch the existing record 0: read from disk, replace only the data
    // runs in the $DATA attribute, preserve everything else ($ATTRIBUTE_LIST,
    // $BITMAP, $FILE_NAME, etc.), then re-apply fixups.
    let record = patch_record_data_runs(
        device_path,
        scan.mft_start_offset,
        scan.mft_record_size,
        &boot,
        &encoded_runs,
    )?;

    // Print summary.
    println!("\n=== MFT Repair Plan ===");
    println!("Device:          {}", device_path.display());
    println!("MFT offset:      {:#x} (cluster {})", scan.mft_start_offset, boot.mft_start_cluster);
    println!("Record size:     {} bytes", scan.mft_record_size);
    println!("Fragments:       {}", scan.mft_fragments.len());
    println!("Total MFT size:  {} bytes ({} records)", total_mft_bytes, total_records);
    println!("Data runs:       {} bytes encoded", encoded_runs.len());

    println!("\nFragment map:");
    for (i, frag) in scan.mft_fragments.iter().enumerate() {
        let byte_start = frag.cluster_start * scan.cluster_size as u64;
        let byte_end = (frag.cluster_start + frag.cluster_count) * scan.cluster_size as u64;
        let rec_count = frag.cluster_count * recs_per_cluster;
        println!(
            "  [{:3}] records {:>8}-{:<8} → clusters {:>10}-{:<10} ({:#x}-{:#x}, {} records)",
            i,
            frag.logical_start,
            frag.logical_start + rec_count - 1,
            frag.cluster_start,
            frag.cluster_start + frag.cluster_count - 1,
            byte_start,
            byte_end,
            rec_count
        );
    }

    if opts.dry_run {
        println!("\n[dry-run] Would write {} bytes to offset {:#x}", record.len(), scan.mft_start_offset);
        println!("[dry-run] No changes made to disk.");

        // Dump the record as hex for inspection.
        println!("\nRecord 0 hex dump (first 128 bytes):");
        for (i, chunk) in record[..128.min(record.len())].chunks(16).enumerate() {
            print!("  {:04x}: ", i * 16);
            for b in chunk {
                print!("{:02x} ", b);
            }
            println!();
        }

        if opts.fix_mirror {
            println!(
                "\n[dry-run] Would also write $MFTMirr at cluster {} (byte {:#x})",
                boot.mft_mirror_start_cluster,
                boot.mft_mirror_start_cluster * boot.cluster_size as u64
            );
        }

        return Ok(());
    }

    // Backup the original record 0 before overwriting.
    let backup_path = opts.backup_path.clone().unwrap_or_else(|| {
        format!("mft_record0_backup_{}.bin", chrono_timestamp())
    });
    backup_record(device_path, scan.mft_start_offset, scan.mft_record_size as usize, &backup_path)?;
    println!("\nOriginal record 0 backed up to: {}", backup_path);

    // Write the new record 0.
    write_record(device_path, scan.mft_start_offset, &record)?;
    println!("Wrote repaired MFT record 0 at offset {:#x}", scan.mft_start_offset);
    println!("  (patched data runs only, preserved all other attributes)");

    // Optionally fix $MFTMirr.
    if opts.fix_mirror {
        let mirror_offset = boot.mft_mirror_start_cluster * boot.cluster_size as u64;
        let mirror_backup = format!("mftmirr_record0_backup_{}.bin", chrono_timestamp());
        backup_record(device_path, mirror_offset, scan.mft_record_size as usize, &mirror_backup)?;
        println!("Original $MFTMirr record 0 backed up to: {}", mirror_backup);

        write_record(device_path, mirror_offset, &record)?;
        println!("Wrote repaired $MFTMirr record 0 at offset {:#x}", mirror_offset);
    }

    println!("\nRepair complete. Try mounting the volume or running:");
    println!("  sudo ntfsfix {}", device_path.display());
    println!("  sudo mount -t ntfs-3g {} /mnt/recovered", device_path.display());

    Ok(())
}

// ── Fragment reconstruction from brute-force scan ───────────────────────

/// Reconstruct the complete MFT fragment map from all scanned records.
///
/// For every record, delta = disk_offset - (mft_record_number × record_size)
/// is constant for all records within the same physical MFT extent.
/// We group by delta, then find contiguous logical ranges within each group.
pub fn reconstruct_fragments(
    records: &[ScannedRecord],
    cluster_size: u32,
    record_size: u32,
    max_record: Option<u64>,
) -> Vec<MftFragment> {
    let rpc = cluster_size as u64 / record_size as u64;
    let rs = record_size as u64;
    let cs = cluster_size as u64;

    let max_desc = max_record.map(|m| format!(" (capped to record {})", m)).unwrap_or_default();
    info!("Reconstructing fragment map from {} scanned records{}...", records.len(), max_desc);

    // Step 1: Deduplicate by mft_record_number. Keep highest sequence number.
    // Skip extension records (base_record != 0).
    // If max_record is set, skip records beyond that limit.
    let mut best: HashMap<u64, (u64, u16)> = HashMap::new();
    let mut skipped_ext = 0u64;
    let mut skipped_range = 0u64;
    for rec in records {
        if rec.base_record != 0 {
            skipped_ext += 1;
            continue;
        }
        if let Some(max) = max_record {
            if rec.mft_record_number > max {
                skipped_range += 1;
                continue;
            }
        }
        let entry = best
            .entry(rec.mft_record_number)
            .or_insert((rec.disk_offset, rec.sequence_number));
        if rec.sequence_number > entry.1 {
            *entry = (rec.disk_offset, rec.sequence_number);
        }
    }
    if skipped_range > 0 {
        info!("  {} records beyond max_record limit (in extension records)", skipped_range);
    }
    info!(
        "  {} unique base records ({} extension records skipped)",
        best.len(),
        skipped_ext
    );

    // Step 2: Compute delta = disk_offset - mft_num * record_size.
    // Group by delta.
    let mut delta_groups: HashMap<i64, Vec<u64>> = HashMap::new();
    for (&mft_num, &(disk_offset, _)) in &best {
        let delta = disk_offset as i64 - (mft_num as i64 * rs as i64);
        delta_groups.entry(delta).or_default().push(mft_num);
    }
    info!("  {} distinct delta groups", delta_groups.len());

    // Step 3: Each delta group = one fragment. All records within a delta
    // group share the same physical-to-logical mapping. Gaps are just records
    // that were overwritten or not found during scanning, not extent boundaries.
    let mut fragments: Vec<MftFragment> = Vec::new();

    for (delta, mft_nums) in &delta_groups {
        let first = *mft_nums.iter().min().unwrap();
        let last = *mft_nums.iter().max().unwrap();
        if let Some(frag) = make_fragment(*delta, first, last, cs, rs, rpc) {
            fragments.push(frag);
        }
    }

    // Step 4: Filter tiny fragments (< 4 clusters = 16 records). These are
    // likely stale records from a previous MFT layout that coincidentally
    // have their own delta.
    let before = fragments.len();
    fragments.retain(|f| f.cluster_count >= 4);
    let dropped = before - fragments.len();
    if dropped > 0 {
        info!("  Dropped {} tiny fragments (< 4 clusters, likely stale)", dropped);
    }

    // Sort by logical_start.
    fragments.sort_by_key(|f| f.logical_start);

    // Step 5: Cap fragments to max_record if set.
    if let Some(max) = max_record {
        let max_logical_end = max + 1;
        for frag in &mut fragments {
            let frag_end = frag.logical_start + frag.cluster_count * rpc;
            if frag_end > max_logical_end {
                let new_count = (max_logical_end.saturating_sub(frag.logical_start) + rpc - 1) / rpc;
                if new_count == 0 {
                    frag.cluster_count = 0; // will be filtered
                } else {
                    frag.cluster_count = new_count;
                }
            }
        }
        fragments.retain(|f| f.cluster_count > 0);
    }

    // Step 6: Merge overlapping or adjacent fragments with the same physical layout.
    let merged = merge_adjacent_fragments(&fragments, rpc);

    let total_clusters: u64 = merged.iter().map(|f| f.cluster_count).sum();
    let total_records = total_clusters * rpc;
    info!(
        "  Reconstructed: {} fragments, {} clusters, {} records",
        merged.len(),
        total_clusters,
        total_records
    );

    merged
}

/// Create an MftFragment from a delta group's contiguous run.
fn make_fragment(
    delta: i64,
    first_mft: u64,
    last_mft: u64,
    cluster_size: u64,
    record_size: u64,
    rpc: u64,
) -> Option<MftFragment> {
    // Align to cluster boundaries.
    let logical_start = first_mft - (first_mft % rpc);
    let logical_end_exclusive = ((last_mft / rpc) + 1) * rpc;
    let cluster_count = (logical_end_exclusive - logical_start) / rpc;

    // Compute cluster_start from delta.
    let disk_offset_start = delta + (logical_start as i64 * record_size as i64);
    if disk_offset_start < 0 {
        return None;
    }
    let cluster_start = disk_offset_start as u64 / cluster_size;

    // Sanity: cluster_start should be cluster-aligned.
    if (disk_offset_start as u64) % cluster_size != 0 {
        warn!(
            "Fragment at logical {} has non-aligned disk offset {:#x}",
            logical_start, disk_offset_start
        );
        return None;
    }

    Some(MftFragment {
        logical_start,
        cluster_start,
        cluster_count,
    })
}

/// Merge adjacent fragments that are contiguous both logically and physically.
fn merge_adjacent_fragments(fragments: &[MftFragment], rpc: u64) -> Vec<MftFragment> {
    if fragments.is_empty() {
        return Vec::new();
    }

    let mut merged: Vec<MftFragment> = Vec::new();
    merged.push(fragments[0].clone());

    for frag in &fragments[1..] {
        let last = merged.last_mut().unwrap();
        let last_logical_end = last.logical_start + last.cluster_count * rpc;
        let last_cluster_end = last.cluster_start + last.cluster_count;

        if frag.logical_start == last_logical_end && frag.cluster_start == last_cluster_end {
            // Contiguous — merge.
            last.cluster_count += frag.cluster_count;
        } else if frag.logical_start < last_logical_end {
            // Overlapping — take the longer one (skip the overlap).
            let frag_logical_end = frag.logical_start + frag.cluster_count * rpc;
            if frag_logical_end > last_logical_end {
                // frag extends beyond last — adjust and append.
                let overlap_clusters =
                    (last_logical_end - frag.logical_start) / rpc;
                if frag.cluster_count > overlap_clusters {
                    merged.push(MftFragment {
                        logical_start: last_logical_end,
                        cluster_start: frag.cluster_start + overlap_clusters,
                        cluster_count: frag.cluster_count - overlap_clusters,
                    });
                }
            }
            // else: completely contained, skip.
        } else {
            // Gap — just append.
            merged.push(frag.clone());
        }
    }

    merged
}

/// Print a comparison between two fragment maps.
pub fn print_fragment_comparison(
    label_a: &str,
    frags_a: &[MftFragment],
    label_b: &str,
    frags_b: &[MftFragment],
    cluster_size: u32,
    record_size: u32,
) {
    let rpc = cluster_size as u64 / record_size as u64;
    let clusters_a: u64 = frags_a.iter().map(|f| f.cluster_count).sum();
    let clusters_b: u64 = frags_b.iter().map(|f| f.cluster_count).sum();
    let records_a = clusters_a * rpc;
    let records_b = clusters_b * rpc;

    println!("\n=== Fragment Map Comparison ===");
    println!(
        "  {:<28} {:>5} fragments, {:>10} clusters, {:>10} records",
        format!("{}:", label_a),
        frags_a.len(),
        clusters_a,
        records_a
    );
    println!(
        "  {:<28} {:>5} fragments, {:>10} clusters, {:>10} records",
        format!("{}:", label_b),
        frags_b.len(),
        clusters_b,
        records_b
    );

    if clusters_b > clusters_a {
        let diff = clusters_b - clusters_a;
        let diff_recs = diff * rpc;
        println!(
            "  {:<28} {:>5} fragments, {:>10} clusters, {:>10} records  (+{:.1}%)",
            "Difference:",
            frags_b.len() as i64 - frags_a.len() as i64,
            diff,
            diff_recs,
            diff as f64 / clusters_a as f64 * 100.0
        );
    } else if clusters_a > clusters_b {
        let diff = clusters_a - clusters_b;
        let diff_recs = diff * rpc;
        println!(
            "  {} has {} more clusters ({} records)",
            label_a, diff, diff_recs
        );
    } else {
        println!("  Maps are identical in size.");
    }

    // Show fragments unique to B (the reconstructed map).
    println!("\n  {} fragment map:", label_b);
    for (i, frag) in frags_b.iter().enumerate() {
        let rec_count = frag.cluster_count * rpc;
        let in_a = frags_a.iter().any(|a| {
            a.logical_start == frag.logical_start
                && a.cluster_start == frag.cluster_start
                && a.cluster_count == frag.cluster_count
        });
        let marker = if in_a { "  " } else { "+ " };
        println!(
            "  {}[{:3}] records {:>8}-{:<8} → clusters {:>10}-{:<10} ({} records)",
            marker,
            i,
            frag.logical_start,
            frag.logical_start + rec_count - 1,
            frag.cluster_start,
            frag.cluster_start + frag.cluster_count - 1,
            rec_count
        );
    }
}

/// Convert MftFragments to DataRuns suitable for encoding.
fn fragments_to_data_runs(fragments: &[MftFragment]) -> Vec<DataRun> {
    fragments
        .iter()
        .map(|f| DataRun {
            cluster_offset: f.cluster_start,
            cluster_count: f.cluster_count,
            is_sparse: false,
        })
        .collect()
}

/// Patch an existing MFT record's $DATA data runs in-place.
///
/// Reads the record from disk, removes the fixup, finds the unnamed $DATA
/// attribute, replaces its data runs with the new ones, re-applies fixup,
/// and returns the patched record ready to write.
///
/// This preserves all other attributes ($ATTRIBUTE_LIST, $BITMAP, $FILE_NAME,
/// $STANDARD_INFORMATION) — only the data runs within $DATA are changed.
fn patch_record_data_runs(
    device_path: &Path,
    record_offset: u64,
    record_size: u32,
    boot: &BootSector,
    new_runs: &[u8],
) -> Result<Vec<u8>> {
    let rs = record_size as usize;
    let sector_size = boot.bytes_per_sector as usize;
    let num_sectors = rs / sector_size;

    // Read the existing record from disk.
    let mut device = File::open(device_path).context("open device for reading record")?;
    device.seek(SeekFrom::Start(record_offset))?;
    let mut buf = vec![0u8; rs];
    device.read_exact(&mut buf).context("read existing MFT record")?;

    if &buf[0..4] != b"FILE" {
        bail!("Record at offset {:#x} does not have FILE signature", record_offset);
    }

    // Remove fixup array (restore original sector-end bytes).
    let usa_offset = u16::from_le_bytes([buf[0x04], buf[0x05]]) as usize;
    let _usa_size = u16::from_le_bytes([buf[0x06], buf[0x07]]) as usize;
    let usa_sig = u16::from_le_bytes([buf[usa_offset], buf[usa_offset + 1]]);

    for i in 0..num_sectors {
        let sector_end = (i + 1) * sector_size - 2;
        let entry_offset = usa_offset + 2 + i * 2;
        let original = u16::from_le_bytes([buf[entry_offset], buf[entry_offset + 1]]);
        // Verify the sector-end word matches the USA signature.
        let found = u16::from_le_bytes([buf[sector_end], buf[sector_end + 1]]);
        if found != usa_sig {
            warn!(
                "Fixup mismatch at sector {}: found {:#06x}, expected {:#06x}",
                i, found, usa_sig
            );
        }
        buf[sector_end] = original.to_le_bytes()[0];
        buf[sector_end + 1] = original.to_le_bytes()[1];
    }

    // Walk attributes to find the unnamed $DATA (0x80).
    let first_attr = u16::from_le_bytes([buf[0x14], buf[0x15]]) as usize;
    let mut pos = first_attr;
    let mut data_attr_pos: Option<usize> = None;

    while pos + 8 < rs {
        let attr_type = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = u32::from_le_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        if attr_len == 0 || attr_len > rs {
            break;
        }
        let non_resident = buf[pos + 0x08];
        let name_length = buf[pos + 0x09];

        if attr_type == 0x80 && non_resident == 1 && name_length == 0 {
            data_attr_pos = Some(pos);
            break;
        }
        pos += attr_len;
    }

    let data_pos = data_attr_pos.context(
        "Could not find unnamed non-resident $DATA attribute in existing record",
    )?;

    let data_attr_len = u32::from_le_bytes([
        buf[data_pos + 4], buf[data_pos + 5], buf[data_pos + 6], buf[data_pos + 7],
    ]) as usize;
    let runs_offset = u16::from_le_bytes([buf[data_pos + 0x20], buf[data_pos + 0x21]]) as usize;
    let runs_start = data_pos + runs_offset;
    let runs_space = data_attr_len - runs_offset;

    info!(
        "  $DATA attribute at {:#x}, len={}, runs at {:#x}, space={} bytes",
        data_pos, data_attr_len, runs_start, runs_space
    );

    if new_runs.len() > runs_space {
        bail!(
            "New data runs ({} bytes) don't fit in existing $DATA attribute ({} bytes available). \
             Would need to restructure the record.",
            new_runs.len(),
            runs_space
        );
    }

    // Zero out the old runs area, then write the new runs.
    for b in &mut buf[runs_start..runs_start + runs_space] {
        *b = 0;
    }
    buf[runs_start..runs_start + new_runs.len()].copy_from_slice(new_runs);

    info!(
        "  Patched {} bytes of data runs (zeroed {} bytes of padding)",
        new_runs.len(),
        runs_space - new_runs.len()
    );

    // Re-apply fixup array.
    // Generate a new USA signature (increment old one, avoid 0x0000 and 0xFFFF).
    let new_sig = if usa_sig == 0xFFFE { 0x0001 } else { usa_sig.wrapping_add(1) };
    buf[usa_offset] = new_sig.to_le_bytes()[0];
    buf[usa_offset + 1] = new_sig.to_le_bytes()[1];

    for i in 0..num_sectors {
        let sector_end = (i + 1) * sector_size - 2;
        let entry_offset = usa_offset + 2 + i * 2;
        // Save current bytes into USA entry.
        buf[entry_offset] = buf[sector_end];
        buf[entry_offset + 1] = buf[sector_end + 1];
        // Replace with signature.
        buf[sector_end] = new_sig.to_le_bytes()[0];
        buf[sector_end + 1] = new_sig.to_le_bytes()[1];
    }

    Ok(buf)
}

/// Build a complete MFT record 0 ($MFT) with the given data runs.
///
/// Record layout:
///   [0x00..0x04]  FILE signature
///   [0x04..0x06]  USA offset
///   [0x06..0x08]  USA size (in words, including signature)
///   [0x08..0x10]  $LogFile sequence number (0)
///   [0x10..0x12]  Sequence number (1)
///   [0x12..0x14]  Hard link count (1)
///   [0x14..0x16]  First attribute offset
///   [0x16..0x18]  Flags (0x01 = in use)
///   [0x18..0x1C]  Real size of record (used bytes)
///   [0x1C..0x20]  Allocated size of record
///   [0x20..0x28]  Base record reference (0 — this is the base)
///   [0x28..0x2A]  Next attribute ID
///   [0x2C..0x30]  MFT record number (0)
///   [first_attr]  $STANDARD_INFORMATION attribute (0x10) — minimal
///   [...]         $FILE_NAME attribute (0x30) — "$MFT"
///   [...]         $DATA attribute (0x80) — non-resident with our data runs
///   [...]         End marker (0xFFFFFFFF)
fn build_mft_record_0(
    boot: &BootSector,
    record_size: u32,
    encoded_runs: &[u8],
    real_size: u64,
    allocated_size: u64,
) -> Result<Vec<u8>> {
    let rs = record_size as usize;
    let sector_size = boot.bytes_per_sector as usize;
    let num_sectors = rs / sector_size;
    let usa_size = (num_sectors + 1) as u16; // 1 signature word + N sector entries

    // USA is right after the fixed header (at 0x30 for NTFS 3.1).
    let usa_offset: u16 = 0x30;
    let usa_bytes = usa_size as usize * 2;
    let first_attr = usa_offset as usize + usa_bytes;
    // Align first_attr to 8 bytes.
    let first_attr = (first_attr + 7) & !7;

    let mut buf = vec![0u8; rs];

    // ── MFT record header ───────────────────────────────────────────────
    buf[0..4].copy_from_slice(b"FILE");
    buf[0x04..0x06].copy_from_slice(&usa_offset.to_le_bytes());
    buf[0x06..0x08].copy_from_slice(&usa_size.to_le_bytes());
    // LSN = 0 (will be updated by NTFS journal on next mount).
    // Sequence number = 1.
    buf[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    // Hard link count = 1.
    buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
    // First attribute offset.
    buf[0x14..0x16].copy_from_slice(&(first_attr as u16).to_le_bytes());
    // Flags: in-use (0x01).
    buf[0x16..0x18].copy_from_slice(&0x01u16.to_le_bytes());
    // Allocated size of record.
    buf[0x1C..0x20].copy_from_slice(&record_size.to_le_bytes());
    // Base record reference = 0.
    // Next attribute ID (we'll set after building attrs).
    // MFT record number = 0.
    buf[0x2C..0x30].copy_from_slice(&0u32.to_le_bytes());

    // ── Build attributes ────────────────────────────────────────────────
    let mut pos = first_attr;
    let mut next_attr_id: u16 = 0;

    // Attribute 1: $STANDARD_INFORMATION (0x10) — minimal, resident.
    // Content: 48 bytes of timestamps (all zero = 1601-01-01, fine for repair).
    {
        let si_content_len: u32 = 48;
        let si_content_offset: u16 = 0x18; // relative to attr start
        let si_attr_len: u32 = si_content_offset as u32 + si_content_len;
        let si_attr_len_padded = ((si_attr_len + 7) & !7) as u32;

        write_u32_le(&mut buf, pos + 0x00, 0x10); // type
        write_u32_le(&mut buf, pos + 0x04, si_attr_len_padded); // length
        buf[pos + 0x08] = 0; // resident
        buf[pos + 0x09] = 0; // name length
        write_u16_le(&mut buf, pos + 0x0A, 0); // name offset
        write_u16_le(&mut buf, pos + 0x0C, 0); // flags
        write_u16_le(&mut buf, pos + 0x0E, next_attr_id); // attr id
        write_u32_le(&mut buf, pos + 0x10, si_content_len); // content length
        write_u16_le(&mut buf, pos + 0x14, si_content_offset); // content offset
        // Content is all zeros (timestamps) — already zero in buf.

        pos += si_attr_len_padded as usize;
        next_attr_id += 1;
    }

    // Attribute 2: $FILE_NAME (0x30) — "$MFT", parent = root (record 5).
    {
        let mft_name: &[u16] = &[0x24, 0x4D, 0x46, 0x54]; // "$MFT" in UTF-16LE
        let fn_content_len = 0x42 + mft_name.len() * 2; // fixed fields + name
        let fn_content_offset: u16 = 0x18;
        let fn_attr_len = fn_content_offset as usize + fn_content_len;
        let fn_attr_len_padded = (fn_attr_len + 7) & !7;

        write_u32_le(&mut buf, pos + 0x00, 0x30);
        write_u32_le(&mut buf, pos + 0x04, fn_attr_len_padded as u32);
        buf[pos + 0x08] = 0; // resident
        buf[pos + 0x09] = 0; // name length
        write_u16_le(&mut buf, pos + 0x0A, 0);
        write_u16_le(&mut buf, pos + 0x0C, 0);
        write_u16_le(&mut buf, pos + 0x0E, next_attr_id);
        write_u32_le(&mut buf, pos + 0x10, fn_content_len as u32);
        write_u16_le(&mut buf, pos + 0x14, fn_content_offset);

        let c = pos + fn_content_offset as usize;
        // Parent reference: record 5 (root), sequence 1.
        let parent_ref: u64 = 5 | (1u64 << 48);
        write_u64_le(&mut buf, c + 0x00, parent_ref);
        // Timestamps: all zero.
        // Allocated size / real size: write the MFT size.
        write_u64_le(&mut buf, c + 0x28, allocated_size);
        write_u64_le(&mut buf, c + 0x30, real_size);
        // Flags: system + hidden (0x06).
        write_u32_le(&mut buf, c + 0x38, 0x06);
        // Filename length.
        buf[c + 0x40] = mft_name.len() as u8;
        // Namespace: Win32+DOS (3).
        buf[c + 0x41] = 3;
        // Filename.
        for (i, &ch) in mft_name.iter().enumerate() {
            let bytes = ch.to_le_bytes();
            buf[c + 0x42 + i * 2] = bytes[0];
            buf[c + 0x42 + i * 2 + 1] = bytes[1];
        }

        pos += fn_attr_len_padded;
        next_attr_id += 1;
    }

    // Attribute 3: $DATA (0x80) — non-resident, with our encoded data runs.
    {
        // Non-resident attribute header is 0x40 bytes before data runs.
        let data_runs_offset: u16 = 0x40;
        let data_attr_len = data_runs_offset as usize + encoded_runs.len();
        let data_attr_len_padded = (data_attr_len + 7) & !7;

        if pos + data_attr_len_padded + 4 > rs {
            bail!(
                "MFT record too small to fit data runs. Need {} bytes, \
                 record is {} bytes. Data runs are {} bytes. \
                 Use repair with --fit-record to auto-trim fragments.",
                pos + data_attr_len_padded + 4,
                rs,
                encoded_runs.len()
            );
        }

        // Compute VCN range.
        let total_clusters: u64 = scan_total_clusters_from_runs(encoded_runs);
        let end_vcn = if total_clusters > 0 { total_clusters - 1 } else { 0 };

        write_u32_le(&mut buf, pos + 0x00, 0x80); // type
        write_u32_le(&mut buf, pos + 0x04, data_attr_len_padded as u32);
        buf[pos + 0x08] = 1; // non-resident
        buf[pos + 0x09] = 0; // name length
        write_u16_le(&mut buf, pos + 0x0A, 0); // name offset
        write_u16_le(&mut buf, pos + 0x0C, 0); // flags
        write_u16_le(&mut buf, pos + 0x0E, next_attr_id);
        write_u64_le(&mut buf, pos + 0x10, 0); // start VCN
        write_u64_le(&mut buf, pos + 0x18, end_vcn); // end VCN
        write_u16_le(&mut buf, pos + 0x20, data_runs_offset); // data runs offset
        write_u16_le(&mut buf, pos + 0x22, 0); // compression unit
        // padding at 0x24..0x28
        write_u64_le(&mut buf, pos + 0x28, allocated_size); // allocated size
        write_u64_le(&mut buf, pos + 0x30, real_size); // real size
        write_u64_le(&mut buf, pos + 0x38, real_size); // initialized size

        // Copy encoded data runs.
        let runs_start = pos + data_runs_offset as usize;
        buf[runs_start..runs_start + encoded_runs.len()].copy_from_slice(encoded_runs);

        pos += data_attr_len_padded;
        next_attr_id += 1;
    }

    // End-of-attributes marker.
    if pos + 4 <= rs {
        write_u32_le(&mut buf, pos, 0xFFFF_FFFF);
        pos += 4;
    }

    // Update real size in header.
    write_u32_le(&mut buf, 0x18, pos as u32);
    // Update next attribute ID.
    write_u16_le(&mut buf, 0x28, next_attr_id);

    // ── Apply fixup array ───────────────────────────────────────────────
    // Write the USA: a signature word followed by the original last-two-bytes
    // of each sector, then replace those bytes with the signature.
    let usa_sig: u16 = 0x0001; // arbitrary non-zero signature
    let usa_start = usa_offset as usize;
    buf[usa_start..usa_start + 2].copy_from_slice(&usa_sig.to_le_bytes());

    for i in 0..num_sectors {
        let sector_end = (i + 1) * sector_size - 2;
        // Save original two bytes into USA entry i+1.
        let original = u16::from_le_bytes([buf[sector_end], buf[sector_end + 1]]);
        let usa_entry = usa_start + 2 + i * 2;
        buf[usa_entry..usa_entry + 2].copy_from_slice(&original.to_le_bytes());
        // Replace sector-end bytes with the signature.
        buf[sector_end..sector_end + 2].copy_from_slice(&usa_sig.to_le_bytes());
    }

    Ok(buf)
}

/// Calculate total clusters from encoded data runs (for end VCN).
fn scan_total_clusters_from_runs(encoded: &[u8]) -> u64 {
    // Re-decode to sum clusters. This is simpler than tracking during encode.
    match crate::parser::data_runs::decode_data_runs(encoded) {
        Ok(runs) => runs.iter().map(|r| r.cluster_count).sum(),
        Err(_) => 0,
    }
}

/// Backup `size` bytes from `offset` in the device to a file.
fn backup_record(device_path: &Path, offset: u64, size: usize, backup_path: &str) -> Result<()> {
    let mut device = File::open(device_path).context("open device for backup")?;
    device.seek(SeekFrom::Start(offset))?;
    let mut data = vec![0u8; size];
    device.read_exact(&mut data).context("read original record for backup")?;

    let mut out = File::create(backup_path).context("create backup file")?;
    out.write_all(&data)?;
    out.flush()?;

    info!("Backed up {} bytes from offset {:#x} to {}", size, offset, backup_path);
    Ok(())
}

/// Write a record to the device at the given offset.
fn write_record(device_path: &Path, offset: u64, data: &[u8]) -> Result<()> {
    let mut device = OpenOptions::new()
        .write(true)
        .open(device_path)
        .context("open device for writing")?;
    device.seek(SeekFrom::Start(offset))?;
    device.write_all(data)?;
    device.flush()?;

    info!("Wrote {} bytes at offset {:#x}", data.len(), offset);
    Ok(())
}

/// Simple timestamp string for backup filenames.
fn chrono_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{}", secs)
}

// ── Little-endian write helpers ─────────────────────────────────────────────

fn write_u16_le(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
