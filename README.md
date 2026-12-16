# rust-ntfs-recover

NTFS data recovery tool that brute-force scans raw disks for MFT records, reconstructs the directory tree, and extracts files — even when the Master File Table is corrupted and the volume can't be mounted.

## The Problem

When an NTFS volume's MFT is corrupted — both the primary `$MFT` and its mirror `$MFTMirr` — standard tools like `chkdsk`, `ntfsfix`, and TestDisk can't repair or mount it. But individual MFT file records are scattered across the disk and are usually still intact. This tool finds them.

## How It Works

Recovery happens in four phases:

1. **Scan** — Reads the entire raw disk at every 1024-byte boundary looking for `FILE` signatures. Validates each candidate record, applies fixup arrays, and saves results to a resumable `.rntfs` index file.

2. **Rebuild** — Parses the `$FILE_NAME` and `$DATA` attributes from every found record. Reconstructs the full directory tree by following parent references. Handles duplicate records, orphaned files, extension records for large/fragmented files, and circular references.

3. **Extract** — Reads file data from the raw disk using decoded data runs (or copies resident data directly from the MFT record for small files). Writes everything to an output directory preserving the original folder structure.

4. **Repair** — Reconstructs the `$MFT`'s own data run list from scan results, then patches it in-place into the existing MFT record 0 on disk. Only the data runs are replaced — all other attributes (`$ATTRIBUTE_LIST`, `$BITMAP`, `$FILE_NAME`, `$STANDARD_INFORMATION`) are preserved. The tool automatically detects when the MFT spans multiple records (via `$ATTRIBUTE_LIST` pointing to extension records like record 15), and only reconstructs the portion belonging to record 0. Once the data runs are valid again, `ntfsfix` can correct the `$MFTMirr` and the volume becomes mountable.

Each phase saves its state so the expensive scan doesn't need to be repeated. Scanning is resumable — if interrupted, it picks up where it left off.

## Install

```
cargo build --release
```

The binary is at `target/release/rust-ntfs-recover`. No external libraries or FUSE mounts required.

## Usage

### Full recovery pipeline

```bash
# Step 1: Scan the raw partition for MFT records
sudo rust-ntfs-recover scan /dev/nvme1n1p1

# Step 2: Browse what was found
rust-ntfs-recover list /dev/nvme1n1p1

# Step 3: Extract everything
sudo rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered
```

### One-shot recovery

```bash
# Scan + rebuild + extract in one command
sudo rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered
```

### Selective recovery

```bash
# Recover only photos and videos
sudo rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered \
    -p "*.jpg" -p "*.png" -p "*.mp4" -p "*.mkv"

# List all files over 1MB
rust-ntfs-recover list /dev/nvme1n1p1 --min-size 1M

# Dry run — see what would be extracted without writing anything
sudo rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered --dry-run

# Flatten output (no subdirectories)
sudo rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered --no-dirs

# Include deleted files
sudo rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered --include-deleted
```

### Check the entire NTFS volume

Run the read-only consistency checker on a partition image or an unmounted
NTFS partition on macOS.

```sh
rust-ntfs-recover fsck --check partition.img
sudo rust-ntfs-recover fsck --check /dev/rdiskNsM --json
```

The checker scans the initialized MFT and compares it with both allocation
bitmaps. It reports overlapping cluster claims, checks the MFT mirror, compares
directory `$I30` indexes with live `$FILE_NAME` links, and inspects the
`$LogFile` restart pages independently of the volume dirty flag. A volume marked
dirty, a journal of uncertain state, or incomplete ownership data prevents a
verdict on allocated clusters with no known owner. Use
`allocation_comparison_complete` in the JSON report to see whether that check
ran. Findings include totals and up to 32 examples per kind.

Exit status 0 means the checks passed, 2 means the check reported findings or
unverifiable metadata, and 1 means it could not open or scan the volume. This
command opens the source read-only. It does not replay the NTFS journal or
repair metadata. Directory indexes that need attribute-list support are
reported as incomplete.

### Check and repair a directory index

`check` reads the selected directory's NTFS `$I30` index and compares it with
the live MFT. By default it checks directory record 5 (the volume root).
Use `--record` with the MFT number of a different directory. Supply a partition
image or, on macOS, the raw partition device of a connected NTFS drive. Use
an unmounted volume for a consistent diagnostic. `--forward-only` skips the MFT
backlink scan and checks only names present in the index. If the MFT allocation
bitmap is unavailable, this mode reports the limitation and checks referenced
FILE records without treating a sequence mismatch as a repairable stale entry.

```sh
rust-ntfs-recover check partition.img
rust-ntfs-recover check partition.img --record 5 --json
sudo rust-ntfs-recover check /dev/rdiskNsM --record 5 --forward-only
```

Replace the example device and record with the ones for your volume. Exit
status 0 means the selected checks passed, 2 means inconsistencies were
reported, and 1 means the volume could not be checked (for example, an unreadable
record or invalid index block).

`repair-index` previews removal of confirmed stale references in a single index
leaf on a partition image or macOS partition device. It can collapse an empty
sole child into the resident root when the directory's index bitmap is resident.
If the FILE header says unused and its sequence differs from the index reference,
the repair can remove that link while preserving the allocated MFT slot and its
data. With `--output`, it copies a regular source image and publishes the new
image only after rechecking the repaired directory. The output must have enough
free space for a full copy.

```sh
rust-ntfs-recover repair-index partition.img --record 5
rust-ntfs-recover repair-index partition.img --record 5 --output repaired.img
```

The repair requires a complete MFT backlink check. Unreadable metadata, missing
live links, corrupt index blocks, and changes that would require rebuilding the
tree need a different repair. Physical devices support checking only.

### Remove one stale link on an unmounted partition

`repair-link` targets one exact index entry pointing to an allocated MFT
record whose FILE header is unused and whose sequence number has changed.
Use the decimal `reference` from `check --json` or `fsck --json`. The
command checks the journal, live backlinks, and ownership of the sectors it
would change. It stages and verifies the new index before it writes.

```sh
sudo rust-ntfs-recover repair-link /dev/rdiskNsM --record 5 \
    --name ._sample.mkv --reference 281474976710666
sudo rust-ntfs-recover repair-link /dev/rdiskNsM --record 5 \
    --name ._sample.mkv --reference 281474976710666 \
    --backup ./trash-link-backup.json
```

The first command previews. Supplying a new backup path applies the repair
after storing the original and replacement bytes on separate mounted storage.
The same commands work on regular partition images. Device writes on macOS
require an exclusive Disk Arbitration claim and a single contiguous,
sector-aligned protected record. The repair preserves the reserved record,
its cluster allocations, the volume flags, and the journal.

To undo the write, or recover if it stopped between sectors, use the same
unmounted partition and backup. The restore command verifies the saved plan
against the volume and accepts sectors matching the saved original or replacement.

```sh
sudo rust-ntfs-recover restore-link /dev/rdiskNsM --backup ./trash-link-backup.json
```

### Repair the MFT (make volume mountable again)

The `--reconstruct` flag tells the repairer to build a new data run list from
the scan results rather than using the (corrupted) runs already in record 0:

```bash
# Dry run first — see the fragment comparison and what would be written
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct --dry-run

# Repair record 0 (backs up original automatically)
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct

# Custom backup path
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct \
    --backup /safe/location/mft_record0_original.bin

# Also fix the $MFTMirr
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct --fix-mirror
```

After repair, run ntfsfix to sync the mirror and clear the journal, then mount:
```bash
sudo ntfsfix /dev/nvme1n1p1
sudo mount -t ntfs-3g -o ro /dev/nvme1n1p1 /mnt/recovered
```

#### How repair works

The repairer patches the existing record 0 in-place. It reads the record from
disk, locates the unnamed `$DATA` attribute, replaces only the data run bytes
within that attribute, and writes the record back. All other attributes
(`$ATTRIBUTE_LIST`, `$BITMAP`, `$FILE_NAME`, `$STANDARD_INFORMATION`) and the
record header are preserved. This is critical for MFTs that span multiple
records via `$ATTRIBUTE_LIST` — the tool detects the VCN boundary from record
0's `$DATA` header and only reconstructs fragments within that range.

#### Restoring from backup

The backup is a raw 1024-byte copy of the original record 0. To restore:
```bash
# MFT record 0 is at byte offset 0x4000 (cluster 4 * 4096)
sudo dd if=mft_record0_backup.bin of=/dev/nvme1n1p1 bs=1024 seek=16 conv=notrunc
```

### Works with disk images too

```bash
rust-ntfs-recover scan /path/to/partition.img
rust-ntfs-recover extract /path/to/partition.img -o ./recovered
```

## Command Reference

```
rust-ntfs-recover [OPTIONS] <COMMAND>

Commands:
  scan        Scan disk for MFT records
  list        List found files (requires prior scan)
  extract     Extract files to output directory
  repair      Repair $MFT record 0 using scan results

Global Options:
  -s, --scan-file <FILE>         Save/load scan results [default: ./scan.rntfs]
      --cluster-size <BYTES>     Override cluster size auto-detection
      --threads <N>              Scanning threads [default: num_cpus]
  -v, --verbose                  Verbose output

Extract Options:
  -o, --output <DIR>             Output directory [default: ./recovered]
  -p, --pattern <GLOB>           File pattern filter (repeatable)
      --min-size <SIZE>          Minimum file size (e.g., 1K, 1M, 1G)
      --max-size <SIZE>          Maximum file size
      --list-only                List matching files without extracting
      --no-dirs                  Flatten output directory structure
      --include-deleted          Include deleted file records
      --dry-run                  Show what would be extracted

Repair Options:
      --reconstruct              Rebuild data runs from scan results (required for corrupted runs)
      --dry-run                  Show what would be written without modifying disk
      --backup <PATH>            Custom path for record 0 backup
      --fix-mirror               Also repair $MFTMirr
```

## Architecture

~3,500 lines of Rust across five modules and a custom NTFS parser:

```
src/
├── main.rs              CLI (clap) and phase orchestration
├── scanner.rs           Phase 1 — raw disk scan with parallel chunk processing
├── rebuilder.rs         Phase 2 — MFT record parsing and directory tree reconstruction
├── extractor.rs         Phase 3 — file data extraction using data runs
├── repairer.rs          Phase 4 — MFT record 0 reconstruction and disk write
├── types.rs             Shared data structures (ScannedRecord, FileEntry, DirectoryTree)
└── parser/
    ├── boot_sector.rs   NTFS boot sector / BPB parsing (cluster size detection)
    ├── mft_record.rs    MFT record header validation and parsing
    ├── fixup.rs         Update sequence array (fixup) application
    ├── attributes.rs    Attribute header iteration (resident + non-resident)
    ├── filename.rs      $FILE_NAME attribute parsing (0x30)
    ├── data_runs.rs     Data run decoding and encoding (run-length encoded cluster maps)
    ├── standard_info.rs $STANDARD_INFORMATION parsing (timestamps)
    ├── attribute_list.rs $ATTRIBUTE_LIST parsing (extension records)
    └── error.rs         ParseError type and bounds-checked read helpers
```

### Why a custom parser?

The existing Rust `ntfs` crate expects a well-formed, mountable NTFS volume — it reads the boot sector, locates `$MFT` via its data run list, and traverses top-down. That's exactly the path that's broken when the MFT is corrupted. This tool needs to:

- Scan raw disk at every 1024-byte boundary (no valid MFT entry point)
- Parse records that might be partially corrupted (best-effort, not strict validation)
- Skip broken attributes and continue with the next one
- Handle negative absolute offsets in data runs gracefully (stop and return partial results)

All parsing takes `&[u8]` slices with bounds checking everywhere. No `unsafe` code. No panics on untrusted data.

## Scan File Format

Scan results are saved in a custom binary format (`.rntfs`, version 4) with a 64-byte header containing disk geometry and scan progress, followed by an MFT fragment table and length-prefixed bincode batches of records. This enables:

- **Resumable scans** — if interrupted, the scan continues from the last flushed offset
- **Separate phases** — scan once, then list/extract as many times as needed
- **Progress tracking** — the header stores how far the scan has gotten

## Performance

- Scans in 64 MB chunks using parallel processing (rayon) across 1 MB sub-chunks
- MFT fragment map parsed from `$MFT` record 0 for accurate logical record number resolution
- Files sorted by first data run cluster before extraction to minimize disk seeking
- Progress bars with ETA via indicatif
- Targets ~500 MB/s sequential read throughput on NVMe

## Edge Cases Handled

- Duplicate MFT record numbers (prefers in-use over deleted, then highest sequence number)
- Orphaned files with missing parents (placed under `__ORPHANED__/`)
- Circular parent references (detected and broken with `__CYCLE__/`)
- Resident data (small files stored directly in the MFT record)
- Sparse data runs (zero-filled regions)
- Extension records for large/fragmented files spanning multiple MFT entries
- Compressed and encrypted file flags (detected and flagged, not decoded)
- Filename conflict resolution (appends `_1`, `_2`, etc.)
- Filename sanitization for the output filesystem
- Corrupted boot sector (falls back to defaults: 512-byte sectors, 4096-byte clusters)
- Truncated or corrupted scan files (reads as many valid batches as possible)

## Limitations

- Does not decompress NTFS-compressed files (LZNT1)
- Does not decrypt EFS-encrypted files
- Does not parse `$INDEX_ROOT` / `$INDEX_ALLOCATION` B-trees (rebuilds directories from parent references instead)
- No `$LogFile` journal replay or USN journal analysis

## Dependencies

| Crate | Purpose |
|-------|---------|
| `memmap2` | Memory-mapped I/O |
| `rayon` | Parallel scanning |
| `clap` | CLI argument parsing |
| `indicatif` | Progress bars |
| `serde` + `bincode` + `serde_json` | Serialization (scan cache + tree export) |
| `glob` | File pattern matching |
| `anyhow` | Error handling |
| `log` + `env_logger` | Logging |

Notably absent: `ntfs` crate, `byteorder` (uses stdlib `from_le_bytes`), `nom`/`binrw` (manual parsing for better error recovery control).

## Testing

```bash
# Unit tests (parser, data runs, size parsing, filename sanitization)
cargo test

# Integration test image (requires root for mount)
sudo ./tests/create_test_image.sh /tmp/ntfs_test.img
sudo cargo run --release -- scan /tmp/ntfs_test.img
cargo run --release -- list /tmp/ntfs_test.img
sudo cargo run --release -- extract /tmp/ntfs_test.img -o /tmp/ntfs_recovered
```

## License

See repository for license details.
