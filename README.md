# rust-ntfs-recover

NTFS data recovery tool that brute-force scans raw disks for MFT records, reconstructs the directory tree, and extracts files — even when the Master File Table is corrupted and the volume can't be mounted.

## The Problem

When an NTFS volume's MFT is corrupted — both the primary `$MFT` and its mirror `$MFTMirr` — standard tools like `chkdsk`, `ntfsfix`, and TestDisk can't repair or mount it. But individual MFT file records are scattered across the disk and are usually still intact. This tool finds them.

## How It Works

Recovery happens in four phases:

1. **Scan** — Reads the partition at 512-byte boundaries looking for `FILE` signatures. Validates each candidate record, applies fixup arrays, and saves results to a resumable `.rntfs` index file.

2. **Rebuild** — Parses the `$FILE_NAME` and `$DATA` attributes from every found record. Reconstructs the full directory tree by following parent references. Handles duplicate records, orphaned files, extension records for large/fragmented files, and circular references.

3. **Extract** — Reads file data from the raw disk using decoded data runs (or copies resident data directly from the MFT record for small files). Writes everything to an output directory preserving the original folder structure.

4. **Repair** — Compares the primary and mirrored MFT bootstrap records. It can reconstruct the base `$DATA` extent from a complete, unambiguous scan. Preview the plan or publish a verified new partition image.

Each phase saves its state so the expensive scan doesn't need to be repeated. Scanning is resumable — if interrupted, it picks up where it left off.

## Install

### Prebuilt release binaries

Every tagged release (`v*.*.*`) publishes native binaries for macOS, Linux, and Windows
on both x86_64 and arm64:

| Platform | Asset |
| --- | --- |
| macOS arm64 | `rust-ntfs-recover-aarch64-macos.tar.gz` |
| macOS x86_64 | `rust-ntfs-recover-x86_64-macos.tar.gz` |
| Linux arm64 | `rust-ntfs-recover-aarch64-linux.tar.gz` |
| Linux x86_64 | `rust-ntfs-recover-x86_64-linux.tar.gz` |
| Windows arm64 | `rust-ntfs-recover-aarch64-windows.zip` |
| Windows x86_64 | `rust-ntfs-recover-x86_64-windows.zip` |

Each asset has a matching `.sha256` file.

Install with the script:

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/mjgil-rust/ntfs-recover/main/install.sh | bash
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/mjgil-rust/ntfs-recover/main/install.ps1 | iex
```

Both scripts verify the SHA-256 checksum and support `--version <version>` (or `-Version`),
a custom install directory, and skipping PATH changes.

### Build from source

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
bitmaps. It reports overlapping cluster claims, checks the MFT mirror, validates ordered attributes, compares directory `$I30`
indexes with live `$FILE_NAME` links and the volume `$UpCase` collation order,
and inspects the `$LogFile` restart pages independently of the volume dirty
flag. A volume marked dirty, a journal of uncertain state, or incomplete
ownership data prevents a verdict on allocated clusters with no known owner.
Use `allocation_comparison_complete` in the JSON report to see whether that
check ran. Findings include totals and up to 32 examples per kind. Pass
`--check-backup-boot` to also compare the backup boot sector with the primary
boot sector (Windows `chkdsk` ignores that mismatch, so it is opt-in).

Exit status 0 means the checks passed, 2 means the check reported findings or
unverifiable metadata, and 1 means it could not open or scan the volume. This
command opens the source read-only. It does not replay the NTFS journal or
repair metadata. Directory indexes that need attribute-list support are
reported as incomplete.

### Plan or execute a full-volume repair

```sh
# Default: read-only dry-run plan with phase/edit/blocked summary
rust-ntfs-recover repair-all partition.img
rust-ntfs-recover repair-all partition.img --json

# Write a verified repaired image (source image must be a regular file)
rust-ntfs-recover repair-all partition.img --execute --output repaired.img

# In-place on an unmounted macOS partition, with a durable sector backup
rust-ntfs-recover repair-all /dev/rdiskNsM --execute --backup repair-backup.json
rust-ntfs-recover restore-repair /dev/rdiskNsM --backup repair-backup.json

# Explicit permanent in-place mode without a backup file
rust-ntfs-recover repair-all /dev/rdiskNsM --execute --no-backup --yes-no-backup \
    --allow-unverified-log

# Resolve cross-linked clusters by keeping the earlier claim and turning the
# later claim's overlapping ranges into sparse holes (or move the later claim
# to newly allocated free clusters with quarantine-copy); optionally release
# allocated clusters with no metadata owner.
rust-ntfs-recover repair-all partition.img --execute --output repaired.img \
    --cross-link-policy keep-first --release-unclaimed
rust-ntfs-recover repair-all partition.img --execute --output repaired.img \
    --cross-link-policy quarantine-copy

# Explicitly detach orphaned directory links (live records whose $FILE_NAME
# parent cannot be proven because the parent directory is deleted or reused).
# This deletes the unreachable records, frees their MFT slots and clusters,
# and makes the volume consistent; use --backup so it stays reversible.
rust-ntfs-recover repair-all partition.img --execute --backup detach-backup.json \
    --orphan-policy detach
```

`fsck` and `repair-all` read the whole MFT and every directory index on each
pass. Pass `--cache <file>` (a global flag) to record those reads in a local
file and serve them from disk on the next pass. The cache is bound to the
volume identity (size, boot sector and both MFT bootstrap records); repairing
in place invalidates the edited ranges and refreshes that identity, and a cache
recorded from a different volume state is refused. Remove the file (and its
`.index` parsed-directory sidecar) to rebuild. Use a cache only while the
volume is unmounted and keep it unmounted between planning and execution.

```sh
sudo rust-ntfs-recover fsck --check /dev/rdiskNsM --cache reads.cache
rust-ntfs-recover repair-all partition.img --cache reads.cache --json
```

`repair-all` plans and executes safe metadata phases in order:

- backup boot sector synchronization from the primary boot sector (only with `--check-backup-boot`; Windows `chkdsk` ignores this mismatch)
- `$MFTMirr` synchronization with primary MFT records
- invalid MFT extension base-reference repair (when one live base is proven)
- `FILE_NAME` parent sequence/reference repair (when the parent directory is proven)
- directory index rebuilds (stale/missing/duplicate/name-mismatch/out-of-order entries) for all affected directories, using one MFT name scan, including extents stored in `$ATTRIBUTE_LIST` extension records
- MFT allocation bitmap updates for live records marked free and empty/unused slots marked allocated
- dirty/chkdsk volume flag clearing (with `--allow-unverified-log` when `$LogFile` is 0xff)
- cluster bitmap repairs marking proven ownership allocated; unclaimed allocated
  clusters are cleared only with explicit `--release-unclaimed`
- cross-linked clusters with `--cross-link-policy keep-first` (the earlier claim
  keeps the clusters; overlapping ranges in the later claim become sparse) or
  `quarantine-copy` (copy the later claim's overlapping clusters to newly
  allocated free clusters and update its run list)
- pending `$LogFile` replay: `--execute` on an image copy or unmounted device
  runs `ntfsrecover` first (in-place replay requires `--no-backup --yes-no-backup`)

Unsupported findings (invalid MFT slots/file names, invalid cluster runs,
unavailable metadata, and other unrepairable metadata) are listed as blocked; execute refuses to proceed unless `--allow-partial` is supplied. A
repaired image is published only after a full `fsck --check` passes. In-place
device execution requires an unmounted macOS partition claimed through Disk
Arbitration; `--no-backup` requires explicit `--yes-no-backup` confirmation.
**Real-world result.** Repair of severe, multi-class real corruption: on the
2 TB drive we took ~3,907 unavailable directory indexes, 2,996 cross-links,
11,178 unclaimed clusters, invalid parents, 0x49 legacy continuation extents,
bad INDX blocks, etc. to `fsck` clean — including cross-link quarantine-copy,
multi-level `$I30` rebuilds, `$I30` bitmap/root growth, and an explicit
orphan-detach policy with sector backup.

See [`docs/FULL_REPAIR_PLAN.md`](docs/FULL_REPAIR_PLAN.md) for the full design.

### Repair a partition image

```sh
rust-ntfs-recover repair-bitmap partition.img --output bitmap-fixed.img
rust-ntfs-recover rebuild-index partition.img --record 5 --output index-fixed.img
rust-ntfs-recover replay-journal partition.img --output replayed.img
```

`repair-bitmap` marks clusters allocated when verified metadata proves their ownership. It leaves unclaimed allocations reserved. Omit `--output` to preview. The repair requires a clean journal and consistent MFT, directory indexes, and cluster ownership.

`rebuild-index` reconstructs a resident index or the allocated leaves directly beneath an intact root from live MFT file names. It uses the volume's `$UpCase` table to order the keys. The keys must fit the existing space, and the root separator keys of an allocated index must match live MFT names.

`replay-journal` uses `ntfsrecover` from NTFS-3G to sync a pending journal on a copy. Install `ntfsrecover` on `PATH`. The command publishes the copy after `fsck` passes. A clean journal requires no output image.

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

### Preview or repair the MFT

Build a source-bound scan of the unmounted partition. The same scan file
can be listed offline or used to read matching files from its source.

```sh
rust-ntfs-recover scan partition.img --scan-file partition.rntfs
rust-ntfs-recover repair partition.img --scan-file partition.rntfs
rust-ntfs-recover repair partition.img --scan-file partition.rntfs --output repaired.img
rust-ntfs-recover fsck --check repaired.img
```

The repair command reads the primary and mirror independently and validates
the proposed MFT mapping, including reachable extension records. It uses a
verified mirror to recover an unusable primary when the evidence agrees.
Use `--reconstruct` to try deriving record 0's own DATA mapping when neither
copy can bootstrap. That operation requires complete, unambiguous evidence
for each cluster in the extent. Use `--fix-mirror` to include mirror record 0
when the plan also needs to change that copy.

`repair` previews by default. `--output` stages a full partition copy and
publishes it at a new path after rereading the repair and checking the MFT
bootstrap and mirrored records. It requires storage for the full copy. Save
the original and replacement sectors separately by supplying a new
`--backup` path with `--output`. Keep the original source for recovery.
Use `fsck --check` for a broader consistency report on the output.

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
      --reconstruct              Reconstruct record 0 DATA if both copies fail
      --dry-run                  Preview the repair (the default)
      --output <PATH>            Publish a verified new partition image
      --backup <PATH>            Save original and replacement sectors with --output
      --fix-mirror               Include mirror record 0 when needed
```

## Architecture

The recovery commands use a custom NTFS parser:

```
src/
├── main.rs              CLI (clap) and phase orchestration
├── scanner.rs           Phase 1 — raw disk scan with parallel chunk processing
├── rebuilder.rs         Phase 2 — MFT record parsing and directory tree reconstruction
├── extractor.rs         Phase 3 — file data extraction using data runs
├── repairer.rs          Phase 4 — MFT repair planning and verified image output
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

- Scan raw disk at 512-byte boundaries when direct MFT access is unavailable
- Parse records that might be partially corrupted (best-effort, not strict validation)
- Skip broken attributes and continue with the next one
- Handle negative absolute offsets in data runs gracefully (stop and return partial results)

The parser uses checked byte ranges. Platform device access uses system calls.

## Scan File Format

New `.rntfs` caches (version 5) bind the source length, boot sector and
available record-0 copies to durable, checksummed scan checkpoints. Resume
continues from the last complete checkpoint. A source mismatch preserves the
existing cache. Use a new scan path when the source changes.

`list` accepts older scan files and reports their limitations. Resume, repair
and extraction use source-bound scans. Extraction rechecks each selected
file's metadata against the source and publishes a file only after writing
all its declared bytes. An incomplete extraction returns a nonzero status.

## Performance

- Scans in 64 MB chunks using parallel processing (rayon) across 1 MB sub-chunks
- Validated MFT stream and extension records provide logical record numbers when available
- Files sorted by first data run cluster before extraction to minimize disk seeking
- Progress bars with ETA via indicatif
- Targets ~500 MB/s sequential read throughput on NVMe

## Edge Cases Handled

- Duplicate MFT record numbers (prefers the verified MFT mapping and reports ambiguous copies)
- Orphaned files with missing parents (placed under `__ORPHANED__/`)
- Circular parent references (detected and broken with `__CYCLE__/`)
- Resident data (small files stored directly in the MFT record)
- Sparse data runs (zero-filled regions)
- Extension records for large/fragmented files spanning multiple MFT entries
- Compressed and encrypted file flags (detected and flagged, not decoded)
- Filename conflict resolution (appends `_1`, `_2`, etc.)
- Filename sanitization for the output filesystem
- Corrupted boot sector (falls back to defaults: 512-byte sectors, 4096-byte clusters)
- Interrupted scans (resumes a valid checkpoint and rejects checksum failures)

## Limitations

- Does not decompress NTFS-compressed files (LZNT1)
- Does not decrypt EFS-encrypted files
- Directory rebuilding requires a resident index or verified root separators and the existing allocated leaves
- `$LogFile` replay on partition images uses NTFS-3G, and USN journal analysis is unavailable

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

## Documentation

- [`docs/DEBUGGING_GUIDE.md`](docs/DEBUGGING_GUIDE.md) — triage checklist,
  finding/blocked reference, read cache format and troubleshooting, sudo/macOS
  operations, test strategy, and code map.
- [`docs/FULL_REPAIR_PLAN.md`](docs/FULL_REPAIR_PLAN.md) — repair command
  model, write-safety architecture, and implementation slices.
- [`docs/REMAINING_REPAIR_PLAN.md`](docs/REMAINING_REPAIR_PLAN.md) — completed
  repair record for the 2 TB drive: findings history, blocked-class analysis
  and the final `fsck`-clean result.
- [`docs/NTFS_NOTES.md`](docs/NTFS_NOTES.md) — verified NTFS on-disk notes
  (geometry, MFT/fixups, attributes/run lists, `$I30` B-tree layout and
  invariants, `$Bitmap` claims, `$LogFile` state, cross-link/quarantine
  semantics, empirical facts and environment lessons).
- [`docs/NTFS_SPEC_ASSESSMENT.md`](docs/NTFS_SPEC_ASSESSMENT.md) — what a full
  NTFS specification would require, scope tiers, effort estimates, and the
  recommended repair-subset spec next step.
- [`docs/MACOS_MOUNT_BLOCKING.md`](docs/MACOS_MOUNT_BLOCKING.md) — how to stop
  macOS from auto-mounting a volume during repair (Disk Arbitration mount
  approval dissenter helper `scripts/ntfs-block-mounts.c`, the in-tool
  exclusive claim, `/etc/fstab` `noauto`, and diagnostics).
- [`DEBUGGING.md`](DEBUGGING.md) — historical narrative of the first MFT
  bootstrap repair.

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

The [MFT runlist verification](verify/README.md) uses Dafny to prove the layout model and compare generated cases with Rust.

Run the independent image and journal fixtures with the NTFS-3G tools installed.

```sh
cargo test --release --locked --test check_images -- --ignored
./tests/check_journal_sample.sh
```

The journal test downloads and verifies a temporary [LogFileParser sample by Joakim Schicht](https://github.com/jschicht/LogFileParser/releases/tag/v2.0.0.53). It checks a pending checkpoint with `fsck`, then uses NTFS-3G's `ntfsrecover` to generate independently replayed images. The Linux/glibc release suite also injects a failed flush and an interrupted sector write into `repair-link` on disposable images.

## License

See repository for license details.
