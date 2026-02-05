# rust-ntfs-recover — NTFS Data Recovery Tool

## Problem Statement

When an NTFS volume's Master File Table (MFT) is corrupted — particularly when both
the primary `$MFT` and its mirror `$MFTMirr` are unreadable — standard tools (chkdsk,
ntfsfix, TestDisk) cannot repair or mount the volume. However, individual MFT file
records are scattered across the disk and are often still intact. This tool recovers
files by brute-force scanning the raw disk for these records, reconstructing the
directory tree, and extracting file data.

## Target Scenario

- NTFS volume where `$MFT` data run list is corrupted
- Both `$MFT` and `$MFTMirr` are damaged
- The underlying disk hardware is healthy (no bad sectors)
- Individual MFT records on disk are largely intact
- Volume may contain hundreds of thousands to millions of files
- Volume size: up to 4+ TB

## Architecture Overview

The tool operates in four phases:

```
Phase 1: SCAN      — Raw scan disk for MFT records (FILE signatures)
Phase 2: REBUILD   — Parse records, reconstruct directory tree
Phase 3: EXTRACT   — Read file data using data runs, write to output
Phase 4: REPAIR    — Reconstruct $MFT data runs and patch record 0
```

Each phase can be saved/loaded independently so the expensive scan doesn't need
to be repeated.

---

## Phase 1: Raw Disk Scan

### Goal
Find all MFT file records on the raw disk by scanning for the `FILE` signature.

### NTFS MFT Record Structure
```
Offset  Size  Description
------  ----  -----------
0x00    4     Signature: "FILE" (0x46 0x49 0x4C 0x45)
0x04    2     Offset to update sequence array
0x06    2     Size of update sequence array (in words)
0x08    8     $LogFile sequence number (LSN)
0x10    2     Sequence number
0x12    2     Hard link count
0x14    2     Offset to first attribute
0x16    2     Flags (0x01 = in use, 0x02 = directory)
0x18    4     Real size of record (used bytes)
0x1C    4     Allocated size of record
0x20    8     Base record reference (0 if this is the base record)
0x28    2     Next attribute ID
0x2A    2     Padding (NTFS 3.1+)
0x2C    4     MFT record number (NTFS 3.1+)
```

### Scan Strategy
- MFT records are almost always 1024 bytes and aligned to 1024-byte boundaries
- Scan the entire partition in large chunks (e.g., 64 MB) using memory-mapped I/O
- At every 1024-byte boundary, check for the `FILE` magic signature
- Validate the record: check update sequence, verify allocated size is reasonable
- Apply fixup array (update sequence) to reconstruct the true record content
- Store: disk offset → raw record bytes (or parsed metadata)

### Performance Target
- 2 TB disk: complete scan in under 2 hours
- Read throughput: ~500 MB/s (limited by NVMe sequential read)
- Memory: keep only metadata in RAM, not raw record bytes

### Output
- Save scan results to a binary index file (`.scan`) for reuse
- Index contains: `[disk_offset: u64, mft_record_number: u32, flags: u16]` per record

---

## Phase 2: Directory Tree Reconstruction

### Goal
Parse all found MFT records, extract filenames and parent references, and rebuild
the full directory tree.

### Key NTFS Attributes to Parse

#### Attribute Header (common to all attributes)
```
Offset  Size  Description
------  ----  -----------
0x00    4     Attribute type
0x04    4     Attribute length (including header)
0x08    1     Non-resident flag (0 = resident, 1 = non-resident)
0x09    1     Name length (in characters)
0x0A    2     Name offset
0x0C    2     Flags (compressed, encrypted, sparse)
0x0E    2     Attribute ID
```

#### Resident Attribute (additional fields after common header)
```
0x10    4     Content length
0x14    2     Content offset
0x16    2     Indexed flag
```

#### Non-Resident Attribute (additional fields after common header)
```
0x10    8     Start VCN (Virtual Cluster Number)
0x18    8     End VCN
0x20    2     Data runs offset
0x22    2     Compression unit size
0x24    4     Padding
0x28    8     Allocated size
0x30    8     Real size (actual data size)
0x38    8     Initialized size
```

#### Attribute Types
```
0x10    $STANDARD_INFORMATION   — timestamps, permissions
0x20    $ATTRIBUTE_LIST         — for records that span multiple MFT entries
0x30    $FILE_NAME              — filename, parent reference, timestamps
0x40    $OBJECT_ID              — object GUID
0x50    $SECURITY_DESCRIPTOR    — security info
0x60    $VOLUME_NAME            — volume label
0x70    $VOLUME_INFORMATION     — volume version
0x80    $DATA                   — file content (or data runs for non-resident)
0x90    $INDEX_ROOT             — directory index B-tree root
0xA0    $INDEX_ALLOCATION       — directory index B-tree nodes
0xB0    $BITMAP                 — allocation bitmap
0xC0    $REPARSE_POINT          — symlinks, junctions
0xD0    $EA_INFORMATION         — extended attribute info
0xE0    $EA                     — extended attributes
0x100   $LOGGED_UTILITY_STREAM  — EFS encryption info
```

#### $FILE_NAME Attribute (0x30) — Critical for Recovery
```
Offset  Size  Description
------  ----  -----------
0x00    8     Parent directory MFT reference (6 bytes record num + 2 bytes seq)
0x08    8     Creation time
0x10    8     Modification time
0x18    8     MFT modification time
0x20    8     Access time
0x28    8     Allocated size
0x30    8     Real size
0x38    4     Flags
0x3C    4     Reparse value / EA size
0x40    1     Filename length (in characters)
0x41    1     Filename namespace (0=POSIX, 1=Win32, 2=DOS, 3=Win32+DOS)
0x42    var   Filename (UTF-16LE)
```

#### $DATA Attribute (0x80) — Non-Resident Data Runs
Data runs are encoded as a compressed sequence:
```
Each run:
  Header byte: high nibble = bytes for offset, low nibble = bytes for length
  Length: next N bytes (little-endian, unsigned)
  Offset: next M bytes (little-endian, SIGNED — relative to previous run)
  
  Header of 0x00 = end of run list
```

Example: header `0x21` means 2 bytes for offset, 1 byte for length.

### Reconstruction Algorithm
1. For each found MFT record, parse all attributes
2. Extract from $FILE_NAME: filename, parent MFT record number, namespace
3. Prefer Win32 (namespace 1) or Win32+DOS (namespace 3) names over DOS (2) names
4. Build a map: `mft_record_number → FileEntry { name, parent_record_number, is_dir, data_runs, size }`
5. Resolve parent chains to reconstruct full paths
6. Handle orphaned files (parent not found) by placing them under `__ORPHANED__/`
7. Handle $ATTRIBUTE_LIST for files spanning multiple MFT records (large/fragmented files)

### Edge Cases
- **Duplicate MFT record numbers**: Multiple records found for same number (old + new).
  Use the one with the highest sequence number, or flag both.
- **Circular parent references**: Detect and break cycles.
- **Missing parent directories**: Place files under `__ORPHANED__/<mft_record_number>/`.
- **Very long paths**: Truncate or flatten if path exceeds OS limits.
- **Resident DATA**: Small files (< ~700 bytes) store data directly in the MFT record.
- **Compressed files**: Flag but do not decompress (NTFS compression is complex).
- **Encrypted files (EFS)**: Flag but do not decrypt.
- **Sparse files**: Handle sparse runs (offset-only entries with zero length in data runs).
- **Hard links**: Same MFT record, multiple FILE_NAME attributes. Recover once, note aliases.

### Output
- Save reconstructed tree to a JSON or binary file (`.tree`) for reuse
- Print summary statistics: files found, directories found, orphaned files

---

## Phase 3: File Extraction

### Goal
Read file data from the raw disk using data runs and write files to the output
directory, preserving the reconstructed directory structure.

### Extraction Process
1. Load the reconstructed tree
2. Create output directory structure
3. For each file:
   a. If DATA attribute is resident → copy bytes directly from the saved MFT record
   b. If DATA attribute is non-resident → decode data runs:
      - Convert each (length, offset) run to absolute cluster positions
      - Read `length × cluster_size` bytes from `offset × cluster_size` on disk
      - Concatenate all runs
      - Truncate to the file's real size
   c. Write to output path
4. Handle filename conflicts (duplicate names in same directory) by appending `_N`
5. Sanitize filenames for the target filesystem

### Cluster Size
- Read from the NTFS boot sector (BPB) at the start of the partition
- Typically 4096 bytes (8 sectors × 512 bytes)
- Must be determined before extraction

### Performance Considerations
- Sort files by their first data run cluster to minimize disk seeking
- Use large read buffers (1+ MB) for sequential cluster reads
- Use async I/O or io_uring for overlapping reads and writes
- Show progress bar with ETA

### Filtering
- Support glob patterns for selective recovery: `--pattern "*.jpg"`
- Support path patterns: `--pattern "*/Documents/*"`
- Support size filters: `--min-size 1K --max-size 1G`
- Support directory-only listing without extraction: `--list-only`

---

## Phase 4: MFT Repair

### Goal
Reconstruct the corrupted data run list in `$MFT` record 0, making the volume
mountable again without requiring file-by-file extraction.

### Background: How NTFS Stores the MFT

The MFT is itself a file (record 0). Its `$DATA` attribute is non-resident and
contains a run-length encoded list of cluster extents describing where all MFT
records are stored on disk. When this run list is corrupted, the NTFS driver
cannot locate any MFT records and the volume is unmountable.

For large volumes (millions of files), the MFT's `$DATA` run list may not fit
in a single 1024-byte record. NTFS handles this with an `$ATTRIBUTE_LIST`
attribute in record 0 that points to extension records (e.g., record 15) which
hold additional `$DATA` extents covering higher VCN ranges. Record 0 covers
VCN 0 through some boundary, and the extension covers the rest.

### Reconstruction Algorithm

1. **Group scanned records into fragments.** Each contiguous range of MFT
   record numbers that maps to a contiguous range of disk clusters forms one
   fragment. Records are deduplicated by MFT record number (highest sequence
   number wins), extension records are excluded.

2. **Determine the VCN boundary.** Parse record 0's `$DATA` attribute header
   to read `end_vcn`. This tells us which VCN range belongs to record 0 vs.
   extension records. Only fragments within this range are included.

3. **Encode data runs.** Convert fragments to NTFS run-length encoding. Each
   run uses delta-encoded signed cluster offsets relative to the previous run.
   Both lengths and offsets must use enough bytes to prevent sign-extension
   of the most significant byte (NTFS decoders sign-extend from the MSB).

4. **Patch in-place.** Read the existing record 0 from disk, apply fixup
   removal, locate the unnamed `$DATA` attribute, replace only the data run
   bytes within it, zero remaining space, re-apply fixup, and write back.
   All other attributes are preserved untouched.

### Critical Encoding Detail: Sign Extension

NTFS data run encoding uses a byte-count header to specify how many bytes
encode each length and offset value. The NTFS driver (and ntfs-3g's
`ntfs_mapping_pairs_decompress`) sign-extends both values from the MSB:

```c
for (deltaxcn = (s8)buf[b--]; b; b--)
    deltaxcn = (deltaxcn << 8) + buf[b];
```

This means a cluster count of 45,669 (`0xB265`) encoded as 2 bytes (`65 B2`)
would be interpreted as -19,867 because `0xB2` has bit 7 set. The encoder
must use 3 bytes (`65 B2 00`) to keep the sign bit clear. The same applies
to run lengths and LCN offsets — both must use `min_bytes_signed()` semantics
even though lengths are logically unsigned.

### Repair Workflow

```bash
# 1. Scan the disk (if not already done)
sudo rust-ntfs-recover scan /dev/nvme1n1p1

# 2. Dry run to verify
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct --dry-run

# 3. Apply the repair
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct \
    --backup /safe/mft_backup.bin

# 4. Fix the mirror and journal
sudo ntfsfix /dev/nvme1n1p1

# 5. Mount read-only to verify
sudo mount -t ntfs-3g -o ro /dev/nvme1n1p1 /mnt/recovered
```

### Restoring from Backup

```bash
# Record 0 is at byte offset 0x4000 (cluster 4 * 4096 for typical geometry)
sudo dd if=mft_backup.bin of=/dev/nvme1n1p1 bs=1024 seek=16 conv=notrunc
```

---

## Command-Line Interface

```
rust-ntfs-recover [OPTIONS] <DEVICE_OR_IMAGE>

PHASES:
    scan        Scan disk for MFT records
    list        List found files (requires prior scan)
    extract     Extract files to output directory

ARGUMENTS:
    <DEVICE_OR_IMAGE>       Path to raw device (/dev/nvme1n1p1) or disk image

OPTIONS:
    -o, --output <DIR>          Output directory for recovered files [default: ./recovered]
    -s, --scan-file <FILE>      Path to save/load scan results [default: ./scan.rntfs]
    -p, --pattern <GLOB>        File pattern to recover (repeatable)
    --min-size <SIZE>           Minimum file size (e.g., 1K, 1M, 1G)
    --max-size <SIZE>           Maximum file size
    --list-only                 List files without extracting
    --no-dirs                   Flatten output (no directory structure)
    --include-deleted           Include deleted file records
    --cluster-size <BYTES>      Override cluster size auto-detection
    --threads <N>               Number of threads for scanning [default: num_cpus]
    --verbose                   Verbose output
    --dry-run                   Show what would be extracted without writing

EXAMPLES:
    # Full recovery pipeline
    rust-ntfs-recover scan /dev/nvme1n1p1
    rust-ntfs-recover list /dev/nvme1n1p1
    rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered

    # One-shot recovery
    rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered

    # Selective recovery
    rust-ntfs-recover extract /dev/nvme1n1p1 -o /mnt/recovered -p "*.mp4" -p "*.mkv"

    # List all files over 1MB
    rust-ntfs-recover list /dev/nvme1n1p1 --min-size 1M
```

---

## Data Structures (Rust)

```rust
/// Represents a found MFT record on disk
struct ScannedRecord {
    disk_offset: u64,           // byte offset on disk where record was found
    mft_record_number: u64,     // from record header (or computed from offset)
    sequence_number: u16,       // for deduplication
    flags: u16,                 // in-use, directory flags
    base_record: u64,           // non-zero if this is an extension record
    raw_data: Vec<u8>,          // the full 1024-byte record (after fixup)
}

/// Parsed file metadata
struct FileEntry {
    mft_record_number: u64,
    sequence_number: u16,
    parent_record_number: u64,
    filename: String,           // Win32 name preferred
    filename_namespace: u8,
    full_path: Option<String>,  // resolved after tree reconstruction
    is_directory: bool,
    is_deleted: bool,
    file_size: u64,             // from $FILE_NAME or $DATA real size
    created: Option<u64>,       // NTFS timestamp (100ns since 1601-01-01)
    modified: Option<u64>,
    data_runs: Vec<DataRun>,    // empty if resident
    resident_data: Option<Vec<u8>>,  // Some if data is resident
    is_compressed: bool,
    is_encrypted: bool,
    is_sparse: bool,
}

/// A single data run (decoded from run-length encoding)
struct DataRun {
    cluster_offset: u64,    // absolute cluster number on disk
    cluster_count: u64,     // number of clusters in this run
}

/// Reconstructed directory tree
struct DirectoryTree {
    entries: HashMap<u64, FileEntry>,       // mft_record_number → entry
    children: HashMap<u64, Vec<u64>>,       // parent → child record numbers
    root_record: u64,                       // MFT record 5 = root directory
    orphaned: Vec<u64>,                     // records with no valid parent
}
```

---

## Parser Design: Custom Implementation

We write our own NTFS parser rather than depending on the `ntfs` Rust crate
(`ColinFinck/ntfs`) or any other existing library. Rationale:

### Why not use the `ntfs` crate?

1. **Designed for well-formed NTFS.** The crate expects to open a valid NTFS
   volume, read the boot sector, locate the $MFT via data runs, and traverse
   the filesystem top-down. Our entire problem is that this path is broken —
   the MFT data run list is corrupted and the volume cannot be mounted.

2. **Error handling is wrong for our use case.** A filesystem library returns
   errors and stops when it encounters corruption. A recovery tool must skip
   the corruption, salvage what it can, and continue. We need best-effort
   parsing that degrades gracefully, not strict validation.

3. **We don't need a full filesystem.** We don't need to follow $INDEX_ROOT
   B-trees, resolve security descriptors, handle transactions, or support
   writes. We need exactly three things: find MFT records on raw disk, parse
   filenames and data runs out of them, and read cluster data. A focused
   parser for this is simpler and more robust than adapting a general library.

4. **Brute-force scanning is fundamentally different.** Normal NTFS access
   reads the MFT sequentially using its data runs. We scan every 1024-byte
   boundary on the entire disk. The entry point into the parser is a raw byte
   slice that might or might not be a valid MFT record — no library is
   designed for this.

5. **Control over corrupted record handling.** When a record has a valid FILE
   signature and fixup array but a corrupted attribute, we want to extract
   whatever attributes we can and skip the rest. A library would reject the
   entire record.

### Parser scope

The custom parser handles exactly these structures and no more:

```
Boot sector (BPB)          — cluster size, MFT record size, sector size
MFT record header          — signature, fixup array, flags, record number
Attribute headers          — type, resident/non-resident, length
$FILE_NAME (0x30)          — filename, parent reference, namespace
$DATA (0x80)               — resident content or non-resident data runs
$STANDARD_INFORMATION (0x10) — timestamps (nice to have, not critical)
$ATTRIBUTE_LIST (0x20)     — links to extension records for large files
```

We explicitly do NOT parse:
```
$INDEX_ROOT / $INDEX_ALLOCATION — not needed; we rebuild dirs from parent refs
$SECURITY_DESCRIPTOR            — not needed for recovery
$BITMAP                         — not needed; we scan raw disk
$REPARSE_POINT                  — out of scope for v1
$LOGGED_UTILITY_STREAM          — EFS, out of scope
$EA / $EA_INFORMATION           — extended attributes, out of scope
$VOLUME_NAME / $VOLUME_INFORMATION — not needed
$OBJECT_ID                      — not needed
```

### Parser architecture

All parsing functions take a `&[u8]` slice and return `Result<T, ParseError>`
where `ParseError` carries the offset and reason for failure. No panics, no
unwraps on untrusted data.

```rust
mod parser {
    mod boot_sector;      // parse_boot_sector(&[u8]) -> Result<BootSector>
    mod mft_record;       // parse_mft_record(&[u8]) -> Result<MftRecord>
    mod attributes;       // iterate_attributes(&[u8]) -> impl Iterator<Result<Attribute>>
    mod filename;         // parse_filename_attr(&[u8]) -> Result<FileNameAttr>
    mod data;             // parse_data_attr(&[u8]) -> Result<DataAttr>
    mod data_runs;        // decode_data_runs(&[u8]) -> Result<Vec<DataRun>>
    mod fixup;            // apply_fixup_array(&mut [u8]) -> Result<()>
    mod standard_info;    // parse_standard_info(&[u8]) -> Result<StandardInfo>
    mod attribute_list;   // parse_attribute_list(&[u8]) -> Result<Vec<AttrListEntry>>
}
```

Key parsing rules:

- **Fixup first.** Before parsing any attributes, apply the update sequence
  array (fixup) to the raw record bytes. If the fixup fails (signature
  mismatch at sector boundaries), flag the record as suspect but still
  attempt attribute parsing.

- **Attribute iteration is best-effort.** Walk the attribute chain using
  each attribute's length field. If a length is zero or would overflow the
  record, stop iteration and return whatever attributes were parsed so far.

- **Data run decoding is critical path.** The run-length encoded data runs
  are the most fragile part. Decode each run incrementally; if a run header
  is invalid, stop and return the runs decoded so far (partial file recovery
  is better than no recovery).

- **UTF-16LE filenames.** NTFS filenames are UTF-16LE. Decode to Rust
  `String` using `String::from_utf16_lossy()` — replace invalid surrogates
  rather than failing.

- **Bounds checking everywhere.** Every read from the byte slice must check
  that sufficient bytes remain. Use a small helper:
  ```rust
  fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, ParseError> {
      if offset + 2 > buf.len() {
          return Err(ParseError::BufferOverflow { offset, needed: 2, available: buf.len() });
      }
      Ok(u16::from_le_bytes([buf[offset], buf[offset + 1]]))
  }
  ```

- **No `unsafe`.** The parser uses no unsafe code. Performance-sensitive
  paths (scanning) are fast enough with safe Rust and memmap.

---

## Dependencies (Cargo.toml)

```toml
[dependencies]
memmap2 = "0.9"           # memory-mapped I/O for fast disk reading
rayon = "1.10"            # parallel scanning
clap = { version = "4", features = ["derive"] }  # CLI argument parsing
indicatif = "0.17"        # progress bars
serde = { version = "1", features = ["derive"] }  # serialization
serde_json = "1"          # JSON output for tree
bincode = "1"             # binary serialization for scan cache
glob = "0.3"              # pattern matching
anyhow = "1"              # error handling
log = "0.4"               # logging
env_logger = "0.11"       # log output
```

Notably absent: `ntfs`, `byteorder` (we use stdlib `from_le_bytes` instead),
`nom`/`binrw` (manual parsing gives us finer control over error recovery).

---

## NTFS Boot Sector (for cluster size detection)

Located at byte 0 of the partition:
```
Offset  Size  Description
------  ----  -----------
0x00    3     Jump instruction
0x03    8     OEM ID: "NTFS    "
0x0B    2     Bytes per sector (usually 512)
0x0D    1     Sectors per cluster (power of 2: 1, 2, 4, 8, ...)
0x28    8     Total sectors
0x30    8     MFT start cluster (useful for reference, but we scan raw)
0x38    8     MFTMirr start cluster
0x40    1     Clusters per MFT record (if positive) or 2^(-value) bytes (if negative)
0x44    1     Clusters per index record (same encoding)
0x48    8     Volume serial number
```

Cluster size = bytes_per_sector × sectors_per_cluster

MFT record size:
- If `clusters_per_mft_record` > 0: record_size = clusters_per_mft_record × cluster_size
- If `clusters_per_mft_record` < 0: record_size = 2^(-clusters_per_mft_record) (typically 1024)

---

## Error Handling

- Unreadable sectors: skip and log, continue scanning
- Malformed MFT records: skip, log offset and reason
- Corrupted attributes: skip attribute, continue with next attribute in record
- Data run read failures: recover partial file, log missing ranges
- Disk I/O errors: retry once, then skip and log
- Output filesystem full: stop, report progress, allow resume

---

## Testing Strategy

- Unit tests for MFT record parsing with known-good binary samples
- Unit tests for data run decoding with edge cases
- Unit tests for directory tree reconstruction
- Integration test: create a small NTFS image with `mkfs.ntfs`, corrupt the MFT,
  run the tool, verify all files recovered
- Benchmark: scan speed on a 1 GB test image

---

## Future Enhancements (Out of Scope for v1)

- NTFS compression (LZNT1) decompression
- EFS decryption
- INDX record scanning for additional directory info
- $LogFile journal replay
- USN journal analysis
- Resume interrupted extractions
- Network recovery (read from remote disk)
- GUI frontend
