# Debugging the MFT Repair: From Scan to Mount

This documents the debugging process used to repair a 2TB NTFS drive with a
corrupted `$MFT` data run list.

## Initial State

- 2TB NVMe drive (`/dev/nvme1n1p1`) with NTFS, unmountable
- `ntfsfix` and `ntfs-3g` both fail: `ntfs_mapping_pairs_decompress() failed: Input/output error`
- Both `$MFT` and `$MFTMirr` record 0 have corrupted data run lists
- The boot sector is intact (cluster size 4096, MFT at cluster 4, record size 1024)

## Phase 1: Scanning

A full disk scan found **5,635,394** MFT records with valid `FILE` signatures.
Record 0's `$DATA` attribute parsed 12 data run fragments before corruption,
covering 986,651 clusters (3,946,604 records). The scan took approximately
1 hour on the 2TB drive.

## The Discrepancy: 4.6M vs 5.6M Records

Record 0's `$DATA` header claimed `end_vcn = 1,154,035`, meaning 1,154,036
clusters = **4,616,144 records**. But the scan found **5,635,394**. Where did
the extra million come from?

### Discovery: Non-Resident $ATTRIBUTE_LIST

Parsing record 0's attributes revealed a **non-resident `$ATTRIBUTE_LIST`**
at offset 0x98, stored in a single cluster on disk. Reading it showed:

```
$DATA  vcn=0        → MFT record 0  (seq 1)
$DATA  vcn=1154036  → MFT record 15 (seq 15)
```

The MFT's `$DATA` is **split across two records**:
- **Record 0**: VCN 0–1,154,035 (4,616,144 records) — data runs corrupted
- **Record 15**: VCN 1,154,036–1,408,847 (1,019,248 records) — **intact**

Total: 1,408,848 clusters = 5,635,392 records. The scan's 5,635,394 count
matches to within 2 (likely stale duplicate records).

### Key Insight

The reconstruction should only rebuild record 0's portion (VCN 0–1,154,035),
leaving record 15 untouched. The `max_record` parameter was added to
`reconstruct_fragments()` to cap at record 4,616,143.

## Attempt 1: Build Record From Scratch (Failed)

Initial approach: construct a complete new MFT record 0 with `$STANDARD_INFORMATION`,
`$FILE_NAME`, and `$DATA` attributes. Result: mounting failed with the same error.

**Root cause**: The new record was missing the `$ATTRIBUTE_LIST` (pointing to
record 15) and the `$BITMAP` attribute. Without `$ATTRIBUTE_LIST`, the NTFS
driver could only see 4.6M of the 5.6M records — and more critically, it
couldn't find the continuation data runs at all.

**Lesson**: Never rebuild MFT record 0 from scratch. Patch in-place.

## Attempt 2: Patch Data Runs In-Place (Still Failed)

Switched to `patch_record_data_runs()`: read the existing record, apply fixup
removal, find the `$DATA` attribute, replace only the run bytes within it,
re-apply fixup, write back. All other attributes preserved.

The patched record verified correctly:
- 53 runs, 1,154,036 clusters (matches `end_vcn + 1`)
- `$ATTRIBUTE_LIST` present and pointing to record 15
- `$BITMAP` present with 12 runs, 60 clusters
- Fixup array valid

But `ntfsfix` still failed: `ntfs_mapping_pairs_decompress() failed`.

### Discovery: Same Error on Original

Restoring the backup and running `ntfsfix` on the **unmodified original** gave
the **same error**. The patched record wasn't the problem — the original was
already broken in the same way. The strace showed all disk reads succeeding
(no actual I/O errors) — the "Input/output error" was libntfs's internal error
code for malformed mapping pairs.

## The Real Bug: Signed Integer Encoding

Built a C test program that reimplemented ntfs-3g's `ntfs_mapping_pairs_decompress_i`
logic step by step. It revealed:

```
Run 7: hdr=0x32 at offset 0x1bb
  len_bytes(2): 65 B2
  unsigned count: 45669
  ntfs3g-style count (sign-ext MSB): -19867
  *** THIS IS THE BUG ***
```

### How ntfs-3g Decodes Run Lengths

From `runlist.c`:
```c
b = *buf & 0xf;
if (b) {
    if (buf + b > attr_end)
        goto io_error;
    for (deltaxcn = (s8)buf[b--]; b; b--)
        deltaxcn = (deltaxcn << 8) + buf[b];
}
```

It starts from the MSB, casts it to `s8` (signed byte), and shifts left.
For count 45,669 = `0xB265`:
- Encoded as 2 bytes: `65 B2`
- MSB is `0xB2` = 178, but as `s8` = -78
- Result: `(-78 << 8) + 0x65` = -19,867

A negative run length causes `ntfs_mapping_pairs_decompress_i` to jump to
`err_out`, setting `errno = EIO`.

### The Fix

The `min_bytes_unsigned()` function in `data_runs.rs` was calculating the
minimum bytes based on bit width alone:

```rust
// BEFORE (wrong)
let bits = 64 - value.leading_zeros() as usize;
(bits + 7) / 8

// AFTER (correct)
let bits = 64 - value.leading_zeros() as usize;
(bits + 1 + 7) / 8  // +1 for the sign bit
```

The `+1` ensures an extra zero byte is emitted when the MSB would have bit 7
set. For 45,669 = `0xB265`, this changes the encoding from 2 bytes (`65 B2`)
to 3 bytes (`65 B2 00`), which ntfs-3g correctly decodes as +45,669.

This is the same rule already used for signed offset encoding
(`min_bytes_signed`), but was missing from the unsigned length encoding
because NTFS run lengths are *semantically* unsigned but *syntactically*
decoded as signed.

## Final Successful Repair

The following records the historical workflow of an older version. The
current command previews by default and applies repairs to a verified image.
See the [current repair workflow](README.md#preview-or-repair-the-mft).


```bash
# Restore original record 0
sudo dd if=mft_record0_original.bin of=/dev/nvme1n1p1 bs=1024 seek=16 conv=notrunc

# Apply the fixed patch
sudo rust-ntfs-recover repair /dev/nvme1n1p1 --reconstruct

# Fix mirror and journal
sudo ntfsfix /dev/nvme1n1p1
# Output:
#   Processing $MFT and $MFTMirr...
#   Reading $MFT... OK
#   Correcting differences in $MFTMirr record 0...OK
#   ...
#   NTFS partition /dev/nvme1n1p1 was processed successfully.

# Mount
sudo mount -t ntfs-3g -o ro /dev/nvme1n1p1 /mnt/recovered
# Success — all directories and files accessible
```

## Summary of Issues Found

| # | Issue | Symptom | Fix |
|---|-------|---------|-----|
| 1 | Record built from scratch, missing `$ATTRIBUTE_LIST` | Mount fails — driver can't find record 15's continuation | Patch in-place instead of rebuilding |
| 2 | Scan included records from record 15's VCN range | 5.6M records vs 4.6M expected | Cap reconstruction to record 0's `end_vcn` |
| 3 | Data run length encoder missing sign bit | ntfs-3g interprets lengths as negative, rejects record | Use `min_bytes_signed` semantics for lengths too |

## Tools Used

- **rust-ntfs-recover**: Custom scanner, reconstructor, and repairer
- **ntfsfix**: NTFS consistency check and mirror repair
- **ntfs-3g**: FUSE NTFS driver for mounting
- **strace**: System call tracing to verify I/O was succeeding
- **Custom C test program**: Reimplemented ntfs-3g's run decoder to find exact failure point
- **Python one-liners**: Quick hex parsing and attribute inspection
