# NTFS restriction validation (Windows and oracle evidence)

Status: validation of the restrictions imported from the `ntfs-3g`
verification branch, plus the removal of the backup boot sector check.

## What was validated

`tests/conformance/restrictions.py` mutates a Windows-created NTFS fixture
(`windows-s512-c4k`), runs `fsck`, then attaches the image in Windows through
`windows_oracle.ps1` (`chkdsk /F /X` plus mounted-volume SHA-256 readback of
all 70 golden files). The job is `Windows restriction validation` in
`.github/workflows/conformance.yml`.

### Rejected by Windows (confirmed)

These restrictions are Windows-visible errors; Windows either refuses to
mount/check the volume, reports it RAW, or corrects it with `chkdsk`.

| Case group | Cases run | Tool result | Windows result |
|---|---|---|---|
| Invalid `sectors_per_cluster` bytes | `0, 3, 5, 7, 15, 129, 200, 239, 240, 243, 254, 255` | exit 1, invalid cluster/geometry | volume unavailable / `chkdsk` nonzero |
| Invalid MFT record-size encodings | `0, 3, 127, -3, -8, 64` | exit 1, invalid record geometry | volume unavailable / `chkdsk` nonzero |
| Invalid index record-size encodings | `0, -3, -31` | exit 1, invalid record geometry | volume unavailable / RAW / `chkdsk` nonzero |
| Invalid `$MFTMirr` boot placement | zero, equal to `$MFT`, out of range, `u64::MAX` | exit 1, invalid volume geometry | volume unavailable or `chkdsk` repaired (out-of-range) |
| Unordered MFT attributes | swap first two attributes on a Windows file record | `unordered_mft_attributes` | `chkdsk` corrected the volume (exit 1), files intact |
| Unordered `$I30` index entries | reverse keys in a Windows-created multi-block directory leaf | `unordered_index_entry` | `chkdsk` corrected the volume (exit 1), files intact |

The backup boot sector cases (`backup-boot-corrupt`, `backup-boot-truncated`,
run with `--check-backup-boot`) are rejected by our opt-in check but tolerated
by Windows, as described below.

These align with the unit/integration tests added in
`tests/geometry.rs`, `src/parser/boot_sector.rs`, `src/parser/attribute_list.rs`,
`tests/fsck.rs`, and `tests/repair_all.rs`.

### Optional: backup boot sector check (`--check-backup-boot`)

The backup boot sector check/repair is **off by default** and enabled by the
opt-in `--check-backup-boot` flag on `fsck` and `repair-all`. When enabled,
`fsck` reports `backup_boot_sector_mismatch` and `repair-all` plans/executes
the `boot-backup` phase. Why it is not default:

- corrupting the last sector (backup boot sector) on a Windows-created volume:
  `chkdsk` exit 0, "found no problems", all 70 golden files read and hashed;
- truncating the image at the backup boot sector: the same tolerant result.

Windows does not treat backup boot sector mismatch as a volume error for a
mounted NTFS volume, so this is ntfs-3g strictness rather than a
Windows-verified rule. The opt-in cases are still included in the Windows
restriction report and are recorded as `windows_tolerated`. Fixtures continue
to write a matching backup boot sector where they construct one.

## Remaining issues and untested negative cases

1. **Strict `$ATTRIBUTE_LIST` alignment/name bounds are not Windows-negative
   tested.** The parser rules (8-byte aligned entry length, bounded name
   offset, complete strict parsing) are covered by unit tests and a synthetic
   malformed-directory test, and the strict parser is used for MFT record 0
   and directory attribute lists. The Windows fixture matrix currently has no
   Windows-created `$ATTRIBUTE_LIST` extension record to corrupt safely; a
   future fixture needs enough ADS/index extents to force a Windows-created
   attribute list before this can be tested against Windows `chkdsk`.

2. **Index VCN stride rule cannot be Windows-tested on hosted runners.** The
   ntfs-3g branch changed `index_vcn_size` to the fixed 512-byte NTFS block
   size when `cluster_size > index_record_size`; this differs from the old
   `bytes_per_sector` value only on 1024/2048/4096-byte sectors with large
   clusters. `mkntfs` 4Kn + 64 KiB clusters with a 46-file multi-block
   directory requires the 512 rule and is covered by
   `checks_multiblock_directories_on_4k_sectors_with_large_clusters`, but
   GitHub Windows VHDs expose 512-byte logical sectors, so the 4Kn difference
   cannot be exercised with `chkdsk` here.

3. **Exhaustive per-byte Windows validation was not run.** Unit tests check all
   256 `sectors_per_cluster` bytes and all signed record-size encodings
   against the NTFS encoding rules. Windows restriction validation covers every
   specific value used in `tests/geometry.rs` plus representatives of each
   invalid range. Running all 234 rejected `spc` bytes through a VHD attach and
   `chkdsk` would take roughly an hour per full pass and adds no new rule class
   beyond the values already tested.

4. **Non-ASCII `$UpCase` collation is not Windows-tested.** The collation check
   uses the volume `$UpCase` table and has unit coverage including a custom
   table and invalid-table fallback; Windows conformance fixtures use ASCII
   names, so Windows lookup behavior for non-ASCII sorting is not yet proven by
   the oracle.

5. **Windows indices are corrected by `chkdsk` rather than read-failed.** For
   unordered attributes/index keys the Windows oracle showed `chkdsk` exit 1
   with "Windows has made corrections", after which all files matched. That
   proves Windows treats these as errors, but it does not separately prove that
   an un-repaired volume would fail a Windows directory lookup.

## Test locations

- `tests/conformance/restrictions.py` — Windows restriction validation cases.
- `tests/conformance/windows_oracle.ps1` — VHD attach, `chkdsk`, file hashes.
- `.github/workflows/conformance.yml` — `Windows restriction validation` job.
- `tests/geometry.rs` — CLI-level boot/record/mirror geometry rejection.
- `src/parser/boot_sector.rs`, `src/parser/attribute_list.rs`,
  `src/directory_index.rs` — unit coverage for encodings, attribute lists,
  index ordering and VCN stride.
