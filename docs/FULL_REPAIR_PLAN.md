# Full NTFS volume repair plan

This document describes how `rust-ntfs-recover` can grow from its current
read-only checker plus narrow, image-only repairs into a complete repair tool
for a corrupted NTFS volume, including the 2 TB volume currently attached as
`/dev/disk4s1`.

It is written against the actual pre-repair report from that volume:

```text
MFT allocation mismatch             253
claimed_clusters_marked_free        281
cross_linked_clusters              2996
directory_index_unavailable        3907
duplicate index entry                 3
index target has no matching name   340
invalid_extension_base               11
invalid_file_name                     2
invalid_file_name_parent            142
mft_record_marked_allocated         814
missing index entry                 286
stale reference                      43
unreadable index target               4
unsupported directory attribute list 73
volume_dirty                          1
$LogFile                              empty (filled with 0xff)
allocation_comparison_complete      false
```

## Goals

1. Make `fsck --check` findings actionable: every finding kind either has a
   verified repair operation or is explicitly report-only with a clear reason.
2. Add `repair-all` with dry-run planning and per-phase execution.
3. Support both:
   - a verified repaired image copy (default / safest), and
   - an explicitly requested in-place device mode (unmounted, exclusive Disk
     Arbitration claim, optional `--no-backup`).
4. Keep every write evidence-based and re-verify the affected metadata after
   writing. No repair should guess a file's content ownership when two files
   cross-link the same clusters.
5. Preserve the existing strict read-only commands and their tests.

## Current capabilities and gaps

Already implemented:

- `fsck --check` — full read-only MFT, bitmap, directory index, mirror, and
  `$LogFile` inspection.
- `scan`, `list`, `extract` — raw-disk MFT recovery and file extraction.
- `check` — directory `$I30` vs live MFT check.
- `repair-link` — one exact stale reference to a reserved/zero-filled MFT
  record, on an unmounted macOS partition or image, with a durable backup.
- `repair-index` — preview on a device, or repair an image copy.
- `rebuild-index` — rebuild one directory index on an image copy.
- `repair-bitmap` — mark proven cluster ownership allocated on an image copy.
- `replay-journal` — replay a pending journal on an image copy.
- `repair` — MFT record 0 bootstrap repair on an image copy.

Missing for full repair:

- Device-write support for bitmap, directory index rebuild, dirty-flag clear,
  journal reset, parent cleanup, and allocation cleanup.
- Multi-entry directory index repairs (the current `repair-link` requires
  exactly one finding in the target directory).
- Attribute-list-aware directory index parsing/rebuilding (currently reported
  as `unsupported directory attribute list`).
- Cross-link resolution and cluster reallocation.
- A phase planner and top-level `repair-all` command.
- A safe policy for irreversible operations when `--no-backup` is requested.

## Proposed command model

```text
rust-ntfs-recover repair-all PLAN_DEVICE
    [--dry-run]                  # default; print phases and counts
    [--execute]                  # apply the planned repairs
    [--output repaired.img]      # publish a verified image copy
    [--no-backup]                # device mode only: do not stage sector backups
    [--allow-unverified-log]     # explicitly treat 0xff/unusable $LogFile as empty
    [--cross-link-policy keep-first|quarantine-copy|truncate]
    [--max-records N]            # bounded smoke run
    [--json]
```

Default operation is a dry run that opens the source read-only and prints the
phase plan. `--execute` on a raw device requires an unmounted partition and an
exclusive macOS Disk Arbitration claim. `--no-backup` must be explicit and must
still print/report every modified range; it only disables durable backup
staging.

Proposed repair phases, in strict order:

1. **Preflight**
   - Open read-only, verify partition geometry/UUID if supplied.
   - Run `fsck --check`; classify findings into repairable and blocked.
   - If `$LogFile` is unreadable (`0xff`) and dirty is set:
     - default: stop with guidance;
     - `--allow-unverified-log`: record that the journal is treated as empty
       and continue in a mode that can clear dirty only after metadata repair.
   - If allocation ownership is incomplete, bitmap repairs remain deferred.

2. **Directory index phase**
   - Group findings by directory MFT record.
   - For each directory:
     - resident index: rebuild from live `$FILE_NAME` links in one protected
       record write;
     - non-resident index: rebuild all allocated leaves whose root separators
       match live MFT keys, preserving index bitmap/VCN layout;
     - unsupported attribute-list directories: parse all index extents first;
       if extent layout is valid, target the owning base/extent records;
       otherwise leave report-only.
   - Stale references to reserved/unused MFT slots: remove one at a time when
     the directory has no other unsupported findings, preserving the same
     strict `repair-link` ownership/backlink checks.
   - Missing/duplicate/name-mismatch entries are fixed only if the live MFT
     name set is unambiguous. Duplicate names or unreadable target records are
     reported and skipped.

3. **Parent / orphan cleanup**
   - `invalid_file_name_parent`: verify the recorded parent still exists with
     the expected sequence; otherwise move/relink the MFT record only when a
     unique live parent can be proven. Unprovable parents are quarantined in
     the report (no blind deletion).
   - `invalid_extension_base`: repoint or mark only when the extension
     record's base reference is unambiguous.

4. **MFT allocation cleanup**
   - `mft_record_marked_allocated`: clear the MFT bitmap bit for allocated
     zero-filled/no-FILE-magic slots only after confirming no live index or
     backlink references them. Do not touch records with live references.
   - Apply to both `$MFT` bitmap bytes and any backed-up bitmap copy; verify
     allocation bitmap symmetry.

5. **Cluster ownership / bitmap repair**
   - `claimed_clusters_marked_free`: mark clusters allocated where a live
     attribute run proves ownership (existing `repair-bitmap` logic, extended
     to device write).
   - `claimed_clusters_marked_free` and `MFT allocation mismatch` may only run
     once metadata phases have produced consistent ownership.
   - `unclaimed_allocated_clusters`: keep allocated (safe reservation) rather
     than freeing them.

6. **Cross-linked clusters**
   - This is data-affecting and cannot be auto-guessed. For each shared extent:
     - `keep-first`: keep the first live owner in MFT order, shorten/truncate
       the conflicting owner's data run only if the conflicting region is
       beyond a valid prefix; otherwise report a hole/unverifiable file;
     - `quarantine-copy`: allocate new free clusters, copy only when the
       source bytes are unambiguous, and rewrite the conflicting run;
     - default with no policy: report and refuse to write.
   - Because 2,996 cross-links can represent damaged files or failed recovery
     tools, default plan should list them and require an explicit policy.

7. **Dirty flag and journal finalization**
   - Clear the dirty flag only after phases 2–6 leave no blocking findings.
   - If `$LogFile` is `0xff`, reset it to an empty valid restart area only after
     backing up the original bytes (or reporting them in `--no-backup` mode).
   - Re-read `$Volume` and `$LogFile` and verify clean state.

8. **Final verification**
   - Re-run `fsck --check`.
   - Require 0 findings for any "clean" exit; otherwise exit 2 with remaining
     findings and the exact phase that stopped.
   - On image-output mode, publish atomically only after verification.
   - On device mode, flush via Disk Arbitration/device cache sync and report
     every changed range.

## Write-safety architecture

- Add a small `RepairTarget` abstraction:
  - `ImageTarget`: stages a copy (existing `image_repair::stage` path).
  - `DeviceTarget`: opens the raw partition read/write after checking it is
    unmounted and claiming it via Disk Arbitration.
- All repairs plan as a list of `SectorEdit { offset, original, replacement }`
  before any write.
- In backup mode, store every edit in a versioned JSON/raw backup file with
  per-edit SHA-256 and support `restore-repair --backup`.
- In `--no-backup` mode, print all planned edits/digests and require an
  explicit confirmation string in interactive mode; allow non-interactive only
  with `--yes-no-backup`.
- Support `--max-records` and `--max-edits` for staged rollout.

## Implementation slices

### Slice 1 — planner and report model

- Add structured `RepairFinding` with phase, directory/record, repairability.
- Implement `repair-all --dry-run` over the existing `fsck::Report`.
- Add unit tests using the existing synthetic images and failure fixtures.

### Slice 2 — device target and full index rebuild

- Extend `directory_index::rebuild` to return planned `SectorEdit`s instead of
  writing directly.
- Add `DeviceTarget` write path with Disk Arbitration claim.
- Implement multi-entry stale link removal using repeated checked edits within
  one protected index block.
- Implement attribute-list directory index traversal.

### Slice 3 — bitmap/MFT allocation and dirty/journal cleanup

- Convert `allocation_repair` to `SectorEdit` planning.
- Add MFT allocation mismatch repair and zero-filled allocated slot cleanup.
- Add journal/dirty finalization with backup and no-backup modes.

### Slice 4 — cross-link policy and parent cleanup

- Add overlap analysis and explicit policy selection.
- Add parent/extension validation and quarantine reports.
- Add bounded CLI tests for each policy.

### Slice 5 — `repair-all` execution and hardening

- Wire phase planner, confirmation, progress, `--json` output.
- Add interrupted-write tests for device target using disposable images.
- Add a final `fsck --check` gate and documentation.

## Targeted repair option for the current transfer

Before full repair, it is useful to answer whether only the source tree of the
current transfer needs repair:

- Locate the MFT record(s) for `00-movies/HOW_I_MET_YOUR_MOTHER_S5_D1` and its
  descendants using a path resolver over raw MFT records (or an added
  `check --path` option).
- Filter the pre-repair report to findings whose record is in that subtree or
  its ancestor directories.
- If the only blockers for the transfer are stale links or one directory index
  in that subtree, repair only those records with per-edit backups and verify
  the source files with a full read.
- If the subtree has cross-linked clusters or corrupt runs affecting the file
  contents, targeted metadata repair cannot reconstruct missing bytes; copy
  the remaining files from raw runs where readable, or restore from another
  copy.

This targeted path is a diagnostic/recovery convenience, not a substitute for
volume repair: the remaining findings will continue to affect the volume and
future mounts/transfers.

## Current-drive notes

- The 2 TB drive has a dirty flag set and `$LogFile` filled with `0xff`, so
  strict evidence gates currently reject many repairs.
- `allocation_comparison_complete=false` means the bitmap check cannot be
  trusted until metadata and allocation state are reconciled.
- The 43 reported stale references are spread across many directories and
  often multiple per directory; `repair-link` currently requires a directory
  with exactly one eligible finding.
- The 2,996 cross-linked clusters are the main data-loss risk and require an
  explicit policy decision before writing.
- A complete in-place repair without backups should not be attempted until the
  planner and phase tests exist; with `--no-backup` it must still verify every
  edit and stop on the first contradiction.


## Implementation status (repair-all)

The first complete implementation slice is now in the tree:

- `repair-all` command with dry-run default, `--execute`, `--output <image>`,
  `--backup <json>`, `--no-backup --yes-no-backup`, `--allow-unverified-log`,
  `--allow-partial`, `--cross-link-policy`, `--max-records`, `--max-edits`,
  `--json`.
- `restore-repair --backup <json>` restores original sectors from a repair-all
  backup after verifying volume identity and per-edit original/replacement bytes.
- Shared `SectorEdit` planning (`src/repair_plan.rs`), overlap validation,
  backup serialization, image-copy staging/publish, and Disk Arbitration in-place
  writes (`src/repair_all.rs`).
- Complete finding capture in `fsck::Report` (`all_findings`, not truncated) for
  repair planning while preserving the existing JSON sample output.
- Directory index resolution/rebuild supports resident and non-resident
  `$I30` trees in one MFT-name scan, including INDEX_ROOT / INDEX_ALLOCATION /
  BITMAP extents referenced through `$ATTRIBUTE_LIST` extension records;
  rebuilds fix stale/missing/duplicate/name mismatch entries together.
- MFT mirror synchronization after all primary edits (including flag/bitmap
  edits to records 0..3) is automatic.
- MFT allocation bitmap cleanup, dirty/chkdsk flag clearing, and cluster bitmap
  repair are planned as sector edits.
- Extension base-reference and FILE_NAME parent reference repairs are planned
  when a single live base/parent is proven.
- Cross-linked clusters: `--cross-link-policy keep-first` sparsifies the later
  claim's overlapping data-run ranges (same logical VCN layout, no physical
  claim overlap); `quarantine-copy` allocates contiguous free clusters, copies
  the later claim's overlapping data there, updates its run list and marks the
  new clusters in `$Bitmap`; `report` remains the default and blocks execution.
- Pending `$LogFile` replay: `repair-all --execute` runs `ntfsrecover -s` on an
  image copy or unmounted device before planning remaining repairs; in-place
  replay requires `--no-backup --yes-no-backup` because ntfsrecover writes are
  not sector-prebacked.
- `--release-unclaimed` clears `$Bitmap` bits for allocated clusters with no
  metadata owner; without the flag those findings remain blocked.

Current explicit blockers (reported instead of guessed):

- `invalid_mft_slot`, `invalid_file_name`, invalid cluster runs, unreadable /
  unavailable metadata (MFT bitmap, volume bitmap, mirror, volume information),
  and journals in indeterminate state remain report/blocked; these represent
  unreadable or unrecoverable metadata rather than a verified repair rule.
- A dirty volume with `$LogFile` filled with `0xff` requires
  `--allow-unverified-log` before any write.

Test coverage: `tests/repair_all.rs` verifies a stale-index repair (dry run,
image output, backup/restore, and confirmation gates), dirty-flag clearing with
an unverified log, claimed-cluster bitmap repair, keep-first cross-link
sparsification, and explicit unclaimed-cluster release. Existing unit and
integration tests plus the ignored formatted-image tests pass.
