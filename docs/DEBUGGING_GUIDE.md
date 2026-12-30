# Debugging and operations guide

Practical guide for diagnosing `rust-ntfs-recover` runs on real volumes and
images. For the design and safety model of the repair phases see
[`FULL_REPAIR_PLAN.md`](FULL_REPAIR_PLAN.md); for the open 2 TB work items see
[`REMAINING_REPAIR_PLAN.md`](REMAINING_REPAIR_PLAN.md); the historical narrative
of how the first MFT bootstrap repair was debugged is in
[`../DEBUGGING.md`](../DEBUGGING.md).

## 1. First triage checklist

1. **Never run `repair-all --execute` on a mounted volume.** Unmount first:
   `diskutil unmount /dev/diskNsM` (the 2 TB script `fix-2tb-drive.sh` stops
   Mounty/ntfs-3g, unmounts, repairs, verifies, and remounts).
2. **Save read-only evidence before changing anything.** Use
   `fsck --check --json`, `repair-all <src> --json` (dry run), and the `diag-*`
   commands and keep the JSON + stderr logs.
3. **Check the volume identity** in the output: `volume_serial`, partition
   size, boot sector geometry, and the MFT/MFTMirr bootstrap records. Scan
   files, repair backups, and the read cache all refuse a different source.
4. **Check free disk space** (`df -h /System/Volumes/Data`). A first cached pass
   writes a compressed read cache (~1 GB for the 2 TB volume) and the macOS
   container has been as low as 3 GiB free during this work. Disk full breaks
   workers, logs, and the cache with `os error 28` (`No space left on device`).
5. **Do not touch OpenMTP** for the 2 TB drive (out of scope).
6. For long root commands use a script that records progress to a status file
   and keeps a log, then poll the files instead of the Terminal (see
   `~/ntfs-repair-backups/rerun-cached.sh` and `fix-2tb-drive.sh`).

## 2. Read-only diagnostics

### `fsck --check --json [--cache <file>] <image-or-device>`

Exit codes: `0` clean, `2` findings or unverifiable metadata, `1` could not
open/scan. Key report fields:

| field | meaning |
|---|---|
| `volume_serial`, `volume_flags`, `dirty` | `$Volume` state; `dirty` is flags bit 0 |
| `logfile.state` | `empty`, `clean`, `may_need_replay`, `indeterminate` (see `src/fsck_log.rs`) |
| `mft_slots_checked`, `directories_checked` | initialized MFT slots / directories visited |
| `allocation_comparison_complete` | false when cluster ownership cannot be proven (dirty, journal pending, missing MFT bitmap, unreadable slots) |
| `finding_counts` | totals per finding kind |
| `findings` | up to 32 example findings per kind (`kind`, `record`, `detail`) |

Progress is logged every 10 s (`Checked N/M MFT slots`, `Checked N/M
directories`). Use `-v`/`RUST_LOG=debug` for more.

### `check --record <n> [--json] --forward-only`

Checks one directory's `$I30` index (default record 5, root). Use
`--forward-only` to skip the full MFT backlink scan.

### `diag-unclaimed <source> [--json]`

Lists every allocated cluster range in `$Bitmap` that no live metadata
attribute claims (`unclaimed_allocated_clusters`) and marks whether any
parseable MFT record (even one whose header is not in use) still references
those clusters. Use it before `--release-unclaimed` to confirm the ranges are
truly unreferenced (`referenced_ranges == 0`) rather than allocations orphaned
by a partially applied or blocked repair.

### `diag-record`, `diag-index`, `diag-extension`

Read-only structural dumps of specific MFT records, a directory's `$I30` tree
and live key volume, and extension-record base checks. Add `--json` to capture.
All three commands accept `--cache <path>`. The source must still be readable
to validate the cache identity and fill missing ranges. `diag-record` includes
each resident `$FILE_NAME` and its full parent reference, including the sequence
number. It also reports these names for readable, unused MFT records.
Typical use: pick one record from a finding (for example the MFT numbers in
`blocked[]`), dump it, and compare with the planner's refusal detail.

### Other read-only tools

- `tests/create_test_image.sh` / `tests/common` — hand-built tiny NTFS images
  for reproducing parser and planner defects without a device.
- `ntfsinfo`, `ntfsls`, `ntfscat` (ntfs-3g) on a **copy** of the image for
  independent comparison. Never let another writer open the physical device.

## 3. Reading findings and `blocked[]`

`fsck` reports facts; `repair-all` turns facts into `plan.edits` (provable
`SectorEdit`s with exact `offset`/`original`/`replacement`) or `plan.blocked`
findings it cannot repair safely. With blocked findings, `--execute` refuses
unless `--allow-partial`; with `--allow-partial` it applies only the proven
edits and exits 2. Each blocked entry has `kind`, `record`, `detail`; match the
detail to the planner's `plan.block(...)` call to find the exact precondition
that failed.

Planner ↔ finding map (codes are in `src/repair_all.rs`):

| finding kind | planner | notes |
|---|---|---|
| `missing index entry`, `index target has no matching name`, `stale reference`, `duplicate index entry`, `directory_index_unavailable` | `plan_directory_indexes` → `directory_index::plan_rebuild_index` | Rebuilds the whole `$I30` tree (multi-level) from live `$FILE_NAME` keys. Blockers: unsupported stream extents, gaps in the `$I30` allocation stream, root separator mismatch, ambiguous `$UpCase` collation, keys that no longer fit. |
| `mft_record_marked_free`, `mft_record_marked_allocated`, `MFT allocation mismatch` | `plan_mft_allocation` | Flips `$MFT` bitmap bits when the record state is proven safe. |
| `invalid_file_name_parent` | `plan_parent_references` | Rewrites a `$FILE_NAME` parent reference only when the live parent (or a unique live directory index entry) proves it. |
| `invalid_extension_base`, FILE_NAME extension not listed | `plan_extension_bases`, `plan_file_name_extensions` | Uses `$ATTRIBUTE_LIST` evidence. Non-resident base attribute lists are not supported yet. |
| `cross_linked_clusters` | `plan_cross_links` | `keep-first` sparsifies the later claim; `quarantine-copy` copies the later claim to free clusters. Blocked when the rewritten run list does not fit the attribute's space (needs relocation) or no contiguous free run exists. |
| `claimed_clusters_marked_free`, `unclaimed_allocated_clusters` | `plan_cluster_bitmap` | `unclaimed` needs `--release-unclaimed`. |
| `volume_dirty`, `mft_mirror_mismatch` | `plan_dirty_flag`, `plan_mirror_sync` | Mirror sync copies the final primary records 0..3 into `$MFTMirr`. |
| `logfile_may_need_replay` / `requires_recovery` | preflight gate | Pending journal replay runs external `ntfsrecover`; in-place replay requires `--no-backup --yes-no-backup`. |
| anything else | `plan_unhandled` | Blocked with "N occurrence(s) have no automatic repair". |

Debug a blocked class by: (1) `diag-record` / `diag-index` the listed record;
(2) locate the `plan.block` detail string in `src/`; (3) add a failing image
test in `tests/` built with `tests/common` helpers that reproduces the shape;
(4) implement the planner rule; (5) run `cargo test --release --locked`.

## 4. Read cache (`--cache <file>`)

`fsck`, `repair-all`, and the three diagnostics above accept the global
`--cache <path>` flag. Every metadata
read through `Volume::read_at` (`src/check_volume.rs`) is served from the cache
when the byte range is covered, otherwise read from the source and appended.
The cache is **not a backup** — it only holds bytes that were read.

File layout (`src/read_cache.rs`):

- 8-byte magic `RNTFSCA1`, then a bincode header frame (`version`,
  `SourceIdentity` = partition bytes + boot sector + MFT record 0 + `$MFTMirr`
  record 0) with an FNV-1a checksum.
- Append-only records: `kind(1) offset(8) len(8) flags(1) stored_len(4)`
  `payload(stored_len)`. `kind` 0 stores a read, `kind` 1 invalidates a range;
  `flags` 0 raw, 1 zstd, 2 all-zero (no payload). A torn tail is ignored and
  truncated on open.
- Intervals are disjoint in memory; storing a range drops any overlapping
  interval (worst case a later pass re-reads that interval).
- In-place `repair-all --execute` (and `restore-repair`) invalidates every
  edited range and rewrites the header identity from the source after writing,
  so the post-repair verify pass sees the repaired bytes for edited ranges and
  the cached bytes everywhere else.

Observed sizing: the 2 TB volume's MFT pass plus the first ~200k of 826k
directory indexes produced a ~0.78 GB cache (roughly 12x compression because
most MFT slots are zero/empty).

Troubleshooting:

| symptom | cause / action |
|---|---|
| `read cache ... was recorded from a different source state; remove it to rebuild` | The source changed outside this tool (another writer, Windows/Linux mount, earlier failed repair) or the file is a cache for another volume. Confirm the volume, then delete the cache file and rebuild it. |
| `not a rust-ntfs-recover read cache`, `read-cache header checksum mismatch`, `unsupported read-cache version` | Wrong or corrupted file. Delete it. |
| `read-cache header size changed; remove the cache to rebuild it` | Source geometry changed (different record size/volume). Delete it. |
| `No space left on device (os error 28)` during the first cached pass | Free space or point `--cache` at another disk; the cache is append-only and has no size cap. |
| `target changed at offset … during repair` | The device no longer matches the plan's original bytes (stale cache, external writer, or edits already applied by an earlier partial run). Pre-write verification aborts before writing anything; delete the cache, unmount the volume, and rerun from a fresh scan. |
| Cache seems stale after journal replay | `journal_repair::replay_in_place` writes outside the cache's invalidation path. Run without `--cache` (or delete the cache) after a replay. |

Current 2 TB path: `/Users/malcom/ntfs-repair-backups/read-cache-2tb.bin`, used
by `fix-2tb-drive.sh`.

### Parsed directory index cache (`<cache>.index`)

Parent-reference inference (`plan_parent_references` → `scan_parent_dirs` in
`src/repair_all.rs`) parses every live directory's `$I30` index through
`directory_index::index_entries`, which costs ~12 min CPU on the 2 TB volume
even when the bytes are already in the read cache. A sidecar file
`<cache>.index` (`src/index_cache.rs`) stores the serialized `Vec<Link>` per
directory (`bincode`, zstd-compressed) together with the physical source ranges
(`read_at` offsets tracked during the parse) that the result depended on.

- It uses the same volume identity header as the read cache (`RNTFSIX1` magic)
  and is created/opened whenever `--cache` is passed.
- `index_entries` returns the cached links when present and otherwise tracks
  the reads, parses, and appends `[number, deps, payload]`.
- In-place `repair-all --execute` and `restore-repair` invalidate every cached
  directory whose dependency ranges overlap an edited range (and refresh the
  identity), so only changed directories are re-parsed on the next run.
- Deleting `<cache>` but keeping `<cache>.index` is supported (the sidecar
  still serves parsed entries); delete both when the volume changed outside
  the tool.

### Cached scans require an unmounted volume

A cached plan is only coherent while the source cannot change between the scan
and the write:

1. **Unmount before any `--cache` run** (dry run or execute) and do not remount
   between planning and execution.
2. A dry run under a read-write `ntfs-3g` mount can race macOS background
   writers; the 2026-12-29 run failed with
   `target changed at offset 0x3a38207000 during repair` because metadata
   (bitmap/MFT) changed while the cache was being populated.
3. `execute_in_place` now verifies **every** edit's `original` bytes before it
   writes any of them, so a stale plan fails without leaving a partially
   applied repair (it used to abort mid-loop after writing earlier edits).
4. After any failure of that kind, delete the read cache and its sidecar; the
   cached view and the device have diverged and cannot be reconciled cheaply.

## 5. Repair execution, backup, and restore

- `--orphan-policy detach` handles `invalid_file_name_parent` links with no
  provable live parent by detaching the affected records: live directory
  subtrees reachable only through them and their extension records are
  collected, their headers marked unused, their MFT bitmap bits cleared and
  their non-resident runs freed in `$Bitmap`. It refuses if a record has any
  valid parent link or a descendant is linked from a live directory. This is
  destructive (use `--backup` to keep it reversible) and only runs when the
  policy is requested explicitly; the default `report` policy blocks them.
- `repair-all <src> --execute --output <img>` stages a full copy (source must be
  a regular file), applies edits, runs `fsck::inspect` on the staged file, and
  publishes only when clean.
- In-place device: `WriteTarget` takes a macOS Disk Arbitration claim and
  writes each edit after checking the on-disk bytes still equal `original`
  (`--backup <json>` stores original/replacement sectors for
  `restore-repair`; `--no-backup --yes-no-backup` is permanent).
- A nonresident `$Bitmap` update backs up the changed bitmap clusters, so
  allocating one cluster does not copy an entire bitmap extent into the backup.
- `restore-repair <src> --backup <json>` restores original sectors in reverse
  order after checking identity (`serial`, `bytes`) and each sector matches
  either state.
- All edits are validated (`validate_edits`) for overlap/consistency before
  anything is written.

## 6. Test strategy and regression building

- Unit tests live beside the code (`src/**`); integration tests in `tests/`.
- `tests/common/mod.rs` builds tiny synthetic NTFS images (boot sector, MFT
  records 0/3/5/6/8/10, `$I30`, index blocks, `$MFTMirr`, `$LogFile` pages) so
  metadata shapes can be reproduced without a real volume. Add new builders
  there and keep tests deterministic.
- `tests/check_images.rs` (ignored in normal runs) formats images with
  `mkntfs`/`ntfscp` and verifies `ntfsls`/`ntfscat` results; CI runs it with
  `--ignored` after installing `ntfs-3g`, plus `tests/check_journal_sample.sh`
  (downloads a fixed sample volume and compares journal replay with
  `ntfsrecover`).
- CI (`.woodpecker.yml`, Linux arm64 Docker) runs:
  `cargo test --release --locked`, `cargo build --release --locked`,
  `cargo test --release --locked --test check_images -- --ignored`,
  `./tests/check_journal_sample.sh`. Always use release builds; never debug.

Canonical regression flow: build image with `tests/common` → assert `fsck`
finding JSON → dry-run `repair-all --json` (assert `blocked`/`planned_edits`) →
`repair-all --execute --output` → `fsck --check` exit 0 → compare bytes not
meant to change (most repair tests do this).

## 7. macOS and environment pitfalls

- Device nodes: `/dev/diskNsM` (buffered) vs `/dev/rdiskNsM` (raw). The tool
  accepts either for reads and aligns to the device block size; use
  `/dev/rdiskNsM` for speed. Raw devices are `root:operator` — user `malcom` is
  not in `operator`, so `sudo` is required for the 2 TB drive.
- `sudo` has no cached credential on macOS; the documented flow opens Terminal
  and runs `sudo /bin/bash <script>` while the user types the password:
  `osascript -e 'tell application id "com.apple.Terminal" to activate' -e 'tell
  application id "com.apple.Terminal" to do script "sudo …"'` (a third-party
  `/Applications/Terminal.app` also exists, so always use the bundle id
  `com.apple.Terminal`).
- Mount: Mounty + `/opt/homebrew/bin/ntfs-3g` at `~/.mounty/2tb`; after a USB
  re-enumeration macOS may mount the volume read-only via fskit. Never run
  `--execute` while mounted; remount after success.
- macOS can also auto-mount an unmounted volume on **session unlock**
  (`diskarbitrationd: Lock notification received - device is unlocked` →
  `mounted disk`), mid-scan. Hold a Disk Arbitration mount-approval dissenter
  (`scripts/ntfs-block-mounts.c`) for the whole scan/repair/verify window and
  kill it only before the intentional remount; `repair-all` also holds an
  exclusive DA claim from before the preflight scan. See
  [`MACOS_MOUNT_BLOCKING.md`](MACOS_MOUNT_BLOCKING.md).
- USB throughput on this drive has been ~30–40 MB/s: an uncached `fsck` or
  `repair-all` pass over 10M MFT slots + 826k directory indexes takes ~25–50
  min (an `--execute` run does preflight and post-verify passes). With a warm
  `--cache` those passes read locally and take minutes.
- Work is logged line-per-record to JSON/err files; prefer checking status
  files (`/tmp/repair-all-2tb.status`, `~/ntfs-repair-backups/rerun-v3.status`,
  `plan2.status`) over tailing Terminal.
- The internal disk runs near full (95–99%); free space first if any step
  writes an image, backup, cache, or new Rust build.

## 8. Code map

| area | files |
|---|---|
| on-disk parsing | `src/parser/` (`boot_sector`, `mft_record`, `fixup`, `attributes`, `attribute_list`, `data_runs`, `filename`, `standard_info`, `error`) |
| volume read model, streams, overlays | `src/check_volume.rs` (`Volume`, `Stream`, `read_at` cache hook), `src/directory_index.rs` (`ResolveIndex`, `Link`, `Node`) |
| consistency checks | `src/fsck.rs`, `src/fsck_log.rs` |
| directory index rebuild | `src/directory_index/rebuild.rs` (`build_levels`, `encode_children`, `partition_leaves`) |
| repair planning/execution | `src/repair_all.rs` (`plan_*`, `execute_in_place`, `update_after_edits`, backup/restore), `src/repair_plan.rs` (`SectorEdit`) |
| other repair paths | `src/allocation_repair.rs`, `src/link_repair.rs`, `src/journal_repair.rs`, `src/repairer.rs`, `src/image_repair.rs` |
| scanning/extraction | `src/scanner.rs`, `src/scan_cache.rs`, `src/rebuilder.rs`, `src/extractor.rs` |
| platform | `src/macos_disk.rs`, `src/diag.rs`, `src/read_cache.rs`, `src/index_cache.rs` |

## 9. Known gotchas

- `$I30` tree layout: each key appears exactly once; parent entries own the
  boundary key between adjacent children and point at the left child; the
  terminal entry points at the right-most child. Rebuilding previously
  duplicated leaf keys as separators (fixed in commit `441d9aa`).
- Raw devices (`/dev/rdiskNsM`) require block-aligned reads and writes. Edit
  ranges that are sub-sector (for example a 624-byte extension-base edit) fail
  with `Invalid argument (os error 22)` on direct I/O; `execute_in_place` now
  uses aligned read-modify-write through `read_aligned`/`write_target_edits`
  for non-aligned edits and aligned writes for the rest.
- The cache identity only covers the boot sector and the MFT bootstrap records,
  not `$Bitmap`/`$Volume`/directory data. Mounting the volume (even briefly)
  lets macOS/ntfs-3g write metadata, so delete the read cache and its `.index`
  sidecar after any mounted window and re-scan unmounted before repairing.
- Directory index `$I30` allocation extents are resolved through
  `$ATTRIBUTE_LIST`; gaps/non-zero flags are reported as
  `directory_index_unavailable` and block rebuilds.
- `Stream::append` / extent resolution requires contiguous VCN order; check
  `resolve_index_attributes` before assuming a stream is unreadable.
- Cross-link blocking usually means the rewritten run list does not fit the
  attribute's existing space; it needs attribute relocation, not a larger
  ticket.
- Quarantine-copy copies and their `$Bitmap` claims are only emitted for
  extents whose rewritten run list fits; a blocked extent used to leave its
  copied destination clusters allocated but unreferenced (fix in `fd42`-scale
  change, see `plan_cross_links`). Use `diag-unclaimed` to audit.
- Pending `$LogFile` replay is delegated to external `ntfsrecover` and
  invalidates read-cache and byte-level assumptions; inspect `logfile.state`
  first.
