# NTFS on-disk notes

Working notes on the NTFS structures and behaviours verified while repairing
the 2 TB volume with this tool. They are the Tier A ("repair subset") facts
behind the parser, `fsck`, and `repair-all`; see
[`NTFS_SPEC_ASSESSMENT.md`](NTFS_SPEC_ASSESSMENT.md) for how these fit into a
full specification effort, and [`DEBUGGING_GUIDE.md`](DEBUGGING_GUIDE.md) for
how to debug with them.

## 1. Volume geometry and boot sector

The boot sector (and its backup at the volume end) holds everything needed to
address the volume (`src/parser/boot_sector.rs`):

| offset | field |
|---|---|
| `0x03` | OEM ID `"NTFS    "` (8 bytes) |
| `0x0B` | bytes per sector (512 or 4096; also 1024/2048 accepted) |
| `0x0D` | sectors per cluster; `1..128` directly, `240..=253` encodes `2^(256-value)` (cluster sizes above 64 KiB, up to 2 MiB) |
| `0x28` | total sectors (u64) |
| `0x30` | cluster of MFT record 0 (`$MFT`) |
| `0x38` | cluster of the primary copy of `$MFTMirr` record 0 |
| `0x40` | MFT record size: **negative** `i8` → `2^abs(value)` bytes (e.g. `-10` = 1024); positive → clusters per record × cluster size |
| `0x44` | index record size, same signed encoding (`1` = one cluster, `-12` = 4096 bytes) |
| `0x48` | volume serial number (u64) |
| `0x1FE` | `0x55 0xAA` signature |

- `clusters = total_sectors / sectors_per_cluster`; `volume_bytes =
  total_sectors × sector_size`; cluster size must be a power of two no larger
  than 2 MiB.
- The backup boot sector is the sector at byte offset `total_sectors ×
  sector_size` (one sector past the counted volume; `mkntfs` writes the full
  logical sector there). `fsck` reports `backup_boot_sector_mismatch` when it
  differs from the primary or is missing, and `repair-all` copies the primary
  boot sector back over it.
- Partition/device addresses are rounded to the device block size; on macOS
  `/dev/rdiskNsM` rejects reads/writes that are not block-aligned (EINVAL) —
  sub-block edits need aligned read-modify-write (`write_target_edits`).
- NTFS reserves cluster 0 for the primary boot sector; `fsck` treats `0..1`
  as covered by that reservation (not an unclaimed cluster).

## 2. MFT records

Record layout (`src/parser/mft_record.rs`, `src/check_volume.rs`):

- Signature `FILE` at 0; `usa_offset` at 0x04, `usa_size` at 0x06; `lsn` at
  0x08; `sequence_number` 0x10; `hard_link_count` 0x12; `first_attribute_offset`
  0x14; `flags` 0x16 (bit 0 = in use, bit 1 = directory); `real_size` 0x18
  (`used` bytes), `allocated_size` 0x1C (= record size); `base_record_reference`
  0x20 (0 for base records; otherwise `number | sequence << 48` of the base);
  `next_attribute_id` 0x28; record number 0x2C.
- **Update sequence array (fixup)**: every 512-byte transfer unit ends with the
  same 2-byte USN; the original last two bytes of each sector live in the USA
  at `usa_offset` (`usa_size = sectors + 1`). The stride is **always 512
  bytes**, even when the logical sector is 4 KiB (a 4 KiB-sector record has
  `usa_size = 9`: one USN plus eight saved trailers); assuming the stride was
  the sector size broke 4 KiB-sector images early on (`e3caa2b`).
  `strict_fixups` validates and restores them; `protect_record` re-applies
  them before writing. A record header with `usa_offset == 42` (NTFS 3.0 /
  older layout, `usa_offset` 0x2A) is accepted as a variant next to the modern
  48-byte header — the 2 TB drive's MFT bitmap lived in extension record 16
  with that older header, which a checker requiring 48 bytes rejected.
- Fixup failures surface in `ntfs-3g` as
  `ntfs_mst_post_read_fixup_warn: ... Invalid argument` and as
  `invalid INDX fixup` findings in this tool; they mean the sector trailer did
  not match the USA (torn write, wrong stride, or damaged record), not an I/O
  error by themselves.
- References: `reference = record_number | (sequence_number << 48)`;
  `RECORD_MASK = (1<<48)-1` extracts the number. LIVE parent/extension checks
  compare full references including sequence.
- `first_attribute_offset >= 48` (multiple of 8), attributes run to
  `0xFFFFFFFF`; each attribute's length is 8-byte aligned and the last
  attribute must leave room for the terminator. Attribute types must be in
  nondecreasing order (`$STANDARD_INFORMATION` 0x10 first); `fsck` reports
  `unordered_mft_attributes` when they are not, matching `ntfs-3g`'s mount
  check.

### `$MFT` bootstrap and splits

- Record 0 describes `$MFT`'s unnamed `$DATA` stream. Its data runs locate all
  MFT records; a complete MFT may be split across records listed in a
  non-resident `$ATTRIBUTE_LIST` in record 0 (on the 2 TB volume: record 0
  covers VCN 0..1,154,035, record 15 covers VCN 1,154,036..1,408,847; total
  1,408,848 clusters = 5,635,392 records' worth, the scan found 5,635,394
  signatures).
- The first `max(4, cluster_size / record_size)` MFT records are mirrored in
  `$MFTMirr` (record 1's `$DATA` stream): 4 records with 4 KiB clusters and
  1 KiB records. `fsck` compares both copies after normalising fixups; repair
  rewrites `$MFTMirr` from the final primary records 0..3.

## 3. Attributes and run lists

Common header (`src/parser/attributes.rs`): type u32 (0x10, 0x20, 0x30, 0x70,
0x80, 0x90, 0xa0, 0xb0, …), length u32, non-resident flag, name length u8
(UTF-16 chars), name offset u16, flags u16 (compressed 0x0001, encrypted
0x4000, sparse 0x8000), attribute id u16.

- Resident: content length u32 and content offset u16 (relative to the
  attribute) follow the common header.
- Non-resident: `start_vcn` u64, `end_vcn` u64, `data_runs_offset` u16,
  `compression_unit` u16, allocated/real/initialized size u64. A stream
  extent maps `end_vcn - start_vcn + 1 == sum(run lengths)`.
- **Run list encoding**: each entry has a header byte; low nibble = bytes for
  cluster count, high nibble = bytes for the **signed delta** cluster offset
  relative to the previous run's offset; high nibble 0 = sparse run. A zero
  header byte terminates. The decoder must treat the offset as signed
  two's-complement (the historic bug in `DEBUGGING.md` was unsigned decoding).
  `decode_data_runs_strict` also requires the terminator and rejects runs
  beyond the volume or inconsistent with `end_vcn`.
- `$ATTRIBUTE_LIST` (0x20) entries are 32 bytes: attr type u32, length u16,
  name length u8, name offset u8, `start_vcn` u64, `mft_reference` u64,
  attribute id u16. Strict parsing requires 8-byte-aligned entry lengths and a
  name (when present) contained within its own entry; the name offset may not
  exceed the entry length even for an unnamed attribute. Extension records have `base_record_reference` set to the
  base record's reference and carry the listed attribute extents (same type,
  id, `start_vcn`).
- Multi-extent streams must be assembled in ascending `start_vcn` with no
  gaps/duplicates and `flags == 0`, `compression_unit == 0`; otherwise the
  stream is unsupported (`unsupported stream flags or noncontiguous extent`).

## 4. System metafiles

| # | name | role in this tool |
|---:|---|---|
| 0 | `$MFT` | records, MFT bitmap (`$BITMAP`), split via `$ATTRIBUTE_LIST` |
| 1 | `$MFTMirr` | mirror of first `max(4, cluster/record)` MFT records |
| 2 | `$LogFile` | `RSTR`/`RCRD` restart pages; journal state |
| 3 | `$Volume` | `$VOLUME_INFORMATION` (0x70) flags at content offset 10; dirty bit 0 (observed 0x0201 with 0x0200 too) |
| 4 | `$AttrDef` | attribute definitions |
| 5 | root directory | `$I30` index |
| 6 | `$Bitmap` | cluster allocation, length `ceil(clusters / 8)` bytes |
| 7 | `$Boot` | boot sector file (cluster 0) |
| 8 | `$BadClus` | bad clusters |
| 9 | `$Secure` | security descriptors |
| 10 | `$UpCase` | 128 KiB (2 × 65536) UTF-16 upcase table for collation |
| 11 | `$Extend` | `$ObjId`, `$Quota`, `$Reparse`, `$UsnJrnl`, … |

## 5. Directory indexes (`$I30`)

The index is a B-tree stored in a directory record's `$INDEX_ROOT` (0x90,
resident) and, for large directories, `$INDEX_ALLOCATION` (0xa0, non-resident)
blocks plus a `$BITMAP` (0xb0, usually resident).

### Layouts

- `$INDEX_ROOT` content: 16-byte header (attr type u32 = 0x30, collation u32 =
  1, index record size u32, clusters per index block u8 + pad), then the root
  node. Node header (16 bytes): `first` u32 (entry offset), `used` u32,
  `allocated` u32, flags u8 (`0` = leaf, `1` = internal).
- `$INDEX_ALLOCATION` block (`INDX`): signature 4, USA offset u16 (24 = 0x18),
  USA count u16, LSN u64, VCN u64 at 16, node header at 24, entries start at
  `24 + first`, fixups at 40.
- **Entry**: file reference u64, entry length u16, key length u16, flags u16
  (bit 0 `has_child`, bit 1 `last/terminal`), key bytes, then an 8-byte child
  VCN at the entry end when `has_child`. In a leaf (`node flags == 0`) every
  entry has no child and a terminal entry (flags 2, zero key) ends the node;
  in an internal node every entry has a child and the terminal entry (flags 3,
  no key) points at the right-most child.
- **Key** = `$FILE_NAME` bytes: parent reference u64, timestamps, sizes,
  flags, name length u8 at 64, namespace at 65, UTF-16LE name from 66. The key
  does not carry an extra header beyond the entry's 16 bytes.

### Tree invariants (what fsck checks and rebuilds must satisfy)

- **Every key appears exactly once in the tree.** A parent entry carries the
  *key that separates* two adjacent children and its child pointer points at
  the child on its left (keys `<` that key); the terminal entry points at the
  right-most child. A child at VCN range holds keys strictly between the
  parent keys around it. (Rebuilding once duplicated leaf-last keys as
  separators — that produced `duplicate index entry` findings and was fixed
  in `441d9aa`.)
- Keys are ordered by NTFS collation: fold through `$UpCase`
  (ASCII upper-case check is asserted) and compare UTF-16 code units. Two
  distinct live names that fold equal are *ambiguous collation* and the
  directory cannot be rebuilt automatically.
- All allocated index blocks (bits of `$I30` `$BITMAP`) must be reachable in
  the tree; leaf VCNs ascend with key order. A VCN's byte offset =
  `vcn × vcn_size`, where `vcn_size` is the cluster size when
  `cluster_size <= index_record_size`, otherwise the fixed NTFS protection
  block size 512 (the same rule as `ntfs-3g`'s `index.c`, even on 4 KiB
  sectors), and the block slot index is `offset / index_record_size`.
- Root separators must match live `$FILE_NAME` keys; separator capacity is
  the root's allocated node area.
- Rebuild capacities (block size S): `first` =
  `next_multiple_of_8(24 + 16 + 2 × (S/512 + 1))`; leaf entry capacity =
  `S - first - 16` (leaf terminal = 16 bytes); internal entry capacity =
  `leaf capacity - 8` (internal terminal = 24 bytes with child VCN); root
  capacity = `root_node_len - first - 24` where `root_node_len =
  root_data.len() - 16`.
- Rebuild algorithm (`src/directory_index/rebuild.rs`): partition sorted live
  keys into L leaves with one boundary key owned by a parent between adjacent
  leaves (`partition_leaves`), group leaves into internal nodes while their
  separator entries fit (`group_level`), stop when the top level fits the
  resident root. Try leaf counts from 2 upward until the number of internal
  blocks equals the allocated block count and the root fits; keys and blocks
  must both be fully used.
- `check_with_backlinks` compares `$I30` entries against the live `$FILE_NAME`
  links and flags: `missing index entry`, `index target has no matching name`,
  `stale reference` (target record free/zeroed), `duplicate index entry`,
  `invalid index reference`, `unordered_index_entry` (the iterative in-order
  traversal of the B-tree is not strictly ordered by NTFS collation: folded
  through the volume `$UpCase` table, then raw UTF-16 for the case-sensitive
  tiebreak; falls back to ASCII folding if record 10 has no valid 128 KiB
  table), `directory_index_unavailable` (unreadable `$I30` stream:
  noncontiguous extents, non-zero stream flags, bad fixup).
- **Stale-link removal** (`repair-link`, preview + backup): an index entry is
  provably stale when the target MFT record header is unused, its sequence
  number differs from the reference's sequence (slot reused), and its hard
  link count is 0; the repair removes the link while preserving the allocated
  MFT slot and its data. When the directory's only child entry is removed and
  the index bitmap is resident, the empty sole-child tree can collapse back
  into the resident root. It refuses when the target's `$Bitmap` says the slot
  is still allocated while the header says unused
  (`mft_record_marked_allocated`) — that requires the MFT-allocation repair
  first. On the 2 TB drive the stuck Trash entry `._C1_t00.mkv` was exactly
  this: index pointed at record 5706475 sequence 3, slot now sequence 4 with
  zero hard links, and the first repair-link attempt was blocked by volume
  flags `0x0201` (dirty + 0x0200) until the dirty state was cleared.
- Blocked rebuilds observed on the 2 TB volume (56 dirs): unsupported stream
  flags/noncontiguous extent (36), index allocation too small/large for the
  rebuilt tree (13), ambiguous collation (4), index bitmap with no allocated
  blocks (2), live names do not fit the existing leaf (1).
- Directory index extents may live in `$ATTRIBUTE_LIST` extension records
  (`resolve_index_attributes`); the extent runs are ordered by `start_vcn`.
  The `$I30` bitmap bit positions correspond to index slots (VCN units).

## 6. `$Bitmap` cluster allocation

- `$Bitmap` record 6's unnamed `$DATA` (usually non-resident, 1 MB-sized
  chunks read by `fsck`) has one bit per cluster, bit = 1 allocated.
- **Claims** are collected by `fsck::inspect` from every initialized MFT slot
  whose record is in use *or* whose MFT bitmap bit is set: every non-resident
  attribute's non-sparse runs contribute `cluster_offset..+count` (attributes
  in extension records count too; a run decode failure is
  `invalid_cluster_run`). Cluster 0 is reserved for boot.
- Findings: `claimed_clusters_marked_free` (claim bit 0),
  `unclaimed_allocated_clusters` (bit 1, no claim). Ranges are reported as
  contiguous runs: `clusters START..END (end exclusive)`.
- `--release-unclaimed` clears bits for reported unclaimed ranges only after
  a complete allocation comparison (`allocation_comparison_complete`, clean
  journal, flags 0). Unclaimed clusters are allocated but referenced by no
  parseable record; audit with `diag-unclaimed` (prints all ranges and any
  reference from even non-live/non-allocated parseable records) before
  clearing — in particular after a partial or blocked repair.
- Bitmap edits are written as one (or chunked) stream edit; a 61 MB bitmap on
  a 2 TB/4 KiB volume is not a multiple of 4 KiB, so the final bytes require
  aligned read-modify-write on the raw device.

## 7. MFT bitmap and allocation mismatches

- `$MFT` record 0 carries the MFT bitmap (`$BITMAP`, 0xb0) with one bit per
  MFT slot; it is loaded at volume open and is required for any repair
  (`mft_bitmap_unavailable` blocks repair). The bitmap attribute may be
  non-resident or split/extended through `$ATTRIBUTE_LIST` into an extension
  record (on the 2 TB drive: extension record 16 using the 42-byte header);
  `check --forward-only` can still inspect directory targets when the bitmap
  is unavailable, but the allocation comparison stays incomplete.
- `mft_record_marked_free` = live record but bitmap bit 0 (set bit when the
  header is in use); `mft_record_marked_allocated` = bit 1 but header not in
  use (clear only when the slot is zero-filled or a provably unreferenced
  unused base record with 0 hard links; otherwise block).
- `MFT allocation mismatch` is the mismatch between the bitmap and a
  referenced MFT slot; `invalid_extension_base` = extension whose base ref
  points at a dead/unproven record (resolve via `$ATTRIBUTE_LIST` or orphan).

## 8. `$Volume`, `$LogFile`, dirty state

- `$Volume` record 3's `$VOLUME_INFORMATION` (0x70) content has flags u16 at
  byte offset 10; bit 0 dirty, observed `0x0201` alongside the dirty bit.
  Repair clears dirty only when allowed (`--allow-unverified-log` needed when
  `$LogFile` is filled with `0xff` while dirty).
- `$LogFile` state (`src/fsck_log.rs`):
  - first 512 bytes all `0xff` → must scan the whole stream and require every
    byte `0xff` → `Empty` ("filled with 0xff");
  - otherwise restart page at offset 0 starts `RSTR`, page size at 16,
    version, LSN, clean flag; two restart pages must agree on geometry and the
    higher-LSN page decides `Clean` / `MayNeedReplay` (equal LSNs must agree
    on clean flag). `Indeterminate` when unreadable.
- Pending journal replay is delegated to external `ntfsrecover` on a copy;
  in-place replay requires `--no-backup --yes-no-backup` and writes outside
  the read cache's invalidation path (drop the cache afterwards).
- Dirty/journal state makes cluster ownership unprovable
  (`allocation_comparison_complete = false`).

## 9. Cross-linked clusters and quarantine copy

- `cross_linked_clusters` detail: `clusters A..B claimed by MFT X attribute AX
  and MFT Y attribute AY`. Detection compares claims sorted by cluster start
  and reports each later overlapping claim.
- `--cross-link-policy keep-first`: the earlier claim keeps the clusters; the
  later claim's overlapping ranges become sparse holes in its run list (freed
  only when both sides are proven).
- `--cross-link-policy quarantine-copy`: for each overlap of the later claim,
  allocate a contiguous run of free clusters near the original range, copy the
  data, rewrite the later attribute's run list to point at the new clusters,
  and mark the new clusters allocated in `$Bitmap` (`extra_claims`).
- Pitfalls proven in this work:
  - The rewritten run list must fit the attribute's existing space (plus free
    tail if the attribute is last in the record); otherwise the extent is
    blocked (`run list does not fit after sparsifying overlaps (need N bytes,
    capacity M)`), e.g. MFT 5646127 attr 0 needs 900 vs 896 bytes.
  - **Copies and bitmap claims must only be emitted for extents that are
    actually rewritten.** v5/earlier bug: copies and `extra_claims` were added
    before the fit check, so blocked extents left `unclaimed_allocated_clusters`
    (allocated, unreferenced copied clusters) — fixed in `6ae875f`.
  - A failed free-run allocation also stops that extent and must not keep
    partial copies/claims.
- `unclaimed_allocated_clusters` jumped 18 → 101 after v5 because of that
  orphaned quarantine-copy path; the ranges were sized like the blocked
  extent's overlap runs (2..3808 clusters).
- **Audit result on the 2 TB volume (Dec 29 14:44, `diag-unclaimed-v6.json`)**:
  the 101 unclaimed ranges are 157,173 clusters (~644 MB). 100 ranges
  (157,172 clusters) are referenced only by three MFT records whose header is
  *not in use* and whose MFT bitmap bit is *not set* (`occupied=false`):
  MFT 5706466 attr 0x80 id 0 (87,330 clusters), MFT 5648380 attr 0x80 id 0
  (69,533), MFT 5648342 attr 0x80 id 0 (309); the remaining 1 cluster
  (130653229) has no reference at all. Those three slots are stale `$DATA`
  records of previously freed MFT entries (the same slots appeared as
  `mft_record_marked_allocated` before their MFT bitmap bits were cleared);
  `fsck` excludes them from claims by design (`live || occupied`), leaving
  their leftover data clusters unclaimed. Releasing them frees stale deleted
  data clusters, not live file data; the audit rule is: references from
  `in_use=false && occupied=false` records are stale, while any reference from
  a live/allocated record blocks `--release-unclaimed`.

## 10. What repair phases may change (safety model)

- Every mutation is a `SectorEdit { offset, original, replacement, phase }`
  with exact byte ranges (`src/repair_plan.rs`); `validate_edits` sorts and
  rejects overlapping/non-identical edits before anything is written.
- In-place `execute_in_place` first verifies **all** edits' `original` bytes
  against the device (block-aligned reads), with contextual errors, then
  writes aligned edits directly and sub-block edits by aligned
  read-modify-write; finally flushes with `DKIOCSYNCHRONIZECACHE` and updates
  the caches (invalidate edited ranges + refresh identity). A mismatch aborts
  with zero writes.
- Image mode stages a full copy, applies edits, runs `fsck::inspect` on the
  staged copy and publishes only if clean.
- Backups (`--backup`) store edits' original/replacement bytes; restore
  reverses them after checking serial/size and that sectors match original or
  replacement.

## 11. Verification invariants (`fsck --check`)

Per-volume checks in order: volume flags (`$Volume`), `$LogFile` state, MFT
bitmap availability, `$MFTMirr` agreement, backup boot sector agreement, every
initialized MFT slot (slot parse, bitmap/header mismatch, nondecreasing
attribute types, non-resident runs valid, directory/file name links collected,
extension base checks), cluster claims vs `$Bitmap`, then every directory's
`$I30` (reachability of allocated blocks, fixups, VCN stamps, in-order
collation, entry keys/parents/backlinks, staleness/duplicates) and
`invalid_file_name_parent`. Exit 0 clean, 2 findings/unverifiable, 1 cannot
scan. `allocation_comparison_complete` requires clean flags/journal and full
ownership data.

Testing/verification oracles used by this repo: hand-built synthetic images in
`tests/common` (tiny NTFS volumes for parser/planner cases), `mkntfs`/`ntfscp`
formatted images with **512-byte and 4 KiB sectors** validated with
`ntfsls`/`ntfscat` (`tests/check_images.rs`, run ignored in CI), a public
journal sample (Joakim Schicht `SampleTinyNtfsVolume.zip`) compared against
`ntfsrecover` (`tests/check_journal_sample.sh`), and Dafny models for the
allocation, leaf-range, and journal-decision rules compared against Rust
(`verify/`, ignored case test in `src/image_repair.rs`).

## 12. Empirical facts from the 2 TB repaired volume

- 2.0 TB USB volume, 4 KiB clusters, 1 KiB MFT records, volume serial
  `66b95ba51e85819d`; `$MFT` initialized 10,031,591 slots (~10.27 GB raw) split
  between record 0 (first extent) and record 15 (second extent via attribute
  list).
- 826,442 → 826,453 directories across runs (mount-window writes changed it);
  directory indexes include huge multi-level trees (up to ~3,808 blocks ≈
  15.6 MB of `$I30` allocation in one blocked directory).
- Read throughput on the USB drive ~30–40 MB/s; uncached full scan ~25–30 min
  (MFT ~6.5 min + 826k directory indexes ~20 min); cached MFT scan ~11 s;
  parent-reference planning over all directories ~12–26 min CPU and is cached
  as parsed entries in the `<cache>.index` sidecar.
- Read cache size after a full MFT+directory pass with 1 MB zstd blocks and
  zero-block elision: ~2.6 GB (read cache) + ~197 MB parsed-index sidecar.
- Final blocked classes after the first successful repair pass (v5): 195
  blocked = 138 `invalid_file_name_parent`, 56
  `directory_index_repair_unavailable` (breakdown in §5), 1
  `cross_linked_clusters`. Applied 98 edits (quarantine copies + metadata).
- Findings after v5 (before v6): `invalid_file_name_parent` 138, `missing
  index entry` 158, `index target has no matching name` 71, `stale reference`
  36, `directory_index_unavailable` 42, `cross_linked_clusters` 1,
  `unclaimed_allocated_clusters` 101; duplicate index entries, invalid
  FILE_NAME, invalid extension base, marked-allocated and MFT allocation
  mismatch all reached 0.

### Repair history on the 2 TB drive

Counts are from `fsck --check` (examples truncated to 32 per kind in JSON, so
the counts are the authoritative summary). Useful as a regression baseline.

| stage | notable findings |
|---|---|
| initial read-only scan (Dec 28 13:23, `2tb-repair-20261228-132314/fsck-before.json`) | `cross_linked_clusters` 2,996; `directory_index_unavailable` 3,907; `mft_record_marked_allocated` 814; `claimed_clusters_marked_free` 281; `missing index entry` 286; `index target has no matching name` 340; `MFT allocation mismatch` 253; `invalid_file_name_parent` 142; `unsupported directory attribute list` 73; `invalid_extension_base` 11; `unreadable index target` 4; `duplicate index entry` 3; `invalid_file_name` 2; `$LogFile` filled `0xff` (dirty) |
| after first in-place `repair-all` pass (Dec 28 15:25; multi-extent `$I30` resolution + `--release-unclaimed`) | `directory_index_unavailable` 253; `unclaimed_allocated_clusters` 11,178 (large orphaned-allocation count after the first pass); `cross_linked_clusters` 73; `invalid_file_name_parent` 140 |
| after second in-place pass (Dec 28 19:36, log `repair-all-20261228-193617.log`) | `directory_index_unavailable` 46; `unclaimed_allocated_clusters` 18; `cross_linked_clusters` 73; `invalid_file_name_parent` 140; `missing index entry` 202; `index target has no matching name` 72; `stale reference` 64; `invalid_extension_base` 11; `mft_record_marked_allocated` 6; `invalid_file_name` 2; `duplicate index entry` 2; `MFT allocation mismatch` 1 |
| after v5 pass (Dec 29 12:43, 98 edits applied, `repair-exec-2tb-v5.json`) | `cross_linked_clusters` 1; `directory_index_unavailable` 42; `index target has no matching name` 71; `invalid_file_name_parent` 138; `missing index entry` 158; `stale reference` 36; `unclaimed_allocated_clusters` 101 (orphaned quarantine copies from the blocked extent — see §9) |
| after v9 pass (Dec 29 18:51, 70 edits) | `missing index entry` 60; `directory_index_unavailable` 1; `stale reference` 0; `index target has no matching name` 0; `cross_linked_clusters` 1; `invalid_file_name_parent` 138 |
| after v10 pass (Dec 29 20:32, 151 edits) | `missing index entry` 0; `directory_index_unavailable` 1; `cross_linked_clusters` 1; `invalid_file_name_parent` 138 |
| after v11 backed-up pass (Dec 30 00:17, 4 edits) | only `invalid_file_name_parent` 138 (all structural classes clean) |
| after v12 orphan-detach pass (Dec 30 08:08, 322 edits, sector backup) | **`fsck` clean — zero findings, zero blocked, `CLEAN=True`**; 138 orphan links and orphan-only subtree/extension records detached, MFT slots and clusters freed |

Repair of severe, multi-class real corruption: on the 2 TB drive we took
~3,907 unavailable directory indexes, 2,996 cross-links, 11,178 unclaimed
clusters, invalid parents, 0x49 legacy continuation extents, bad INDX blocks,
etc. to `fsck` clean — including cross-link quarantine-copy, multi-level
`$I30` rebuilds, `$I30` bitmap/root growth, and an explicit orphan-detach
policy with sector backup.

Findings that reached zero by v5: `duplicate index entry`, `invalid_file_name`,
`invalid_extension_base`, `mft_record_marked_allocated`, `MFT allocation
mismatch`. Remaining blocked classes after v5: 138 parents, 56 directory
rebuild blockers (breakdown in §5), 1 cross-link; plus the planned-style
index/backlink findings and the audit of the 101 unclaimed ranges.

### Real-world symptoms seen on this drive

- `ntfs-3g`/Finder stalls and `Input/output error` on a Trash entry traced to
  a `$I30` entry pointing at a reused MFT slot; filesystem driver log showed
  `ntfs_mst_post_read_fixup_warn: ... Invalid argument`,
  `Corrupt index block signature`, and `Record ... has no FILE magic` — all
  directory-index/MFT corruption symptoms rather than USB transport faults.
- OpenMTP's file copy stalled in `pread()` on a FUSE read of a file whose
  directory index was damaged; the source volume must be unmounted and
  repaired before copying from it.
- A mount can silently succeed on a volume that still has cross-linked
  clusters and unreadable indexes; `fsck --check` is the gate, not mount
  success.
- The drive re-enumerated after USB hiccups; macOS then mounted it read-only
  via its native FSKit driver at `/Volumes/2tb` (`fskit`), while the read-write
  reference mount is `ntfs-3g`/macFUSE at `~/.mounty/2tb`. Scripts must check
  for any `/dev/disk4s1` mount (either path), not just one mount point.

## 13. Environment and operational lessons

- A cached scan is only valid while the volume cannot change: unmount first
  and stay unmounted through plan + write + verify. Running a cached dry run
  under a read-write `ntfs-3g` mount raced macOS writers; the next write
  aborted (`target changed at offset 0x3a38207000`, the `$Bitmap` edit) and
  earlier code left partial edits. `ntfs-3g` unmount/mount and macOS fskit
  read-only mounts (`/Volumes/2tb` after USB re-enumeration) also write
  metadata on their own.
- The read/index cache identity covers only size, boot sector, MFT record 0
  and its mirror record 0 — it cannot detect every external metadata change.
  Delete both cache files after any external change, partial failure, or
  journal replay.
- Raw macOS partition devices reject unaligned reads/writes (EINVAL): use
  block-aligned buffers and read-modify-write for sub-block edits; the
  `$Bitmap` edit length on this volume (61,047,296 bytes) is not a multiple of
  4096 even though its offset is aligned.
- `plan_mirror_sync` re-reads records 0..3 and the mirror stream directly from
  the source (not the cache); every other planner read goes through the cached
  `Volume::read_at`.
- Repairing in place with `--no-backup` writes immediately; `--allow-partial`
  is required whenever `blocked` is non-empty (exit 2 means remaining
  findings).

## 14. References

- Linux-NTFS / `ntfs-3g` / `ntfsprogs` sources and documentation (de-facto
  on-disk reference; GPL/OPL — do not copy text).
- Microsoft Open Specifications: `[MS-FSA]`, `[MS-FSCC]`, `[MS-DTYP]`
  (behaviour and structures, not a full NTFS layout spec).
- Joakim Schicht, `LogFileParser` / NTFS notes (MIT) for `$LogFile` and
  `$UsnJrnl`.
- Brian Carrier, *File System Forensic Analysis*, NTFS chapters; Sleuth Kit
  (CPL).
- This repository: `DEBUGGING.md` (first MFT bootstrap repair),
  `docs/FULL_REPAIR_PLAN.md`, `docs/REMAINING_REPAIR_PLAN.md`,
  `docs/DEBUGGING_GUIDE.md`, `docs/NTFS_SPEC_ASSESSMENT.md`.
