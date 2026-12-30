# Remaining 2TB repair plan

## Final result — fsck clean (v12, 2026-12-30 07:21–08:08 EST)

The backed-up orphan-detach pass (`rerun-v12.sh`, work dir
`~/ntfs-repair-backups`, `--backup repair-backup-orphan-detach-20261230-072119.json`,
fresh cache) applied 322 edits and finished with the built-in post-repair
verification clean:

```
REPAIR_RC=0
APPLIED_EDITS=322
CLEAN=True
FINDINGS={}
BLOCKED={}
```

The 138 orphaned `invalid_file_name_parent` links under eight deleted/reused
parent MFT records, their orphan-only directory descendants and extension
records were detached with `--orphan-policy detach`; their MFT slots and
clusters were freed and the volume was remounted at `~/.mounty/2tb`
(08:08:43 EST). The sector backup keeps the pass reversible with
`restore-repair`.

Repair of severe, multi-class real corruption: on the 2 TB drive we took
~3,907 unavailable directory indexes, 2,996 cross-links, 11,178 unclaimed
clusters, invalid parents, 0x49 legacy continuation extents, bad INDX blocks,
etc. to `fsck` clean — including cross-link quarantine-copy, multi-level
`$I30` rebuilds, `$I30` bitmap/root growth, and an explicit orphan-detach
policy with sector backup.

## Checkpoint after v11 (2026-12-29 23:01–2026-12-30 00:17 EST)

Backed-up live run (`check-ntfs-v11.KKKIlTfY/run-live.command`, work dir
`~/ntfs-repair-backups/v11.zZ73rD36`, `--backup sectors.json`, fresh cache
`reads.cache`): 4 edits applied, exit 2. Repair result
(`v11.zZ73rD36/repair.json`):

```
applied_edits: 4
remaining_finding_counts: {"invalid_file_name_parent": 138}
blocked: 138 invalid_file_name_parent (no matching live parent)
```

All structural classes are now clean: `cross_linked_clusters`,
`directory_index_unavailable`, `missing index entry`, `stale reference`,
`index target has no matching name`, allocation/mirror/flags/log classes are
all 0. The mount blocker was held through the run and the volume was
remounted with ntfs-3g at `~/.mounty/2tb` at 00:17:20 EST.

The only remaining findings are the 138 `invalid_file_name_parent` links whose
parent records are the eight old/deleted/reused generations listed below
(2 of the 138 children are themselves directories, so resolving those groups
cascades into subtree placement). Finishing them needs an explicit policy
decision — resurrect a deleted parent directory at a proven location, detach
the orphan link, or move the affected files/subtrees to a recovery
destination — because no live directory index proves a parent for them.

## Checkpoint after v10

`repair-exec-2tb-v10.json` records 151 applied edits and three remaining
classes. The directory at MFT 5810910 has a root child pointing at VCN 3,
with only two mapped blocks and slot 0 set in the bitmap. The rebuild must
update the new root and its bitmap together when root growth moves the
bitmap attribute. The remaining cross-link is cluster 131243099, shared by
MFT 5812272's `$I30` allocation and MFT 5646127's data extent. Under
`quarantine-copy`, an isolated cross-link can now be resolved by relocating
the index allocation when the later claim has no run-list space. This
preserves the bytes currently present at the original cluster. Verify the
affected file against a known-good copy if one is available.

The 138 unproven `$FILE_NAME` parent references group into eight old
generations on the captured v10 metadata.

| Parent MFT record | Referenced sequence | Current record | Live links |
|---|---:|---|---:|
| 5811782 | 2 | Deleted directory `acroform` | 60 |
| 5810987 | 3 | Deleted directory `structures` | 46 |
| 5811205 | 1 | Reused for a file | 20 |
| 5795710 | 1 | Reused for a file | 4 |
| 5807243 | 1 | Deleted directory `@pdf-lib` | 3 |
| 5796772 | 1 | Deleted directory `lib` | 2 |
| 9638719 | 2 | Reused for a file | 2 |
| 9678570 | 2 | Reused for a file | 1 |

The records include two directories. Recovering the unresolved links
requires a proven live parent or an explicit recovery destination for each
group. A partially repaired volume will still report them in its
post-repair check.

For the next live run, identify the partition by UUID, hold the macOS mount
blocker through verification, and save a new `--backup` file. Start a fresh
cache after the intervening read-write mount and reuse it during the unmounted
run. Use the built-in post-repair report as the verification result.

## Earlier investigation

Status after the in-place `repair-all` run of 2026-12-28 19:36–20:25 EST
(log: `~/ntfs-repair-backups/repair-all-20261228-193617.log`):

```
rust-ntfs-recover repair-all /dev/rdisk4s1 --execute --no-backup --yes-no-backup \
  --allow-unverified-log --allow-partial --cross-link-policy quarantine-copy --release-unclaimed
```

Exit 2 — **"Repair finished with remaining findings"**. The volume remounts and
reads (verified `dd` of a `.mkv`), but `fsck` is still not clean.

Progress since the 15:25 run (commit `3186548` multi-extent $I30 resolution +
`--release-unclaimed`):

| finding | 15:25 after | 19:36 after |
|---|---:|---:|
| directory_index_unavailable | 253 | **46** |
| unclaimed_allocated_clusters | 11178 | **18** |
| cross_linked_clusters | 73 | 73 |
| invalid_file_name_parent | 140 | 140 |
| missing index entry | 202 | 202 |
| index target has no matching name | 72 | 72 |
| stale reference | 64 | 64 |
| invalid_extension_base | — | 11 |
| mft_record_marked_allocated | — | 6 |
| invalid_file_name | — | 2 |
| duplicate index entry | — | 2 |
| MFT allocation mismatch | — | 1 |

Counts come from the `NN occurrences of …` summary lines of the post-run
`fsck` report; categories with >32 findings are truncated to 32 sample
detail lines in the log.

Nothing except the two improved rows changed: the repair planned a directory
index rebuild for 63 directories (`Planning directory index rebuilds for 63
directories`) and applied edits, but after the re-check the same index
findings are still there. **We do not know why**: in execute mode
`finish_plan()` only calls `print_plan()` when there are *no* edits, so the
`plan.blocked` list is never printed when a partial repair runs.

## Step 0 — get the blocked list (diagnostic, read-only)

Run the same invocation as a dry-run with `--json` and read `blocked`,
`notes` and `phases` from the output. Nothing is written.

```
sudo rust-ntfs-recover repair-all \
  /dev/rdisk4s1 --allow-partial --allow-unverified-log \
  --cross-link-policy quarantine-copy --release-unclaimed --json \
  > ~/ntfs-repair-backups/repair-plan-2tb.json 2> ~/ntfs-repair-backups/repair-plan-2tb.err
```

The dry-run reads the raw device; the volume may stay mounted read-only.
Expect ~25–30 min (full MFT + 826k directory index scan, same as the run).

### Dry-run result (2026-12-28 22:49–23:18 EST, `repair-plan-2tb.json`)

`planned_edits: 83` (cluster-bitmap 1, cross-link 9, cross-link-copy 73;
842,749,440 bytes); `blocked: 230`:

| blocked kind | n | detail |
|---|---:|---|
| invalid_file_name_parent | 140 | no matching live parent directory could be proven |
| directory_index_repair_unavailable | 63 | 40 unsupported stream flags or noncontiguous extent · 13 only directory trees whose root directly references every allocated leaf are supported · 5 root separator does not match a live FILE_NAME · 4 directory contains names with ambiguous NTFS collation · 1 live names do not fit the existing directory leaf |
| invalid_extension_base | 11 | could not identify one live base record from attribute lists (candidates: {}) |
| cross_linked_clusters | 9 | 7 attribute ID 2 run list does not fit after sparsifying overlaps · 2 attribute ID 0 … |
| mft_record_marked_allocated | 6 | allocated slot is not a safe zero-filled or unused base record |
| invalid_file_name | 1 | 2 occurrence(s) have no automatic repair |

So a plain `--execute` right now would apply the 83 planned edits (quarantine-copy
for 64 of the 73 cross-links, clear the 18 unclaimed ranges) and still exit 2.
The 63 unavailable directories are the same 46 + 17 index findings behind
missing index entry (202) / no matching name (72) / stale reference (64) /
duplicate index entry (2).

What to look for in `blocked[]` (`kind`, `record`, `detail`):

* `directory_index_repair_unavailable` (MFT n) `<anyhow error>` — the exact
  `plan_rebuild_index` refusal for each of the 63 directories. Likely:
  `only directory trees whose root directly references every allocated leaf
  are supported`, `directory contains names with ambiguous NTFS collation`,
  `root separator does not match a live FILE_NAME`, `live names do not fit
  the existing directory leaf`, `$I30 root geometry`.
* `cross_linked_clusters` (MFT 9638728 / 5635436 …) — one of
  `attribute ID 2 is missing or ambiguous`, `claiming record unreadable`,
  `run list does not fit after sparsifying overlaps`,
  `quarantine-copy could not find N contiguous free cluster(s)`.
* `invalid_file_name_parent` — `no matching live parent directory could be
  proven` (expected for the 140).
* `invalid_extension_base`, `mft_record_marked_allocated`, … (these kinds
  are in `plan_unhandled`'s allow-list, but no planner emits edits for them
  today unless a specialist rule hits).

Also make this observable next time: log `plan.blocked` in execute mode
(`finish_plan` → before `execute_in_place`, one `log::warn!` per blocked
finding + a count). Small, no behaviour change.

## Per-class work items (after Step 0 confirms the causes)

### 1. Directory index rebuild blockers
`src/directory_index/rebuild.rs::plan_rebuild_index` (line ~149),
called from `src/repair_all.rs::plan_directory_indexes` (line ~517).
Covers **missing index entry (202)**, **index target has no matching name
(72)**, **stale reference (64)**, **duplicate index entry (2)** — all of
which are the index findings of the 63 affected directories.

Current preconditions that can refuse a rebuild:
* resident index: `encode_leaf` must fit the existing block;
* non-resident: `count(bitmap bits) == root.children.len()` — the root must
  reference every allocated leaf directly, i.e. **only 1-level trees are
  rebuilt**. Large directories (node_modules, etc.) have a two-level
  B-tree → must build intermediate nodes (separators) as well;
* keys sorted by the NTFS upcase collation must be unique
  (`ambiguous NTFS collation`) — distinct names that fold equal;
* root separators must match a live FILE_NAME.

Fix direction: rebuild the whole `$I30` tree from `all_keys` (leaf VCNs =
bit positions of the BITMAP), recomputing separators at every level,
instead of the root-children-only special case. Keep the
never-write-ambiguous-key guard.

### 2. directory_index_unavailable (46)
All say `unsupported stream flags or noncontiguous extent`
(`src/check_volume.rs::Stream::append`, line ~178–201). That assertion is
`attr.header.flags == 0 && desc.compression_unit == 0 &&
desc.start_vcn == self.mapped / cluster`.

`resolve_index_attributes` (`src/directory_index.rs:314`) orders the
`$I30` INDEX_ALLOCATION extents in a `BTreeMap` by `attr_start_vcn` and
feeds them to `Stream::append` in that order. The message therefore means
one extent has a non-zero flag, a compression unit, or a `start_vcn` that
is not the sum of the earlier extents (a gap, a duplicate VCN, or a first
extent that does not start at VCN 0 — e.g. an attribute-list extent whose
base extent is missing).

Diagnostic: dump the `$ATTRIBUTE_LIST` entries + `start_vcn` + cluster
count + `flags` + `compression_unit` of a few of these 46 directories
(e.g. MFT 8891, 23853, 111768) and read the actual failing value.
* legitimate but unordered extents → sort by start_vcn (already done) is
  not the problem;
* a real VCN gap → the check should report the gap and still check the
  leaves it can address instead of failing the whole directory.

### 3. cross_linked_clusters (73, identical before/after)
`src/repair_all.rs::plan_cross_links` (line ~825). The detail line names
the *claiming* record/attribute (the second one): e.g.
`MFT 9638728 attribute 2` overlapping many `MFT 5645550 attribute 0` (and
other files). The quarantine copy therefore never ran for them.

Note: the code only inspects `record.attrs` of the base record
(`volume.file_record(record_number)`). If the claiming attribute is an
extent described by the base record's `$ATTRIBUTE_LIST` (its runs live in
an extension MFT record), the lookup finds 0 matches →
`attribute ID {id} is missing or ambiguous` → blocked. That is the most
likely cause for an attribute "2" on a huge record (probably an `$I30`
INDEX_ALLOCATION extent in an extension record).
Fix: resolve the attribute through `$ATTRIBUTE_LIST` (like
`resolve_index_attributes` does), apply the run-list edit to the *owning*
record, and keep the new-cluster copy edit.

If the dry-run says `could not find N contiguous free cluster(s)`:
the free-run search uses a single shared `allocation_cursor`; re-scan from
zero after a miss.

### 4. invalid_file_name_parent (140)
`src/repair_all.rs::plan_parent_references` (line ~444). It only fixes a
FILE_NAME parent reference when the parent record exists, is in use, is a
base record and is a directory — it rewrites the reference's sequence
number. The remaining 140 fail with "no matching live parent directory
could be proven" (parent MFT e.g. 5810987 = 0x…58ab2b sequence 3, while
the live directory of that number is gone or not a directory).

Rule to add: infer the parent from the directory indexes — scan the live
directories' `$I30` entries for an entry whose target `reference` equals
this record's `reference`; if exactly one live directory carries the name,
that directory is the proven parent → rewrite the parent reference. (The
`missing index entry` findings of §1 are the reverse direction and should
disappear once the rebuild works.)

### 5. Small leftovers
* `invalid_extension_base` (11) — extension record's base reference points
  at a dead record (e.g. 0x…5625af). Resolve via the attribute list of the
  live base if one exists; otherwise the extension is orphaned.
* `mft_record_marked_allocated` (6) — record allocated in the `$MFT` bitmap
  but its header says unused with 0 hard links: clear the bitmap bit
  (mirror of the `mft_record_marked_free` rule in `plan_mft_allocation`).
* `invalid_file_name` (2) — FILE_NAME extension missing from its base's
  attribute list.
* `MFT allocation mismatch` (1, record 9467305 → 5648341).
* `unclaimed_allocated_clusters` (18) — `--release-unclaimed` cleared 11178;
  re-run first, only chase if they persist after the next pass.

## Step 6 — verify and re-run

1. `cargo test --release --locked` (Woodpecker runs the same on push).
2. Dry-run again: `planned_edits > 0`, `blocked == []` for the fixed
   classes, and `preflight.finding_counts` shows only what is not yet
   implemented.
3. Unmount the partition identified by its UUID and execute with
   `--backup <new-file>`. Expect exit 2 while findings remain.
4. Read the built-in post-repair check. Exit 0 means the check found no
   remaining inconsistencies.
5. Remount (`ntfs-3g` via Mounty at `~/.mounty/2tb`, or macOS fskit
   read-only) and confirm the volume reads. OpenMTP is out of scope.

## Running the sudo commands (skydrive)

`sudo -n` is unavailable; the admin password is typed by the user in a
Terminal window opened through skydrive:

1. `skydrive observe --json --no-image` → confirm front app.
2. `skydrive act '{"action":{"open_app":{"bundle_id":"com.apple.Terminal"}}}'`
3. `skydrive act '{"app":"com.apple.Terminal","action":{"key":{"chord":["cmd","n"]}}}'`
4. type the `sudo …` line with `desktop_act {"type":{"text":"…"}}`, then
   `{"key":{"chord":["Return"]}}`.
5. Watch the output file (e.g. `~/ntfs-repair-backups/repair-plan-2tb.json`)
   and the Terminal `Password:` prompt; the user enters the password.
