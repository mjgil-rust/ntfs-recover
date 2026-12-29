# What a full NTFS specification would take

Assessment for this repository: how much work a complete specification of NTFS
would be, what material already exists, and what subset is worth specifying
first.

## Verdict

There is **no complete public specification of the NTFS on-disk format**.
Microsoft publishes file-system *algorithms* (`[MS-FSA]`) and security/FSCTL
structures (`[MS-FSCC]`, `[MS-DTYP]`) but not a normative description of the
NTFS volume layout. Everything practical today is reverse-engineered from the
Linux-NTFS work, `ntfs-3g`/`ntfsprogs`, forensic tooling, and observed Windows
behaviour.

Effort, realistically:

| tier | scope | effort | result |
|---|---|---|---|
| **A. Repair/read-only subset** | what `rust-ntfs-recover` parses, checks, and repairs: boot/geometry, MFT record + fixup, resident/non-resident attributes, runlists, `$ATTRIBUTE_LIST`, `$FILE_NAME` + `$UpCase` collation, `$I30` B-tree, `$Bitmap`, `$MFT` bitmap, `$MFTMirr`, `$Volume`, `$AttrDef`, `$LogFile` state detection, allocation/cross-link invariants | **4–8 engineer-weeks** (1 engineer), ~150–250 normative pages + schemas + conformance corpus | executable, testable subset spec — enough for contributors and debugging |
| **B. Read/write operation model** | Tier A plus allocation/deallocation, B-tree split/merge, attribute insertion/extension, compression units, hard links/renames, crash-consistency rules | **+3–6 engineer-months** | spec that can justify an independent read-write driver |
| **C. Full fidelity** | adds `$LogFile` LFS protocol, `$UsnJrnl`, `$Secure`/security descriptors, quotas, reparse points, TxF/transactions, EFS, integrity streams, dedup, full Windows-version matrix | **+1.5–3 person-years**, open-ended maintenance | a credible "complete" NTFS specification; still bounded by what can be observed |

So: **a genuinely complete NTFS spec is a multi-person-year reverse-engineering
and standards project**, not a documentation task. A **repair-scoped normative
subset** is achievable in weeks and is the right first deliverable.

## What "full spec" would have to cover

### 1. Structure levels

A specification needs four layers, and they cost very different amounts:

1. **Layout / grammar** — binary structures, field widths, alignment, packing,
   update-sequence (fixup) protection, constants, reserved fields, version
   differences. Mechanical once observed; can be written as an IDL and
   round-tripped in code.
2. **Invariants / validation** — cross-references and consistency rules that
   make a volume valid (allocation bitmap vs run lists, MFT bitmap vs record
   headers, mirror agreement, index B-tree ordering and reachability,
   `$ATTRIBUTE_LIST` completeness, parent-reference/backlink agreement).
   This repo's `fsck` is already a partial executable version.
3. **Algorithms / transitions** — how metadata changes: record create/delete,
   attribute insert/delete/extend, data-run allocation and merging, index
   node split/merge, compression units, journal transactions and replay,
   mount-time fixups, volume dirty/clean transitions.
4. **Feature semantics and compatibility** — alternate data streams, sparse
   files, LZNT1 compression, EFS, reparse points (symlinks/junctions/WOF),
   security descriptors and inheritance, quotas, object IDs, change journal,
   transactions, integrity streams, dedup, plus NTFS 1.2/3.0/3.1 and Windows
   version differences and 512 B vs 4 KiB sector rules.

### 2. Subject areas and difficulty

| area | public documentation quality | difficulty | notes |
|---|---|---|---|
| Boot sector / `$Boot` backup, geometry, MFT zone, cluster/sector limits | good | low | small, well documented |
| MFT record header, USA fixup, flags, sequence/base reference | good | low | 1 KiB (and 4 KiB) records |
| Attribute headers; resident/non-resident; runlist signed deltas; sparse | good | medium | encoding pitfalls documented in `../DEBUGGING.md` |
| `$ATTRIBUTE_LIST` and extension records | partial | medium–high | ordering, attribute IDs, `start_vcn`, duplicate checks |
| `$FILE_NAME` namespaces and `$UpCase` collation | good | medium | 128 KiB upcase table; case-folding and collation edge cases |
| `$I30` index B-tree: `$INDEX_ROOT`, `$INDEX_ALLOCATION`, `$BITMAP`, entry flags, separator ownership, multi-block index records | partial/conflicting | **high** | biggest source of defects here; separator layout is implicit in implementations |
| System metafiles (`$MFT`, `$MFTMirr`, `$LogFile`, `$Volume`, `$AttrDef`, `$Bitmap`, `$Boot`, `$BadClus`, `$Secure`, `$UpCase`, `$Extend\*`) | partial | medium | required attributes, bitmaps, namespaces |
| `$Bitmap` allocation semantics, bad clusters, MFT zone, unclaimed clusters | partial | medium | chkdsk repair heuristics are undocumented |
| `$LogFile` (LFS v1.1/v2: RSTR/RCRD restart areas, LSNs, log records, redo/undo opcodes, transactions, checkpoints) | weak; only implementations | **very high** | dozens of operation types, two versions, replay ordering; ntfs-3g's `ntfsrecover` is many years of work |
| `$UsnJrnl` change journal, `$Extend\$ObjId`, `$Quota`, `$Reparse` | weak | medium–high | mostly forensic literature |
| `$Secure` (SDS/SII/SDH streams, descriptor hashing, inheritance, ACL canonicalization) | partial | medium–high | interacts with Windows security semantics |
| Compression (compression units, sparse/LZNT1 run patterns) | partial | high | corner cases (partial units, sparse tail) |
| EFS / encryption (`$EFS`, `$LOGGED_UTILITY_STREAM`, keys) | weak | very high / out of scope | tied to Windows crypto and user keys |
| Reparse points, symlinks, junctions, WOF, AppExecLink, cloud placeholders | partial | medium | many tag types, mostly documented by reverse engineering |
| Hard links, POSIX/Win32/DOS names, per-directory case sensitivity, `$EA`/`$EA_INFORMATION` | partial | medium | interaction rules matter for index keys |
| Transactions (TxF/KTM), integrity streams, dedup, later Windows additions | weak | high | mostly undocumented on-disk |
| Partitioning/volume wrapper (MBR/GPT, partition boundaries, boot code) | out of scope | low | separate from NTFS proper |

### 3. Existing source material and its licensing

- **Microsoft**: `[MS-FSA]` (file-system algorithms), `[MS-FSCC]` (FSCTL and
  structures), `[MS-DTYP]`, Windows driver docs. Useful for behaviour, **not**
  a complete on-disk format reference.
- **Linux-NTFS documentation** (Russon/Fledel, later flatcap's revised NTFS
  documentation) and the **`ntfs-3g` / `ntfsprogs`** source: the de-facto
  reference for on-disk layout; GPL/OPL — cannot be copied into a permissively
  licensed spec, only used as a cross-check with clean-room wording.
- **Joakim Schicht's LogFileParser / NTFS notes** (MIT) for `$LogFile` and
  `$UsnJrnl` observations.
- **Brian Carrier, *File System Forensic Analysis*** (copyrighted book) and the
  **Sleuth Kit** (CPL) for forensic-perspective invariants.
- **Linux kernel `ntfs3` driver** as a second independent implementation
  (different interpretation of ambiguous fields; good for finding where the
  spec must state a rule and where Windows is the tie-breaker).
- **Oracle**: Windows VM with `chkdsk`, `fsutil`, PowerShell storage cmdlets,
  and real Windows-created images.

Any published spec must be written from observed behaviour and permissive
sources, cite provenance without copying GPL/OPL text or distributing
Microsoft binaries or copyrighted disk images. Corpus images should be
generated (mkntfs matrix + Windows VM scripts) and stored as scripts + hashes,
not committed blobs.

### 4. Method that works

1. **Single machine-readable schema.** Define structures once (for example a
   Kaitai/custom IDL or Rust types with round-trip tests) and generate
   decoders/tests from it, so documentation and code cannot drift.
2. **Executable invariants.** Give every rule an ID (e.g. `INV-I30-004`) and a
   check in `fsck`; reference those IDs from findings, tests, and the spec.
   This repository already does the checking half.
3. **Differential corpus.** Generate volumes across the matrix: sector size
   512/4096, cluster sizes 512 B–2 MiB, resident/non-resident/attribute-list
   attributes, many small files, multi-level directories, deep trees, hard
   links, ADS, sparse/compressed files, dirty volumes and pending journals.
   Snapshot metadata with `mkntfs`/`ntfscp`/`ntfsinfo` and with Windows
   (formatting, copy, truncate, crash/power-off, chkdsk).
4. **Property and fuzz testing.** `parse(encode(x)) == x`; mutation tests that
   must either preserve invariants or be rejected; differential checks against
   `ntfs-3g` and `ntfs3`.
5. **State-machine specs with pre/postconditions** for transitions — mandatory
   for `$LogFile` and index split/merge.
6. **Versioned spec**: normative vs informative sections, erratum log, and a
   conformance level ("Tier A repair subset", "Tier B operational") so readers
   know what is guaranteed.

### 5. Why the upper tiers are expensive

- **`$LogFile`** is an LFS with its own record format, restart areas, LSN
  ordering, transaction/checkpoint state machine, and per-operation redo/undo
  structures. There is no complete public enumeration of opcodes; it must be
  derived from `ntfs-3g`'s replay engine, Windows behaviour, and crash
  experiments. It alone is plausibly **6–12 engineer-months** for a trustworthy
  normative description plus conformance tests.
- **Compression, `$Secure`, EFS, TxF, dedup, integrity streams** each bring
  their own algorithms and Windows-version differences, and several are only
  observable through Windows APIs.
- **Undocumented/reserved fields and chkdsk heuristics**: the spec must say
  "observed Windows behaviour" where no rule exists, and test it. Completeness
  is therefore asymptotic — every Windows release can add behaviour.
- **Oracle cost**: every rule needs validation on real Windows images; an
  automated Windows VM harness (snapshot, scripted workload, metadata dump,
  forced crash) is a prerequisite for Tiers B/C.

## What to build in this repository first

Recommended next step — a **Tier A specification + conformance corpus**:

1. `docs/NTFS_SUBSET_SPEC.md`: normative layout and invariants for everything
   `rust-ntfs-recover` reads/repairs, with explicit scope statement and
   references to the existing docs (`FULL_REPAIR_PLAN.md`, `DEBUGGING_GUIDE.md`).
2. Stable invariant IDs referenced by `fsck` finding kinds, tests, and the
   spec.
3. A corpus harness: scripted `mkntfs`/`ntfscp` image generation (plus Windows
   scripts when a VM is available) and a corpus runner that executes `fsck`,
   `check`, `repair-all` dry run, and diff against `ntfs-3g` tools; extend
   `tests/check_images.rs` rather than duplicating it.
4. A journal-focused spike (separate estimate first): enumerate the log record
   opcodes `ntfsrecover` and `ntfs-3g` handle, with a crash-test plan.

Tier C work should only start if the goal is a standalone NTFS implementation
or a publishable reference; for recovery and repair, the Tier A spec plus
differential corpus gives most of the value at a small fraction of the cost.
