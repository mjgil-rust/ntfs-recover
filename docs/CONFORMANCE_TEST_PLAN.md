# NTFS conformance test plan (Windows, Linux, macOS)

Status: branch `windows-conformance-suite` — design plus executable harness.

## Goal

Prove that `rust-ntfs-recover` agrees with real NTFS implementations, not only
with its own parser and synthetic images:

1. **Windows conformance**: volumes created by Windows NTFS and volumes
   repaired by this tool are accepted by Windows `chkdsk /F /X` with exit code
   0, mount in Windows, and return every golden file and alternate data stream
   byte-for-byte. Damaged inputs are rejected by `chkdsk` before repair, proving
   the fault is real and not a test artifact.
2. **Linux conformance**: the same fixtures and repaired outputs are checked
   with `ntfs-3g` (`ntfsfix -n`, `ntfscat`), an independent implementation.
3. **macOS portability**: the full tool scenario matrix runs on macOS against
   the same fixtures (no external NTFS oracle is bundled on macOS runners).
4. **Cross-platform semantics**: `fsck --check` is read-only, `repair-all`
   preserves source bytes, repaired volumes are `fsck`-clean, repairs are
   idempotent, and extraction preserves SHA-256 hashes.

No source or binary from other NTFS repair projects is consulted; all
expectations are derived from the NTFS on-disk structures we implement, the
fixtures' golden hashes, and stock Windows/Linux tools.

## Test layers

| Layer | Location | Runs on | Purpose |
|---|---|---|---|
| L1 unit/integration | `cargo test --release --locked` (existing `tests/*.rs`) | all three OSes | Parser, fixup, runlists, index, bitmap, journal, repair planning, synthetic corruptions |
| L1b NTFS-3G suites | `cargo test --test check_images -- --ignored`, `tests/check_journal_sample.sh` | Linux | Existing ignored mkntfs/ntfsrecover suites |
| L2 conformance matrix | `tests/conformance/run.py` on generated fixtures | Linux, Windows, macOS | Real-image detect → repair → recheck → idempotence → extraction |
| L3 external oracles | `ntfsfix`/`ntfscat`, `chkdsk /F /X` via `windows_oracle.ps1` | Linux, Windows | Independent validity and content proof |
| L4 formal models | `verify/check.sh` (Dafny) | optional/separate | Model-level invariants and generated Rust agreement vectors |

## Fixtures

Fixtures are generated, never committed as blobs. Each fixture directory holds
`<name>.img` (a raw NTFS **partition** image without a partition table) and
`manifest-<name>.json`:

```json
{
  "name": "linux-s512-c4k",
  "image": "linux-s512-c4k.img",
  "origin": "mkntfs",
  "sector_size": 512,
  "cluster_size": 4096,
  "size_bytes": 33554432,
  "files": {"Hello.txt": "<sha256>", "Medium.bin": "<sha256>", "Big.bin": "<sha256>"},
  "extract_required": ["Big.bin", "Hello.txt", "Medium.bin"],
  "streams": []
}
```

### Linux fixture matrix (`generate_linux.py`)

| Fixture | Sector | Cluster | Size | Populated files |
|---|---:|---:|---:|---|
| `linux-s512-c4k` | 512 | 4 KiB | 32 MiB | resident text, 64 KiB pattern, 1 MiB pattern |
| `linux-s4096-c4k` | 4096 | 4 KiB | 32 MiB | same (4Kn geometry; fixups stay 512-byte stride) |
| `linux-s512-c64k` | 512 | 64 KiB | 64 MiB | same (large-cluster geometry) |

Built with `mkntfs -F -Q -s <sector> -c <cluster>` and `ntfscp`, deterministic
payload bytes, SHA-256 recorded while generating.

### Windows fixture matrix (`generate_windows.ps1`)

| Fixture | Sector | Cluster | Contents |
|---|---:|---:|---|
| `windows-s512-c4k` | 512 | 4 KiB | `Hello.txt`, 300 B pattern, 64 KiB pattern, 2 MiB zeros, `Docs/Reports/note.txt`, `Many/f000..f063.txt`, hardlink `Hard.txt`, ADS `Hello.txt:meta` |
| `windows-s512-c64k` | 512 | 64 KiB | same |

The Windows generator creates a fixed VHD with `diskpart`, formats it with
Windows NTFS (`format fs=ntfs quick unit=<cluster>`), populates it, flushes and
detaches, then extracts the raw partition region from the MBR. This exercises
Windows-native metadata (fixed-up records, real `$LogFile` state, hardlinks,
ADS, multi-block indexes) and records hashes with `Get-FileHash`.

## Fault scenarios

`tests/conformance/faults.py` is an independent byte-level NTFS tool (boot
sector, MFT record headers, USA fixup 512-byte stride, resident attribute
headers, non-resident runlists, `$Bitmap`). It never calls the Rust parser. For
every base fixture the runner derives:

| Fault | Injection | Expected `fsck` finding | Repair policy |
|---|---|---|---|
| `dirty` | set `$VOLUME_INFORMATION` flags bits `0x0001\|0x0200` (mirror record 3 kept in sync) | `volume_dirty` | `repair-all --allow-unverified-log` clears flag |
| `stale_mirror` | overwrite `$MFTMirr` record-0 signature with `XXXX` | `mft_mirror_mismatch` | `repair-all` resynchronises mirror |
| `claimed_unmarked` | clear `$Bitmap` bit for `$MFT`'s first cluster | `claimed_clusters_marked_free` | `repair-all` restores bit |
| `unclaimed_marked` | set `$Bitmap` bit for a free cluster near mid-volume | `unclaimed_allocated_clusters` | `repair-all --release-unclaimed` clears bit |
| `bad_fixup` | corrupt the first 512-byte sector tail of the first in-use user MFT record | `invalid_mft_slot` | `repair-all` must refuse, leave no output file, keep source untouched |

For each fault the runner asserts:

1. **Detection** (`<fault>_detect`): `fsck --check --json` exits `2`, contains
   the expected finding kind(s), and leaves the damaged image byte-identical.
2. **Damaged oracle** (`<fault>_damaged_oracle`, where the platform oracle has
   coverage): Windows `chkdsk` reports a non-clean exit for bitmap and fixup
   faults; for a dirty-only volume Windows instead exposes the flag through
   `fsutil dirty query` before `chkdsk` repairs it; Windows `chkdsk` ignores a
   stale `$MFTMirr`, so mirror rejection is asserted with Linux `ntfsfix -n`
   (documented coverage gaps: `ntfsfix` does not check fixups or `$Bitmap`).
3. **Repair** (`<fault>_repair`): `repair-all --execute --output` exits `0`,
   writes the output, leaves the damaged source untouched.
4. **Recheck** (`<fault>_repaired_fsck`): repaired image exits `0` with zero
   findings.
5. **Idempotence** (`<fault>_idempotent`): a second dry-run plan has
   `planned_edits == 0`.
6. **Data preservation** (`<fault>_data_preserved`): scan + extract returns
   every required file with the golden hash.
7. **Repaired oracle** (`<fault>_repaired_oracle`): Windows `chkdsk /F /X`
   exits `0`, every golden file/stream hashes identically in Windows; Linux
   `ntfsfix -n` exits `0` and `ntfscat` matches every file.
8. **Refusal** (`bad_fixup_refused`): nonzero exit, no output file, source
   untouched.

Clean fixtures additionally run `clean_fsck` (exit 0, no findings, read-only),
`clean_repair_noop` (`planned_edits == 0`), `clean_extract`, and external
oracle check.

## Requirement catalogue

`tests/conformance/requirements.tsv` maps requirement IDs (`R-GEO-*`,
`R-MFT-*`, `R-ATTR-*`, `R-RUN-*`, `R-FN-*`, `R-I30-*`, `R-BMP-*`,
`R-XLK-*`, `R-LOG-*`, `R-ORPH-*`, `R-SAFE-*`, `R-DATA-*`, `R-ORACLE-*`) to the
layer and scenario that supplies evidence. `summarize.py` aggregates passing
scenario references per requirement across runner reports so gaps are visible.

## CI plan (`.github/workflows/conformance.yml`)

```
cargo-tests (ubuntu, windows, macos)         # all non-ignored tests; Linux adds ignored NTFS-3G suites
fixtures-linux (ubuntu-latest)  ─┐
fixtures-windows (windows-latest)─┼─► conformance-linux (ubuntu-latest, ntfs-3g oracle)
                                  ├─► conformance-macos (macos-latest, no external oracle)
                                  └─► conformance-windows (windows-latest, chkdsk oracle)
                                             └─► conformance-summary (scoreboard in Job Summary)
```

- `fixtures-linux` installs `ntfs-3g`, runs `generate_linux.py`, uploads
  `conformance-linux-fixtures`.
- `fixtures-windows` runs `generate_windows.ps1` twice (4 KiB and 64 KiB
  clusters), uploads `conformance-windows-fixtures`.
- Conformance jobs download both fixture artifacts into `fixtures/`, build the
  release binary with Rust 1.94.1, run `run.py` with their oracle, and upload a
  JSON report (`conformance-linux.json`, `conformance-windows.json`,
  `conformance-macos.json`) even on failure.
- `conformance-summary` merges reports into a Markdown table plus failure list
  and requirement coverage, appended to `$GITHUB_STEP_SUMMARY`; a failed
  scenario fails the workflow.
- The Windows job runs on the elevated `windows-latest` runner so `diskpart`,
  VHD attach, and `chkdsk /F` work. Trigger is push to `main`,
  `conformance/**`, `windows-conformance-suite`, pull requests, and manual.

### Windows oracle mechanics (`windows_oracle.ps1`)

1. Create a fixed VHD with `diskpart` (disk size = image MiB + 2), attach,
   create one MBR partition (partition MiB = image MiB + 1), detach.
2. Patch the raw partition image into the partition region (offset from MBR
   entry), leaving the VHD footer untouched.
3. Attach the VHD, assign a free drive letter, run `chkdsk <letter>: /F /X`,
   capture exit code and output.
4. Verify all manifest `files` with `Get-FileHash` through the mounted volume
   and all `streams` with `Get-Content -Stream ... -Encoding Byte` + SHA-256.
5. Detach VHD and delete the temp directory; write JSON evidence.

Oracle contract: `chkdsk_exit == 0` and `files_ok == true` and
`streams_ok == true` for repaired/clean volumes; `chkdsk_exit != 0` for damaged
inputs. A non-512-byte-sector fixture (4Kn) is skipped for the Windows VHD
oracle because a default VHD exposes 512-byte logical sectors; it is still
covered by the tool assertions and the Linux oracle.

## Local reproduction

```sh
# Linux (or macOS with ntfs-3g installed) fixture generation
python3 tests/conformance/generate_linux.py --out fixtures

# Run tool assertions only (no external oracle)
cargo build --release --locked
python3 tests/conformance/run.py \
  --binary target/release/rust-ntfs-recover \
  --fixtures fixtures --oracle none --report conformance.json

# Linux external oracle (ntfsfix + ntfscat)
python3 tests/conformance/run.py \
  --binary target/release/rust-ntfs-recover \
  --fixtures fixtures --oracle linux --report conformance-linux.json

# Windows (elevated PowerShell): generate Windows fixtures and run chkdsk oracle
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/conformance/generate_windows.ps1 `
  -OutDir fixtures -Name windows-s512-c4k -SizeMB 64 -ClusterSize 4096
python tests/conformance/run.py --binary target/release/rust-ntfs-recover.exe `
  --fixtures fixtures --oracle windows --report conformance-windows.json
```

## Limitations and next phases

- The generator covers five fault classes; synthetic suites already cover
  cross-links, stale index entries, parent-reference errors, orphan detach,
  extension records, and journal replay. Phase 2 can add generator faults for
  cross-links, `$I30` leaf corruption, `$ATTRIBUTE_LIST` breakage, index bitmap
  drift, and pending `$LogFile` states using the same `inject` interface.
- `ntfsfix -n` does not validate fixups or bitmap ownership, so Linux
  pre-repair rejection is only asserted for `stale_mirror`. Windows `chkdsk`
  repairs a dirty-only volume without a nonzero exit and ignores `$MFTMirr`,
  so the dirty fault is proven through `fsutil dirty query` and the mirror
  fault is proven through Linux `ntfsfix`. Post-repair validation uses
  `ntfsfix` plus per-file `ntfscat` hashes, and `chkdsk` plus mounted-volume
  hashes on Windows.
- `$MFTMirr` conformance follows Windows and NTFS-3G: only the first four
  mirror records are compared and synchronised. On cluster sizes above four
  records Windows leaves the rest of the one-cluster mirror stream at its
  format-time contents, so comparing records 4..N produces false findings.
- macOS has no stock NTFS consistency checker; the macOS job proves the tool's
  portability and data preservation against the same fixtures, not an external
  oracle. A future optional step can install a third-party `ntfs-3g-mac` build.
- 4Kn fixture validation depends on Linux `ntfs-3g`; Windows `chkdsk` on 4Kn
  needs a 4Kn-capable virtual disk (e.g. Hyper-V Gen2 VHDX), which stock GitHub
  Windows runners cannot attach.
- The conformance runner exercises image mode; macOS raw-device paths
  (`/dev/rdiskNsM`, Disk Arbitration blocker) remain covered by the existing
  manual/device test in `tests/repair_link.rs` and the 2 TB repair logs.
