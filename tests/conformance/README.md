# NTFS conformance harness

See `docs/CONFORMANCE_TEST_PLAN.md` for the design, CI topology, requirement
catalogue, and oracle mechanics.

Files:

- `generate_linux.py` — builds the mkntfs fixture matrix (512/4096-byte
  sectors, 4 KiB/64 KiB clusters) with deterministic files and manifests.
- `generate_windows.ps1` — builds genuine Windows NTFS partition fixtures
  (VHD → format → populate dirs/hardlink/ADS/64 files → extract partition).
- `faults.py` — independent byte-level NTFS fault injector (`dirty`,
  `stale_mirror`, `claimed_unmarked`, `unclaimed_marked`, `bad_fixup`).
- `run.py` — cross-platform scenario runner and oracle dispatcher; writes a
  JSON report and exits nonzero on any failed assertion.
- `windows_oracle.ps1` — wraps a partition image in a fixed VHD, runs
  `chkdsk /F /X`, hashes golden files/streams from the mounted volume.
- `summarize.py` — merges reports into the CI scoreboard.
- `requirements.tsv` — requirement IDs mapped to evidence layers/scenarios.

Quick local run:

```sh
python3 tests/conformance/generate_linux.py --out fixtures
cargo build --release --locked
python3 tests/conformance/run.py \
  --binary target/release/rust-ntfs-recover \
  --fixtures fixtures --oracle none --report conformance.json
```
