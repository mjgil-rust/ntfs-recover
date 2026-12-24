# Metadata verification

Run the proof and the Rust agreement test with [Dafny 4.11.0](https://github.com/dafny-lang/dafny/releases/tag/v4.11.0), Python 3, and Cargo installed.

```sh
DAFNY=/path/to/dafny ./verify/check.sh
```

Omit `DAFNY` when `dafny` is on `PATH`. The script verifies the models, runs them through Dafny’s Python backend, and passes the generated cases to Rust. The runlist test compares acceptance and exact run boundaries, then checks the accepted runs through the Rust runlist encoder and strict decoder. Generated files are temporary. The normal Cargo build and test suite require neither Dafny nor Python.

The proof covers the layout stage of MFT reconstruction. The model accepts exactly the complete, ordered virtual cluster mappings that match the boot sector’s MFT start and use distinct, nonzero physical clusters inside the volume. It bounds the volume to the signed range used by NTFS runlist encoding. On acceptance, each run has a positive length and stays inside the volume, neighboring runs are fully coalesced, and expanding the runs reproduces the original physical cluster sequence.

`MetadataRepair.dfy` proves that setting verified allocation bits preserves existing allocations and changes only claimed bits. It proves that directory separators and the computed leaf ranges cover each key exactly once. It also proves the journal replay decision for each journal state and volume flag combination. Rust is checked against all bitmap byte pairs and generated index and journal cases.

The proofs apply to the Dafny models. The Rust agreement tests exercise the selected calculations, and the image tests cover parsing, evidence validation, writes, and NTFS-3G journal replay.

`MetadataRepair.dfy` also proves repair-plan safety, allocation precision, provenance recording, and idempotent replay.
