# MFT runlist verification

Run the proof and the Rust agreement test with [Dafny 4.11.0](https://github.com/dafny-lang/dafny/releases/tag/v4.11.0), Python 3, and Cargo installed.

```sh
DAFNY=/path/to/dafny ./verify/check.sh
```

Omit `DAFNY` when `dafny` is on `PATH`. The script verifies `MftLayout.dfy`, runs the verified model through Dafny’s Python backend, and passes the generated cases to the Rust test. The test compares acceptance and exact run boundaries, then checks the accepted runs through the Rust runlist encoder and strict decoder. Generated files are temporary. The normal Cargo build and test suite require neither Dafny nor Python.

The proof covers the layout stage of MFT reconstruction. The model accepts exactly the complete, ordered virtual cluster mappings that match the boot sector’s MFT start and use distinct, nonzero physical clusters inside the volume. It bounds the volume to the signed range used by NTFS runlist encoding. On acceptance, each run has a positive length and stays inside the volume, neighboring runs are fully coalesced, and expanding the runs reproduces the original physical cluster sequence.

The proof applies to the Dafny model. The Rust checker and its byte encoding are checked against generated cases. Validation of scan evidence, parsing of disk structures, and writing repaired images are outside the model.
