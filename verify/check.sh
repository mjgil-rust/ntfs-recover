#!/bin/sh
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ntfs-dafny.XXXXXXXX")
trap 'rm -r -- "$work"' 0
trap 'exit 1' HUP INT TERM

for model in MftLayout MetadataRepair; do
    cp "$repo/verify/$model.dfy" "$work/"
    if ! "${DAFNY:-dafny}" run --target:py "$work/$model.dfy" > "$work/$model.log" 2>&1; then
        tail -n 50 "$work/$model.log" >&2
        exit 1
    fi
    sed -n '/^Dafny program verifier finished/p' "$work/$model.log"
done

cd "$repo"
NTFS_DAFNY_CASES="$work/MftLayout.log" cargo test --release --locked --bin rust-ntfs-recover \
    dafny_runlist_agrees_with_rust -- --ignored --nocapture
NTFS_DAFNY_REPAIR_CASES="$work/MetadataRepair.log" cargo test --release --locked --bin rust-ntfs-recover \
    dafny_metadata_repair_agrees_with_rust -- --ignored --nocapture
