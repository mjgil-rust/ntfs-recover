#!/bin/sh
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ntfs-dafny.XXXXXXXX")
trap 'rm -r -- "$work"' 0
trap 'exit 1' HUP INT TERM

cp "$repo/verify/MftLayout.dfy" "$work/"
if ! "${DAFNY:-dafny}" run --target:py "$work/MftLayout.dfy" > "$work/cases.log" 2>&1; then
    cat "$work/cases.log" >&2
    exit 1
fi
sed -n '/^Dafny program verifier finished/p' "$work/cases.log"

cd "$repo"
NTFS_DAFNY_CASES="$work/cases.log" cargo test --release --locked --bin rust-ntfs-recover \
    dafny_runlist_agrees_with_rust -- --ignored --nocapture
