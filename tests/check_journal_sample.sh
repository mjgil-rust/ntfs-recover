#!/bin/sh
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ntfs-journal-sample.XXXXXXXX")
trap 'rm -r -- "$work"' 0
trap 'exit 1' HUP INT TERM

# MIT-licensed sample from Joakim Schicht's LogFileParser release. Use the
# verbatim archive mirrored by ntfs-forensic at a fixed commit.
curl --fail --silent --show-error --location --retry 2 --connect-timeout 15 --max-time 60 \
    'https://raw.githubusercontent.com/SecurityRonin/ntfs-forensic/d1e95bce2404bb685b7f2aee26052d94174c7017/tests/data/SampleTinyNtfsVolume.zip' \
    --output "$work/sample.zip"
printf 'b39098444d6114610f414d6a5318c850bb30b98d56de2673f427377352cd1ac7  %s\n' "$work/sample.zip" \
    | sha256sum -c -
unzip -p "$work/sample.zip" SampleTinyNtfsVolume/partition.dd > "$work/partition.img"

cd "$repo"
NTFS_JOURNAL_SAMPLE="$work/partition.img" cargo test --release --locked --test fsck \
    compares_real_journal_checkpoints_with_ntfsrecover -- --ignored
