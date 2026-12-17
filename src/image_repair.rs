//! Stage repairs on regular files and publish only verified images.
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{ensure, Context, Result};

use crate::check_volume::open_source;
use crate::directory_index::TemporaryImage;

pub(crate) fn stage(source: &Path, output: &Path) -> Result<(TemporaryImage, File)> {
    let mut source = open_source(source)?;
    let before = source.metadata()?;
    ensure!(
        before.is_file(),
        "a repair output requires a regular source image"
    );
    ensure!(!output.try_exists()?, "output image already exists");
    source
        .try_lock_shared()
        .context("lock the source image while copying")?;

    let (temporary, mut copy) = TemporaryImage::create(output)?;
    let copied = io::copy(&mut source, &mut copy)?;
    let after = source.metadata()?;
    ensure!(
        copied == before.len()
            && after.len() == before.len()
            && before.modified()? == after.modified()?,
        "source image changed while copying"
    );
    Ok((temporary, copy))
}

pub(crate) fn write_ranges(file: &mut File, ranges: &[(u64, usize)], bytes: &[u8]) -> Result<()> {
    let mut remaining = bytes;
    for &(offset, length) in ranges {
        let (chunk, rest) = remaining
            .split_at_checked(length)
            .context("repair range exceeds data")?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(chunk)?;
        remaining = rest;
    }
    ensure!(remaining.is_empty(), "repair ranges do not cover all data");
    Ok(())
}

pub(crate) fn publish(temporary: &TemporaryImage, output: &Path) -> Result<()> {
    fs::hard_link(&temporary.0, output).context("publish verified repaired image")
}

#[cfg(test)]
mod tests {
    use crate::allocation_repair::allocate_byte;
    use crate::directory_index::leaf_ranges;
    use crate::fsck_log::LogState;
    use crate::journal_repair::{replay_action, Action};

    fn number(fields: &mut std::str::SplitWhitespace<'_>) -> usize {
        fields.next().unwrap().parse().unwrap()
    }

    #[test]
    #[ignore = "run verify/check.sh to generate cases with Dafny and Python"]
    fn dafny_metadata_repair_agrees_with_rust() {
        let path = std::env::var_os("NTFS_DAFNY_REPAIR_CASES").expect("run verify/check.sh");
        let cases = std::fs::read_to_string(path).unwrap();
        let mut count = [0; 3];
        for case in cases.lines().filter(|line| line.starts_with("REPAIR-")) {
            let mut fields = case.split_whitespace();
            match fields.next().unwrap() {
                "REPAIR-BITMAP" => {
                    let old = u8::try_from(number(&mut fields)).unwrap();
                    let claimed = u8::try_from(number(&mut fields)).unwrap();
                    let expected = u8::try_from(number(&mut fields)).unwrap();
                    let added = u32::try_from(number(&mut fields)).unwrap();
                    assert_eq!(allocate_byte(old, claimed), (expected, added), "{case}");
                    count[0] += 1;
                }
                "REPAIR-LEAVES" => {
                    let key_count = number(&mut fields);
                    let separators: Vec<_> = (0..number(&mut fields))
                        .map(|_| number(&mut fields))
                        .collect();
                    let actual = leaf_ranges(key_count, &separators);
                    match fields.next() {
                        Some("rejected") => assert!(actual.is_none(), "{case}"),
                        Some("accepted") => {
                            let expected: Vec<_> = (0..=separators.len())
                                .map(|_| {
                                    let start = number(&mut fields);
                                    start..number(&mut fields)
                                })
                                .collect();
                            assert_eq!(actual, Some(expected), "{case}");
                        }
                        _ => panic!("invalid leaf case {case}"),
                    }
                    count[1] += 1;
                }
                "REPAIR-JOURNAL" => {
                    let state = [
                        LogState::Empty,
                        LogState::Clean,
                        LogState::MayNeedReplay,
                        LogState::Indeterminate,
                    ][number(&mut fields)];
                    let flags = u16::try_from(number(&mut fields)).unwrap();
                    let expected = [
                        Action::Skip,
                        Action::Replay,
                        Action::Unverified,
                        Action::Unsupported,
                    ][number(&mut fields)];
                    assert_eq!(replay_action(state, flags), expected, "{case}");
                    count[2] += 1;
                }
                _ => panic!("unexpected case {case}"),
            }
            assert!(fields.next().is_none(), "trailing fields in {case}");
        }
        assert_eq!(count, [65536, 1295, 20]);
        println!(
            "Compared {} bitmap bytes, {} index layouts and {} journal decisions",
            count[0], count[1], count[2]
        );
    }
}
