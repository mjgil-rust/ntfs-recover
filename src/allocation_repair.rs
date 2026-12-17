//! Mark clusters allocated when a complete, consistent scan proves ownership.
use std::fs::File;
use std::ops::Range;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use crate::check_volume::{protect_record, Stream, Volume};
use crate::fsck;
use crate::image_repair;
use crate::parser::attributes::ATTR_DATA;

const BITMAP_RECORD: u64 = 6;

pub(crate) fn repair(source: &Path, output: Option<&Path>) -> Result<()> {
    let report = fsck::check(source)?;
    report.require_bitmap_repair_evidence()?;
    if !report.has_missing_allocations() {
        println!("All verified cluster claims are allocated.");
        return Ok(());
    }
    let Some(output) = output else {
        println!("Verified missing allocations. Use --output to repair an image copy.");
        return Ok(());
    };

    let (temporary, mut copy) = image_repair::stage(source, output)?;
    let mut volume = Volume::open(copy.try_clone()?, false)?;
    let (before, claims) = fsck::inspect(&mut volume)?;
    before.require_bitmap_repair_evidence()?;
    ensure!(
        before.has_missing_allocations(),
        "allocation findings changed while staging the image"
    );
    let changed = repair_bitmap(&mut volume, &mut copy, &claims)?;
    copy.sync_all()?;
    let (after, verified_claims) = fsck::inspect(&mut Volume::open(copy, false)?)?;
    after.require_bitmap_repair_evidence()?;
    ensure!(
        changed > 0 && !after.has_missing_allocations() && verified_claims == claims,
        "allocation repair did not preserve all cluster claims"
    );
    image_repair::publish(&temporary, output)?;
    println!(
        "Marked {changed} verified clusters allocated in {}",
        output.display()
    );
    Ok(())
}

fn repair_bitmap(volume: &mut Volume, copy: &mut File, claims: &[Range<u64>]) -> Result<u64> {
    let mut record = volume.record(BITMAP_RECORD)?;
    let attr = record
        .named(ATTR_DATA, "")?
        .context("$Bitmap DATA missing")?;
    let length =
        (volume.boot.total_sectors / u64::from(volume.boot.sectors_per_cluster)).div_ceil(8);
    let mut remaining = claims;
    let mut expected = Vec::new();
    if attr.header.non_resident {
        let stream = Stream::single(&record, attr, &volume.boot)?;
        ensure!(
            stream.len() >= length,
            "$Bitmap is too short for the volume"
        );
        let mut bytes = vec![0; length.min(1024 * 1024) as usize];
        let mut changed = 0;
        for offset in (0..length).step_by(bytes.len()) {
            let size = (length - offset).min(bytes.len() as u64) as usize;
            let bytes = &mut bytes[..size];
            volume.read_stream(&stream, offset, bytes)?;
            let count = add_claims(bytes, offset, &mut remaining, &mut expected);
            if count != 0 {
                let ranges = volume.stream_ranges(&stream, offset, size)?;
                image_repair::write_ranges(copy, &ranges, bytes)?;
                changed += count;
            }
        }
        Ok(changed)
    } else {
        let resident = attr
            .resident
            .as_ref()
            .context("expected resident $Bitmap")?;
        ensure!(
            u64::from(resident.content_length) >= length,
            "$Bitmap is too short for the volume"
        );
        let start = attr.header.record_offset + usize::from(resident.content_offset);
        let bytes = &mut record.bytes[start..start + length as usize];
        let changed = add_claims(bytes, 0, &mut remaining, &mut expected);
        protect_record(&mut record.bytes)?;
        image_repair::write_ranges(copy, &volume.record_ranges(BITMAP_RECORD)?, &record.bytes)?;
        Ok(changed)
    }
}

fn add_claims(
    bytes: &mut [u8],
    offset: u64,
    claims: &mut &[Range<u64>],
    expected: &mut Vec<u8>,
) -> u64 {
    let start = offset * 8;
    let end = start + bytes.len() as u64 * 8;
    expected.clear();
    expected.resize(bytes.len(), 0);
    while let Some(claim) = claims.first().filter(|claim| claim.start < end) {
        fsck::set_bits(
            expected,
            (claim.start.max(start) - start) as usize,
            (claim.end.min(end) - start) as usize,
        );
        if claim.end > end {
            break;
        }
        *claims = &claims[1..];
    }
    bytes
        .iter_mut()
        .zip(expected.iter())
        .map(|(old, &claimed)| {
            let (new, added) = allocate_byte(*old, claimed);
            *old = new;
            u64::from(added)
        })
        .sum()
}

pub(crate) fn allocate_byte(old: u8, claimed: u8) -> (u8, u32) {
    (old | claimed, (claimed & !old).count_ones())
}
