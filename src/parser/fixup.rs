use super::error::*;

/// Apply the NTFS update sequence array (fixup) to an MFT record.
///
/// The update sequence array protects against partial sector writes.
/// The first word is the expected value (signature) that appears at the last
/// two bytes of each sector. The subsequent words are the original values
/// that should replace those sector-end bytes.
///
/// `buf` must be the mutable record bytes.
/// `usa_offset` is the offset to the update sequence array within the record.
/// `usa_size` is the number of entries in the USA (in 16-bit words), including
/// the signature word.
/// `sector_size` is typically 512 bytes.
pub fn apply_fixup_array(
    buf: &mut [u8],
    usa_offset: usize,
    usa_size: usize,
    sector_size: usize,
) -> Result<(), ParseError> {
    if usa_size < 2 {
        // Nothing to fix up (just the signature word, no sector entries).
        return Ok(());
    }

    // Read the expected signature (first word of the USA).
    let signature = read_u16_le(buf, usa_offset)?;

    // Each subsequent word corresponds to one sector.
    let num_sectors = usa_size - 1;
    for i in 0..num_sectors {
        let sector_end = (i + 1) * sector_size - 2;
        if sector_end + 2 > buf.len() {
            // Record is shorter than expected; stop here.
            break;
        }

        // Read the current value at the sector boundary.
        let found = u16::from_le_bytes([buf[sector_end], buf[sector_end + 1]]);

        if found != signature {
            return Err(ParseError::FixupMismatch {
                sector: i,
                expected: signature,
                found,
            });
        }

        // Read the original value from the USA.
        let original_offset = usa_offset + 2 + i * 2;
        let original = read_u16_le(buf, original_offset)?;

        // Restore the original bytes.
        let orig_bytes = original.to_le_bytes();
        buf[sector_end] = orig_bytes[0];
        buf[sector_end + 1] = orig_bytes[1];
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixup_basic() {
        // Simulate a 1024-byte record with 512-byte sectors.
        // USA at offset 0x30, size = 3 (1 signature + 2 sector entries).
        let mut buf = vec![0u8; 1024];

        let usa_offset = 0x30;
        let usa_size = 3;
        let sector_size = 512;

        // Set signature word.
        let sig: u16 = 0xABCD;
        buf[usa_offset] = sig.to_le_bytes()[0];
        buf[usa_offset + 1] = sig.to_le_bytes()[1];

        // Original values for sector 0 and sector 1.
        let orig0: u16 = 0x1234;
        let orig1: u16 = 0x5678;
        buf[usa_offset + 2] = orig0.to_le_bytes()[0];
        buf[usa_offset + 3] = orig0.to_le_bytes()[1];
        buf[usa_offset + 4] = orig1.to_le_bytes()[0];
        buf[usa_offset + 5] = orig1.to_le_bytes()[1];

        // Place the signature at sector boundaries (last 2 bytes of each 512-byte sector).
        buf[510] = sig.to_le_bytes()[0];
        buf[511] = sig.to_le_bytes()[1];
        buf[1022] = sig.to_le_bytes()[0];
        buf[1023] = sig.to_le_bytes()[1];

        apply_fixup_array(&mut buf, usa_offset, usa_size, sector_size).unwrap();

        // Verify originals restored.
        assert_eq!(buf[510], orig0.to_le_bytes()[0]);
        assert_eq!(buf[511], orig0.to_le_bytes()[1]);
        assert_eq!(buf[1022], orig1.to_le_bytes()[0]);
        assert_eq!(buf[1023], orig1.to_le_bytes()[1]);
    }
}
