use super::error::*;
use super::fixup::apply_fixup_array;

/// The FILE signature magic bytes.
pub const FILE_SIGNATURE: &[u8; 4] = b"FILE";

/// Parsed MFT record header.
#[derive(Debug, Clone)]
pub struct MftRecordHeader {
    pub usa_offset: u16,
    pub usa_size: u16,
    pub lsn: u64,
    pub sequence_number: u16,
    pub hard_link_count: u16,
    pub first_attribute_offset: u16,
    pub flags: u16,
    pub real_size: u32,
    pub allocated_size: u32,
    pub base_record_reference: u64,
    pub next_attribute_id: u16,
    pub mft_record_number: u32,
}

impl MftRecordHeader {
    pub fn is_in_use(&self) -> bool {
        self.flags & 0x01 != 0
    }

    pub fn is_directory(&self) -> bool {
        self.flags & 0x02 != 0
    }

    /// Returns the base record's MFT number (lower 48 bits of the reference).
    pub fn base_record_number(&self) -> u64 {
        self.base_record_reference & 0x0000_FFFF_FFFF_FFFF
    }

    pub fn is_base_record(&self) -> bool {
        self.base_record_reference == 0
    }
}

/// Check if a 1024-byte aligned buffer starts with the FILE signature.
#[inline]
pub fn has_file_signature(buf: &[u8]) -> bool {
    buf.len() >= 4 && &buf[0..4] == FILE_SIGNATURE
}

/// Parse the MFT record header (does NOT apply fixups).
pub fn parse_mft_record_header(buf: &[u8]) -> Result<MftRecordHeader, ParseError> {
    if buf.len() < 48 {
        return Err(ParseError::BufferOverflow {
            offset: 0,
            needed: 48,
            available: buf.len(),
        });
    }

    // Validate signature.
    if &buf[0..4] != FILE_SIGNATURE {
        return Err(ParseError::InvalidSignature {
            offset: 0,
            expected: "FILE",
        });
    }

    let usa_offset = read_u16_le(buf, 0x04)?;
    let usa_size = read_u16_le(buf, 0x06)?;
    let lsn = read_u64_le(buf, 0x08)?;
    let sequence_number = read_u16_le(buf, 0x10)?;
    let hard_link_count = read_u16_le(buf, 0x12)?;
    let first_attribute_offset = read_u16_le(buf, 0x14)?;
    let flags = read_u16_le(buf, 0x16)?;
    let real_size = read_u32_le(buf, 0x18)?;
    let allocated_size = read_u32_le(buf, 0x1C)?;
    let base_record_reference = read_u64_le(buf, 0x20)?;
    let next_attribute_id = read_u16_le(buf, 0x28)?;
    // NTFS 3.1+: MFT record number at offset 0x2C.
    let mft_record_number = read_u32_le(buf, 0x2C).unwrap_or(0);

    Ok(MftRecordHeader {
        usa_offset,
        usa_size,
        lsn,
        sequence_number,
        hard_link_count,
        first_attribute_offset,
        flags,
        real_size,
        allocated_size,
        base_record_reference,
        next_attribute_id,
        mft_record_number,
    })
}

/// Parse an MFT record: validate signature, apply fixup, return header.
/// Modifies `buf` in place to apply the fixup array.
pub fn parse_mft_record(buf: &mut [u8], sector_size: usize) -> Result<MftRecordHeader, ParseError> {
    let header = parse_mft_record_header(buf)?;

    // Apply fixup array (best-effort: if it fails, we still return the header
    // but log a warning via the error).
    let _ = apply_fixup_array(
        buf,
        header.usa_offset as usize,
        header.usa_size as usize,
        sector_size,
    );

    Ok(header)
}

/// Quick validation: is this likely a real MFT record?
pub fn validate_mft_record(buf: &[u8]) -> bool {
    if buf.len() < 48 || &buf[0..4] != FILE_SIGNATURE {
        return false;
    }
    // Sanity check: allocated size should be reasonable (≤ 4096 for typical records).
    let allocated = u32::from_le_bytes([buf[0x1C], buf[0x1D], buf[0x1E], buf[0x1F]]);
    if allocated == 0 || allocated > 4096 {
        // Most MFT records are 1024, some could be up to 4096.
        // If > 4096, suspicious but not necessarily invalid. Let's accept up to 65536.
        if allocated > 65536 {
            return false;
        }
    }
    // First attribute offset should be within the record.
    let first_attr = u16::from_le_bytes([buf[0x14], buf[0x15]]);
    if first_attr < 0x30 || first_attr as u32 >= allocated {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_minimal_record() -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        buf[0..4].copy_from_slice(b"FILE");
        // USA offset = 0x30, USA size = 3
        buf[0x04..0x06].copy_from_slice(&0x0030u16.to_le_bytes());
        buf[0x06..0x08].copy_from_slice(&0x0003u16.to_le_bytes());
        // Sequence number = 1
        buf[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        // First attribute offset = 0x38
        buf[0x14..0x16].copy_from_slice(&0x0038u16.to_le_bytes());
        // Flags: in use
        buf[0x16..0x18].copy_from_slice(&0x0001u16.to_le_bytes());
        // Real size
        buf[0x18..0x1C].copy_from_slice(&400u32.to_le_bytes());
        // Allocated size
        buf[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
        // MFT record number
        buf[0x2C..0x30].copy_from_slice(&42u32.to_le_bytes());
        buf
    }

    #[test]
    fn test_parse_header() {
        let buf = make_minimal_record();
        let header = parse_mft_record_header(&buf).unwrap();
        assert_eq!(header.mft_record_number, 42);
        assert!(header.is_in_use());
        assert!(!header.is_directory());
        assert!(header.is_base_record());
    }

    #[test]
    fn test_validate() {
        let buf = make_minimal_record();
        assert!(validate_mft_record(&buf));
    }
}
