use std::fmt;

/// Error type for NTFS parsing operations.
#[derive(Debug, Clone)]
pub enum ParseError {
    /// Tried to read beyond buffer bounds.
    BufferOverflow {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// Expected magic signature not found.
    InvalidSignature {
        offset: usize,
        expected: &'static str,
    },
    /// Fixup array validation failed at a sector boundary.
    FixupMismatch {
        sector: usize,
        expected: u16,
        found: u16,
    },
    /// An attribute has an invalid or zero length.
    InvalidAttributeLength {
        offset: usize,
        length: u32,
    },
    /// Data run encoding is invalid.
    InvalidDataRun {
        offset: usize,
        reason: String,
    },
    /// Generic parsing failure.
    Generic(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::BufferOverflow {
                offset,
                needed,
                available,
            } => write!(
                f,
                "buffer overflow at offset {:#x}: need {} bytes, only {} available",
                offset, needed, available
            ),
            ParseError::InvalidSignature { offset, expected } => {
                write!(
                    f,
                    "invalid signature at offset {:#x}: expected '{}'",
                    offset, expected
                )
            }
            ParseError::FixupMismatch {
                sector,
                expected,
                found,
            } => write!(
                f,
                "fixup mismatch at sector {}: expected {:#06x}, found {:#06x}",
                sector, expected, found
            ),
            ParseError::InvalidAttributeLength { offset, length } => write!(
                f,
                "invalid attribute length {} at offset {:#x}",
                length, offset
            ),
            ParseError::InvalidDataRun { offset, reason } => {
                write!(f, "invalid data run at offset {:#x}: {}", offset, reason)
            }
            ParseError::Generic(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for ParseError {}

// ── Little-endian read helpers ──────────────────────────────────────────────

#[inline]
pub fn read_u8(buf: &[u8], offset: usize) -> Result<u8, ParseError> {
    if offset >= buf.len() {
        return Err(ParseError::BufferOverflow {
            offset,
            needed: 1,
            available: buf.len(),
        });
    }
    Ok(buf[offset])
}

#[inline]
pub fn read_i8(buf: &[u8], offset: usize) -> Result<i8, ParseError> {
    Ok(read_u8(buf, offset)? as i8)
}

#[inline]
pub fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, ParseError> {
    if offset + 2 > buf.len() {
        return Err(ParseError::BufferOverflow {
            offset,
            needed: 2,
            available: buf.len(),
        });
    }
    Ok(u16::from_le_bytes([buf[offset], buf[offset + 1]]))
}

#[inline]
pub fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, ParseError> {
    if offset + 4 > buf.len() {
        return Err(ParseError::BufferOverflow {
            offset,
            needed: 4,
            available: buf.len(),
        });
    }
    Ok(u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]))
}

#[inline]
pub fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, ParseError> {
    if offset + 8 > buf.len() {
        return Err(ParseError::BufferOverflow {
            offset,
            needed: 8,
            available: buf.len(),
        });
    }
    Ok(u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ]))
}

#[inline]
pub fn read_i64_le(buf: &[u8], offset: usize) -> Result<i64, ParseError> {
    Ok(read_u64_le(buf, offset)? as i64)
}

/// Read `n` bytes as an unsigned integer (little-endian), up to 8 bytes.
pub fn read_uint_le(buf: &[u8], offset: usize, n: usize) -> Result<u64, ParseError> {
    if n == 0 || n > 8 {
        return Err(ParseError::Generic(format!(
            "read_uint_le: invalid byte count {}",
            n
        )));
    }
    if offset + n > buf.len() {
        return Err(ParseError::BufferOverflow {
            offset,
            needed: n,
            available: buf.len(),
        });
    }
    let mut val: u64 = 0;
    for i in 0..n {
        val |= (buf[offset + i] as u64) << (i * 8);
    }
    Ok(val)
}

/// Read `n` bytes as a signed integer (little-endian), up to 8 bytes.
/// Sign-extends from the highest bit of the last byte.
pub fn read_int_le(buf: &[u8], offset: usize, n: usize) -> Result<i64, ParseError> {
    let val = read_uint_le(buf, offset, n)?;
    // Sign-extend: if the top bit of the n-byte value is set, fill upper bits with 1s.
    let shift = 64 - (n * 8);
    Ok(((val as i64) << shift) >> shift)
}

/// Read a sub-slice, bounds-checked.
pub fn read_bytes<'a>(buf: &'a [u8], offset: usize, len: usize) -> Result<&'a [u8], ParseError> {
    if offset + len > buf.len() {
        return Err(ParseError::BufferOverflow {
            offset,
            needed: len,
            available: buf.len(),
        });
    }
    Ok(&buf[offset..offset + len])
}
