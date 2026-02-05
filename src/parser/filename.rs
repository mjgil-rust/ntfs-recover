use super::error::*;

/// NTFS filename namespace values.
pub const NS_POSIX: u8 = 0;
pub const NS_WIN32: u8 = 1;
pub const NS_DOS: u8 = 2;
pub const NS_WIN32_DOS: u8 = 3;

/// Parsed $FILE_NAME attribute (0x30).
#[derive(Debug, Clone)]
pub struct FileNameAttr {
    /// Parent directory MFT reference (lower 48 bits = record number).
    pub parent_reference: u64,
    /// Parent MFT record number (lower 48 bits of parent_reference).
    pub parent_record_number: u64,
    /// Parent sequence number (upper 16 bits).
    pub parent_sequence: u16,
    /// File creation time (NTFS timestamp: 100ns intervals since 1601-01-01).
    pub created: u64,
    /// File modification time.
    pub modified: u64,
    /// MFT modification time.
    pub mft_modified: u64,
    /// File access time.
    pub accessed: u64,
    /// Allocated size (from $FILE_NAME, may differ from $DATA).
    pub allocated_size: u64,
    /// Real (logical) size.
    pub real_size: u64,
    /// Flags.
    pub flags: u32,
    /// Filename length in characters.
    pub filename_length: u8,
    /// Filename namespace.
    pub namespace: u8,
    /// The decoded filename (UTF-16LE → String).
    pub filename: String,
}

impl FileNameAttr {
    /// Returns true if this is a Win32 or Win32+DOS name (preferred for display).
    pub fn is_win32_name(&self) -> bool {
        self.namespace == NS_WIN32 || self.namespace == NS_WIN32_DOS
    }

    /// Returns true if this is a DOS (8.3) name only.
    pub fn is_dos_only(&self) -> bool {
        self.namespace == NS_DOS
    }
}

/// Parse a $FILE_NAME attribute from its content bytes.
pub fn parse_filename_attr(content: &[u8]) -> Result<FileNameAttr, ParseError> {
    if content.len() < 0x42 {
        return Err(ParseError::BufferOverflow {
            offset: 0,
            needed: 0x42,
            available: content.len(),
        });
    }

    let parent_reference = read_u64_le(content, 0x00)?;
    let parent_record_number = parent_reference & 0x0000_FFFF_FFFF_FFFF;
    let parent_sequence = ((parent_reference >> 48) & 0xFFFF) as u16;

    let created = read_u64_le(content, 0x08)?;
    let modified = read_u64_le(content, 0x10)?;
    let mft_modified = read_u64_le(content, 0x18)?;
    let accessed = read_u64_le(content, 0x20)?;
    let allocated_size = read_u64_le(content, 0x28)?;
    let real_size = read_u64_le(content, 0x30)?;
    let flags = read_u32_le(content, 0x38)?;
    // 0x3C is reparse/EA — skip.
    let filename_length = read_u8(content, 0x40)?;
    let namespace = read_u8(content, 0x41)?;

    // Filename: UTF-16LE characters starting at offset 0x42.
    let name_bytes_needed = filename_length as usize * 2;
    if 0x42 + name_bytes_needed > content.len() {
        return Err(ParseError::BufferOverflow {
            offset: 0x42,
            needed: name_bytes_needed,
            available: content.len() - 0x42,
        });
    }

    let name_slice = &content[0x42..0x42 + name_bytes_needed];
    let utf16: Vec<u16> = name_slice
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let filename = String::from_utf16_lossy(&utf16);

    Ok(FileNameAttr {
        parent_reference,
        parent_record_number,
        parent_sequence,
        created,
        modified,
        mft_modified,
        accessed,
        allocated_size,
        real_size,
        flags,
        filename_length,
        namespace,
        filename,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_filename() {
        let mut content = vec![0u8; 0x42 + 20];
        // Parent ref: record 5, seq 1.
        let parent: u64 = 5 | (1u64 << 48);
        content[0x00..0x08].copy_from_slice(&parent.to_le_bytes());
        // Timestamps (just zeros for test).
        // Filename length = 10 chars.
        content[0x40] = 10;
        // Namespace = Win32+DOS.
        content[0x41] = NS_WIN32_DOS;
        // Filename: "hello.txt\0" in UTF-16LE.
        let name = "hello.txt\0";
        for (i, c) in name.encode_utf16().enumerate() {
            let bytes = c.to_le_bytes();
            content[0x42 + i * 2] = bytes[0];
            content[0x42 + i * 2 + 1] = bytes[1];
        }

        let attr = parse_filename_attr(&content).unwrap();
        assert_eq!(attr.parent_record_number, 5);
        assert_eq!(attr.parent_sequence, 1);
        assert!(attr.is_win32_name());
        assert_eq!(attr.filename, "hello.txt\0");
    }
}
