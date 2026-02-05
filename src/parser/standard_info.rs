use super::error::*;

/// Parsed $STANDARD_INFORMATION attribute (0x10).
#[derive(Debug, Clone)]
pub struct StandardInfo {
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
    pub file_attributes: u32,
}

pub fn parse_standard_info(content: &[u8]) -> Result<StandardInfo, ParseError> {
    if content.len() < 0x30 {
        return Err(ParseError::BufferOverflow {
            offset: 0,
            needed: 0x30,
            available: content.len(),
        });
    }

    Ok(StandardInfo {
        created: read_u64_le(content, 0x00)?,
        modified: read_u64_le(content, 0x08)?,
        mft_modified: read_u64_le(content, 0x10)?,
        accessed: read_u64_le(content, 0x18)?,
        file_attributes: read_u32_le(content, 0x20)?,
    })
}
