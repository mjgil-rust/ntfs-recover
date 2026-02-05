use super::error::*;

// ── Attribute type constants ────────────────────────────────────────────────

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_DATA: u32 = 0x80;

/// End-of-attributes marker.
pub const ATTR_END: u32 = 0xFFFF_FFFF;

// ── Attribute header ────────────────────────────────────────────────────────

/// Common attribute header (present on all attributes).
#[derive(Debug, Clone)]
pub struct AttributeHeader {
    /// Offset within the MFT record where this attribute starts.
    pub record_offset: usize,
    /// Attribute type (e.g., 0x30 for $FILE_NAME).
    pub attr_type: u32,
    /// Total length of the attribute (including header).
    pub length: u32,
    /// Non-resident flag: 0 = resident, 1 = non-resident.
    pub non_resident: bool,
    /// Name length in UTF-16 characters (0 for unnamed attributes).
    pub name_length: u8,
    /// Offset to attribute name from start of attribute.
    pub name_offset: u16,
    /// Attribute flags (compressed, encrypted, sparse).
    pub flags: u16,
    /// Attribute ID.
    pub attribute_id: u16,
}

/// Resident attribute content descriptor.
#[derive(Debug, Clone)]
pub struct ResidentData {
    pub content_length: u32,
    pub content_offset: u16,
}

/// Non-resident attribute content descriptor.
#[derive(Debug, Clone)]
pub struct NonResidentData {
    pub start_vcn: u64,
    pub end_vcn: u64,
    pub data_runs_offset: u16,
    pub compression_unit: u16,
    pub allocated_size: u64,
    pub real_size: u64,
    pub initialized_size: u64,
}

/// A parsed attribute — either resident or non-resident.
#[derive(Debug, Clone)]
pub struct Attribute {
    pub header: AttributeHeader,
    pub resident: Option<ResidentData>,
    pub non_resident: Option<NonResidentData>,
}

impl Attribute {
    /// Get the raw content bytes for a resident attribute.
    pub fn resident_content<'a>(&self, record_buf: &'a [u8]) -> Option<&'a [u8]> {
        let res = self.resident.as_ref()?;
        let start = self.header.record_offset + res.content_offset as usize;
        let end = start + res.content_length as usize;
        if end <= record_buf.len() {
            Some(&record_buf[start..end])
        } else {
            None
        }
    }

    /// Get the raw data run bytes for a non-resident attribute.
    pub fn data_run_bytes<'a>(&self, record_buf: &'a [u8]) -> Option<&'a [u8]> {
        let nr = self.non_resident.as_ref()?;
        let start = self.header.record_offset + nr.data_runs_offset as usize;
        let end = self.header.record_offset + self.header.length as usize;
        if start < end && end <= record_buf.len() {
            Some(&record_buf[start..end])
        } else {
            None
        }
    }
}

/// Parse a single attribute header at the given offset within the record.
pub fn parse_attribute(buf: &[u8], offset: usize) -> Result<Attribute, ParseError> {
    let attr_type = read_u32_le(buf, offset)?;
    if attr_type == ATTR_END {
        return Err(ParseError::Generic("end of attributes".into()));
    }

    let length = read_u32_le(buf, offset + 0x04)?;
    if length < 16 || length > 0x10000 {
        return Err(ParseError::InvalidAttributeLength { offset, length });
    }

    let non_resident = read_u8(buf, offset + 0x08)? != 0;
    let name_length = read_u8(buf, offset + 0x09)?;
    let name_offset = read_u16_le(buf, offset + 0x0A)?;
    let flags = read_u16_le(buf, offset + 0x0C)?;
    let attribute_id = read_u16_le(buf, offset + 0x0E)?;

    let header = AttributeHeader {
        record_offset: offset,
        attr_type,
        length,
        non_resident,
        name_length,
        name_offset,
        flags,
        attribute_id,
    };

    let (resident, non_resident_data) = if non_resident {
        let nr = parse_non_resident_header(buf, offset)?;
        (None, Some(nr))
    } else {
        let res = parse_resident_header(buf, offset)?;
        (Some(res), None)
    };

    Ok(Attribute {
        header,
        resident,
        non_resident: non_resident_data,
    })
}

fn parse_resident_header(buf: &[u8], offset: usize) -> Result<ResidentData, ParseError> {
    let content_length = read_u32_le(buf, offset + 0x10)?;
    let content_offset = read_u16_le(buf, offset + 0x14)?;
    Ok(ResidentData {
        content_length,
        content_offset,
    })
}

fn parse_non_resident_header(buf: &[u8], offset: usize) -> Result<NonResidentData, ParseError> {
    let start_vcn = read_u64_le(buf, offset + 0x10)?;
    let end_vcn = read_u64_le(buf, offset + 0x18)?;
    let data_runs_offset = read_u16_le(buf, offset + 0x20)?;
    let compression_unit = read_u16_le(buf, offset + 0x22)?;
    let allocated_size = read_u64_le(buf, offset + 0x28)?;
    let real_size = read_u64_le(buf, offset + 0x30)?;
    let initialized_size = read_u64_le(buf, offset + 0x38)?;

    Ok(NonResidentData {
        start_vcn,
        end_vcn,
        data_runs_offset,
        compression_unit,
        allocated_size,
        real_size,
        initialized_size,
    })
}

/// Iterate over all attributes in an MFT record.
/// Returns attributes best-effort: stops on invalid attribute but returns
/// whatever was parsed so far.
pub fn iterate_attributes(buf: &[u8], first_attr_offset: u16) -> Vec<Attribute> {
    let mut attrs = Vec::new();
    let mut offset = first_attr_offset as usize;

    loop {
        if offset + 4 > buf.len() {
            break;
        }

        // Check for end marker.
        let attr_type = u32::from_le_bytes([
            buf[offset],
            buf.get(offset + 1).copied().unwrap_or(0),
            buf.get(offset + 2).copied().unwrap_or(0),
            buf.get(offset + 3).copied().unwrap_or(0),
        ]);
        if attr_type == ATTR_END {
            break;
        }

        match parse_attribute(buf, offset) {
            Ok(attr) => {
                let len = attr.header.length as usize;
                attrs.push(attr);
                if len == 0 {
                    break;
                }
                offset += len;
            }
            Err(_) => {
                // Can't parse this attribute; stop iteration.
                break;
            }
        }
    }

    attrs
}
