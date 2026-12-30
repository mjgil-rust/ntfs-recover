use super::error::*;

/// An entry in the $ATTRIBUTE_LIST attribute (0x20).
///
/// This attribute links to extension MFT records that hold additional
/// attributes for a file whose metadata doesn't fit in a single record.
#[derive(Debug, Clone)]
pub struct AttrListEntry {
    /// Attribute type in the extension record.
    pub attr_type: u32,
    /// Length of this entry.
    pub entry_length: u16,
    /// Name length (UTF-16 characters).
    pub name_length: u8,
    /// Name offset.
    pub name_offset: u8,
    /// Starting VCN (for non-resident attributes spanning multiple records).
    pub start_vcn: u64,
    /// MFT reference to the record containing this attribute.
    pub mft_reference: u64,
    /// MFT record number (lower 48 bits of mft_reference).
    pub mft_record_number: u64,
    /// Attribute ID in the target record.
    pub attribute_id: u16,
}

/// Parse a $ATTRIBUTE_LIST attribute from its content bytes.
///
/// The content may be resident (inline in the record) or already read from
/// non-resident data runs. This function parses the list of entries.
pub fn parse_attribute_list(content: &[u8]) -> Result<Vec<AttrListEntry>, ParseError> {
    parse_list(content, false)
}

/// Require a complete attribute list before using it to locate volume metadata.
pub fn parse_attribute_list_strict(content: &[u8]) -> Result<Vec<AttrListEntry>, ParseError> {
    parse_list(content, true)
}

fn parse_list(content: &[u8], strict: bool) -> Result<Vec<AttrListEntry>, ParseError> {
    let mut entries = Vec::new();
    let mut pos = 0;

    while pos + 26 <= content.len() {
        let attr_type = read_u32_le(content, pos)?;
        if attr_type == 0xFFFF_FFFF || attr_type == 0 {
            if attr_type == 0xFFFF_FFFF {
                pos += 4;
            }
            break;
        }

        let entry_length = read_u16_le(content, pos + 4)?;
        if entry_length < 26 || pos + entry_length as usize > content.len() {
            if strict {
                return Err(ParseError::Generic(format!(
                    "invalid attribute list entry length at {pos:#x}"
                )));
            }
            break;
        }
        if strict && !entry_length.is_multiple_of(8) {
            return Err(ParseError::Generic(format!(
                "unaligned attribute list entry length at {pos:#x}"
            )));
        }

        let name_length = read_u8(content, pos + 6)?;
        let name_offset = read_u8(content, pos + 7)?;
        if strict
            && (u16::from(name_offset) > entry_length
                || (name_length != 0
                    && (name_offset < 26
                        || u16::from(name_offset) + 2 * u16::from(name_length) > entry_length)))
        {
            return Err(ParseError::Generic(format!(
                "invalid attribute list name at {pos:#x}"
            )));
        }
        let start_vcn = read_u64_le(content, pos + 8)?;
        let mft_reference = read_u64_le(content, pos + 16)?;
        let mft_record_number = mft_reference & 0x0000_FFFF_FFFF_FFFF;
        let attribute_id = read_u16_le(content, pos + 24)?;

        entries.push(AttrListEntry {
            attr_type,
            entry_length,
            name_length,
            name_offset,
            start_vcn,
            mft_reference,
            mft_record_number,
            attribute_id,
        });

        pos += entry_length as usize;
    }

    if strict && content[pos..].iter().any(|byte| *byte != 0) {
        return Err(ParseError::Generic(format!(
            "trailing data in attribute list at {pos:#x}"
        )));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_bytes(length: u16, name_offset: u8, name_length: u8) -> Vec<u8> {
        let mut entry = vec![0u8; usize::from(length).max(26)];
        entry[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        entry[4..6].copy_from_slice(&length.to_le_bytes());
        entry[6] = name_length;
        entry[7] = name_offset;
        entry[16..24].copy_from_slice(&1u64.to_le_bytes());
        entry.truncate(usize::from(length));
        entry
    }

    #[test]
    fn strict_attribute_lists_require_aligned_entries_and_bounded_names() {
        assert!(parse_attribute_list_strict(&entry_bytes(32, 26, 0)).is_ok());
        let unpadded = entry_bytes(27, 26, 0);
        assert!(parse_attribute_list_strict(&unpadded).is_err());
        assert!(parse_attribute_list(&unpadded).is_ok());

        for offset in [33u8, 40] {
            let out_of_bounds = entry_bytes(32, offset, 0);
            assert!(
                parse_attribute_list_strict(&out_of_bounds).is_err(),
                "name_offset {offset}"
            );
            assert!(parse_attribute_list(&out_of_bounds).is_ok());
        }
    }
}
