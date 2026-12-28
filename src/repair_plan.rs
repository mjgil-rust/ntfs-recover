//! Shared repair edit representation.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SectorEdit {
    pub offset: u64,
    pub original: Vec<u8>,
    pub replacement: Vec<u8>,
    pub phase: String,
    pub description: String,
}

impl SectorEdit {
    pub(crate) fn new(
        offset: u64,
        original: Vec<u8>,
        replacement: Vec<u8>,
        phase: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            offset,
            original,
            replacement,
            phase: phase.into(),
            description: description.into(),
        }
    }
}

/// Split a logical byte rewrite across the physical ranges of a metadata stream/record.
pub(crate) fn split_ranges(
    ranges: &[(u64, usize)],
    original: &[u8],
    replacement: &[u8],
    phase: &str,
    description: &str,
) -> Vec<SectorEdit> {
    assert_eq!(
        original.len(),
        replacement.len(),
        "repair original and replacement lengths differ"
    );
    let mut cursor = 0usize;
    let mut edits = Vec::new();
    for &(offset, length) in ranges {
        let end = cursor + length;
        edits.push(SectorEdit::new(
            offset,
            original[cursor..end].to_vec(),
            replacement[cursor..end].to_vec(),
            phase,
            description,
        ));
        cursor = end;
    }
    assert_eq!(cursor, original.len(), "ranges do not cover repair bytes");
    edits
}
