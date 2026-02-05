use super::error::*;
use serde::{Deserialize, Serialize};

/// A single decoded data run: an absolute cluster range on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataRun {
    /// Absolute cluster offset on the disk.
    pub cluster_offset: u64,
    /// Number of clusters in this run.
    pub cluster_count: u64,
    /// If true, this is a sparse run (no data on disk; all zeros).
    pub is_sparse: bool,
}

/// Decode the run-length encoded data runs from a non-resident attribute.
///
/// Each run starts with a header byte:
///   - Low nibble: number of bytes encoding the cluster *count* (length).
///   - High nibble: number of bytes encoding the cluster *offset* (signed, relative).
///
/// A header byte of 0x00 terminates the run list.
///
/// The offset for each run is relative to the previous run's absolute offset.
/// The first run's offset is absolute (or relative to 0).
pub fn decode_data_runs(buf: &[u8]) -> Result<Vec<DataRun>, ParseError> {
    let mut runs = Vec::new();
    let mut pos = 0;
    let mut prev_offset: i64 = 0;

    loop {
        if pos >= buf.len() {
            break;
        }

        let header = buf[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let length_bytes = (header & 0x0F) as usize;
        let offset_bytes = ((header >> 4) & 0x0F) as usize;

        if length_bytes == 0 || length_bytes > 8 {
            return Err(ParseError::InvalidDataRun {
                offset: pos - 1,
                reason: format!("invalid length byte count: {}", length_bytes),
            });
        }

        // Read cluster count (unsigned).
        let cluster_count = read_uint_le(buf, pos, length_bytes)?;
        pos += length_bytes;

        if cluster_count == 0 {
            // Zero-length run is unusual; skip.
            if offset_bytes > 0 {
                pos += offset_bytes;
            }
            continue;
        }

        if offset_bytes == 0 {
            // Sparse run: no offset, data is all zeros.
            runs.push(DataRun {
                cluster_offset: 0,
                cluster_count,
                is_sparse: true,
            });
        } else {
            if offset_bytes > 8 {
                return Err(ParseError::InvalidDataRun {
                    offset: pos,
                    reason: format!("invalid offset byte count: {}", offset_bytes),
                });
            }
            // Read cluster offset (signed, relative to previous).
            let rel_offset = read_int_le(buf, pos, offset_bytes)?;
            pos += offset_bytes;

            let abs_offset = prev_offset + rel_offset;
            prev_offset = abs_offset;

            if abs_offset < 0 {
                // Corruption: negative absolute offset. Return what we have
                // so far — partial results are better than nothing for
                // fragmented MFTs on corrupted drives.
                break;
            }

            runs.push(DataRun {
                cluster_offset: abs_offset as u64,
                cluster_count,
                is_sparse: false,
            });
        }
    }

    Ok(runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_run() {
        // Header 0x11: 1 byte length, 1 byte offset.
        // Length = 4, offset = 10.
        let data = [0x11, 0x04, 0x0A, 0x00];
        let runs = decode_data_runs(&data).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].cluster_count, 4);
        assert_eq!(runs[0].cluster_offset, 10);
        assert!(!runs[0].is_sparse);
    }

    #[test]
    fn test_multiple_runs() {
        // Run 1: header 0x21 → 1 byte length, 2 bytes offset.
        //   length = 5, offset = 0x0100 (256).
        // Run 2: header 0x11 → 1 byte length, 1 byte offset.
        //   length = 3, relative offset = 10 → absolute = 266.
        // Terminator: 0x00.
        let data = [0x21, 0x05, 0x00, 0x01, 0x11, 0x03, 0x0A, 0x00];
        let runs = decode_data_runs(&data).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].cluster_count, 5);
        assert_eq!(runs[0].cluster_offset, 256);
        assert_eq!(runs[1].cluster_count, 3);
        assert_eq!(runs[1].cluster_offset, 266);
    }

    #[test]
    fn test_sparse_run() {
        // Header 0x01: 1 byte length, 0 bytes offset → sparse.
        let data = [0x01, 0x08, 0x00];
        let runs = decode_data_runs(&data).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].cluster_count, 8);
        assert!(runs[0].is_sparse);
    }

    #[test]
    fn test_negative_relative_offset() {
        // Run 1: 0x11, length=4, offset=100.
        // Run 2: 0x11, length=2, offset=-10 (0xF6 signed) → abs=90.
        let data = [0x11, 0x04, 0x64, 0x11, 0x02, 0xF6u8, 0x00];
        let runs = decode_data_runs(&data).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].cluster_offset, 100);
        assert_eq!(runs[1].cluster_offset, 90);
    }
}
