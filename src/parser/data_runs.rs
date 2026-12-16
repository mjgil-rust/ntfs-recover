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
    decode_runs(buf, false)
}

/// Require a complete run list before using it as an on-disk metadata map.
pub fn decode_data_runs_strict(buf: &[u8]) -> Result<Vec<DataRun>, ParseError> {
    decode_runs(buf, true)
}

fn decode_runs(buf: &[u8], strict: bool) -> Result<Vec<DataRun>, ParseError> {
    let mut runs = Vec::new();
    let mut pos = 0;
    let mut prev_offset: i64 = 0;

    loop {
        if pos >= buf.len() {
            if strict {
                return Err(ParseError::Generic("run list has no terminator".into()));
            }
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
            if strict {
                return Err(ParseError::Generic("zero-length data run".into()));
            }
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

            let abs_offset = prev_offset
                .checked_add(rel_offset)
                .ok_or_else(|| ParseError::Generic("data run offset overflow".into()))?;
            prev_offset = abs_offset;

            if abs_offset < 0 {
                if strict {
                    return Err(ParseError::Generic("negative data run offset".into()));
                }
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

/// Encode data runs into NTFS run-length encoding format.
///
/// This is the inverse of `decode_data_runs`. Each run is encoded as:
///   - Header byte: high nibble = bytes for offset (signed, relative), low nibble = bytes for length
///   - Length bytes (little-endian, unsigned)
///   - Offset bytes (little-endian, signed, relative to previous run's absolute offset)
///   - Terminated by 0x00
pub fn encode_data_runs(runs: &[DataRun]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut prev_offset: i64 = 0;

    for run in runs {
        if run.is_sparse {
            // Sparse run: length only, no offset bytes (high nibble = 0).
            let len_bytes = min_bytes_unsigned(run.cluster_count);
            buf.push(len_bytes as u8);
            push_uint_le(&mut buf, run.cluster_count, len_bytes);
        } else {
            let rel_offset = run.cluster_offset as i64 - prev_offset;
            prev_offset = run.cluster_offset as i64;

            let len_bytes = min_bytes_unsigned(run.cluster_count);
            let off_bytes = min_bytes_signed(rel_offset);

            buf.push(((off_bytes as u8) << 4) | (len_bytes as u8));
            push_uint_le(&mut buf, run.cluster_count, len_bytes);
            push_int_le(&mut buf, rel_offset, off_bytes);
        }
    }

    buf.push(0x00); // terminator
    buf
}

/// Minimum bytes needed to represent an unsigned value in NTFS data run encoding.
///
/// NTFS decoders (including ntfs-3g) sign-extend from the MSB when decoding
/// run lengths. So we must ensure the high bit of the most-significant byte
/// is 0 (positive). This means we need space for one extra "sign bit".
fn min_bytes_unsigned(value: u64) -> usize {
    if value == 0 {
        return 1;
    }
    let bits = 64 - value.leading_zeros() as usize;
    // +1 for the sign bit that must be 0.
    (bits + 1 + 7) / 8
}

/// Minimum bytes needed to represent a signed value.
fn min_bytes_signed(value: i64) -> usize {
    if value == 0 {
        return 1;
    }
    if value > 0 {
        let bits = 64 - value.leading_zeros() as usize;
        // Need one extra bit for the sign bit to be 0.
        (bits + 1 + 7) / 8
    } else {
        // For negative: count leading ones, the rest are significant.
        let bits = 64 - value.leading_ones() as usize;
        (bits + 1 + 7) / 8
    }
}

/// Push an unsigned integer as `n` little-endian bytes.
fn push_uint_le(buf: &mut Vec<u8>, value: u64, n: usize) {
    for i in 0..n {
        buf.push((value >> (i * 8)) as u8);
    }
}

/// Push a signed integer as `n` little-endian bytes.
fn push_int_le(buf: &mut Vec<u8>, value: i64, n: usize) {
    let raw = value as u64;
    for i in 0..n {
        buf.push((raw >> (i * 8)) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_metadata_runs_reject_partial_or_invalid_mappings() {
        for invalid in [
            &[0x11, 4, 8][..], // Missing terminator.
            &[0x11, 0, 8, 0], // Zero clusters.
            &[0x11, 4, 0xff, 0], // Negative physical cluster.
            &[0x11, 4], // Missing physical offset.
        ] {
            assert!(decode_data_runs_strict(invalid).is_err());
        }
        assert!(decode_data_runs_strict(&[0x11, 4, 8, 0]).is_ok());
        assert!(decode_data_runs(&[0x11, 4, 8]).is_ok(), "salvage mode can read a partial run list");
    }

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

    #[test]
    fn test_encode_single_run() {
        let runs = vec![DataRun {
            cluster_offset: 10,
            cluster_count: 4,
            is_sparse: false,
        }];
        let encoded = encode_data_runs(&runs);
        let decoded = decode_data_runs(&encoded).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].cluster_offset, 10);
        assert_eq!(decoded[0].cluster_count, 4);
        assert!(!decoded[0].is_sparse);
    }

    #[test]
    fn test_encode_multiple_runs() {
        let runs = vec![
            DataRun { cluster_offset: 256, cluster_count: 5, is_sparse: false },
            DataRun { cluster_offset: 266, cluster_count: 3, is_sparse: false },
        ];
        let encoded = encode_data_runs(&runs);
        let decoded = decode_data_runs(&encoded).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].cluster_offset, 256);
        assert_eq!(decoded[0].cluster_count, 5);
        assert_eq!(decoded[1].cluster_offset, 266);
        assert_eq!(decoded[1].cluster_count, 3);
    }

    #[test]
    fn test_encode_negative_relative_offset() {
        let runs = vec![
            DataRun { cluster_offset: 100, cluster_count: 4, is_sparse: false },
            DataRun { cluster_offset: 90, cluster_count: 2, is_sparse: false },
        ];
        let encoded = encode_data_runs(&runs);
        let decoded = decode_data_runs(&encoded).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].cluster_offset, 100);
        assert_eq!(decoded[1].cluster_offset, 90);
    }

    #[test]
    fn test_encode_sparse_run() {
        let runs = vec![DataRun {
            cluster_offset: 0,
            cluster_count: 8,
            is_sparse: true,
        }];
        let encoded = encode_data_runs(&runs);
        let decoded = decode_data_runs(&encoded).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].cluster_count, 8);
        assert!(decoded[0].is_sparse);
    }

    #[test]
    fn test_encode_large_offsets() {
        // Simulate runs with large cluster numbers typical of a real 2TB drive.
        let runs = vec![
            DataRun { cluster_offset: 786432, cluster_count: 16384, is_sparse: false },
            DataRun { cluster_offset: 1048576, cluster_count: 8192, is_sparse: false },
        ];
        let encoded = encode_data_runs(&runs);
        let decoded = decode_data_runs(&encoded).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].cluster_offset, 786432);
        assert_eq!(decoded[0].cluster_count, 16384);
        assert_eq!(decoded[1].cluster_offset, 1048576);
        assert_eq!(decoded[1].cluster_count, 8192);
    }
}
