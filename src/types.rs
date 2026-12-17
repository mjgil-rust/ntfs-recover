use crate::parser::data_runs::DataRun;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A scanned MFT record from Phase 1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedRecord {
    /// Byte offset on disk where the record was found.
    pub disk_offset: u64,
    /// MFT record number from the header (or computed).
    pub mft_record_number: u64,
    /// Sequence number for deduplication.
    pub sequence_number: u16,
    /// Record flags (in-use, directory).
    pub flags: u16,
    /// Non-zero if this is an extension record.
    pub base_record: u64,
    /// The full record bytes (after fixup).
    pub raw_data: Vec<u8>,
}

/// Parsed file metadata from Phase 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub mft_record_number: u64,
    pub sequence_number: u16,
    pub parent_record_number: u64,
    #[serde(default)]
    pub parent_sequence: u16,
    pub filename: String,
    pub filename_namespace: u8,
    /// Resolved full path (set during tree reconstruction).
    pub full_path: Option<String>,
    pub is_directory: bool,
    pub is_deleted: bool,
    pub file_size: u64,
    #[serde(default)]
    pub initialized_size: u64,
    #[serde(default)]
    pub data_error: Option<String>,
    #[serde(default)]
    pub record_offsets: Vec<u64>,
    /// NTFS timestamp (100ns since 1601-01-01).
    pub created: Option<u64>,
    pub modified: Option<u64>,
    /// Data runs for non-resident data.
    pub data_runs: Vec<DataRun>,
    /// Resident data content (for small files).
    pub resident_data: Option<Vec<u8>>,
    pub is_compressed: bool,
    pub is_encrypted: bool,
    pub is_sparse: bool,
}

/// The reconstructed directory tree from Phase 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryTree {
    /// mft_record_number → FileEntry
    pub entries: HashMap<u64, FileEntry>,
    /// parent record number → child record numbers
    pub children: HashMap<u64, Vec<u64>>,
    /// MFT record 5 is the NTFS root directory.
    pub root_record: u64,
    /// Records with no valid parent chain.
    pub orphaned: Vec<u64>,
}

impl DirectoryTree {
    pub fn new() -> Self {
        DirectoryTree {
            entries: HashMap::new(),
            children: HashMap::new(),
            root_record: 5,
            orphaned: Vec::new(),
        }
    }
}

/// Scan result index entry — lightweight for serialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanIndexEntry {
    pub disk_offset: u64,
    pub mft_record_number: u64,
    pub sequence_number: u16,
    pub flags: u16,
    pub base_record: u64,
}

/// A contiguous fragment of the MFT on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MftFragment {
    /// First logical MFT record number in this fragment.
    pub logical_start: u64,
    /// Absolute cluster number on disk where this fragment starts.
    pub cluster_start: u64,
    /// Number of clusters in this fragment.
    pub cluster_count: u64,
}

/// The complete scan result saved to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    /// Sector size detected from boot sector.
    pub sector_size: u16,
    /// Cluster size detected from boot sector.
    pub cluster_size: u32,
    /// MFT record size (typically 1024).
    pub mft_record_size: u32,
    /// MFT start byte offset on disk (from boot sector).
    pub mft_start_offset: u64,
    /// Known MFT fragments (from $MFT record 0 data runs).
    pub mft_fragments: Vec<MftFragment>,
    /// All found records.
    pub records: Vec<ScannedRecord>,
}
