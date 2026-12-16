use super::error::*;

/// Parsed NTFS boot sector (BPB).
#[derive(Debug, Clone)]
pub struct BootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub cluster_size: u32,
    pub total_sectors: u64,
    pub mft_start_cluster: u64,
    pub mft_mirror_start_cluster: u64,
    pub mft_record_size: u32,
    pub index_record_size: u32,
    pub volume_serial: u64,
}

/// The OEM ID for NTFS volumes.
const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";

pub fn parse_boot_sector(buf: &[u8]) -> Result<BootSector, ParseError> {
    if buf.len() < 512 {
        return Err(ParseError::BufferOverflow {
            offset: 0,
            needed: 512,
            available: buf.len(),
        });
    }

    // Validate OEM ID at offset 0x03.
    let oem = read_bytes(buf, 0x03, 8)?;
    if oem != NTFS_OEM_ID {
        return Err(ParseError::InvalidSignature {
            offset: 0x03,
            expected: "NTFS    ",
        });
    }

    let bytes_per_sector = read_u16_le(buf, 0x0B)?;
    let sectors_per_cluster = read_u8(buf, 0x0D)?;
    let cluster_size = bytes_per_sector as u32 * sectors_per_cluster as u32;

    let total_sectors = read_u64_le(buf, 0x28)?;
    let mft_start_cluster = read_u64_le(buf, 0x30)?;
    let mft_mirror_start_cluster = read_u64_le(buf, 0x38)?;

    // MFT record size: if value > 0, it's clusters per record.
    // If < 0, record size = 2^(-value) bytes.
    let raw_mft_size = read_i8(buf, 0x40)?;
    let mft_record_size = if raw_mft_size > 0 {
        raw_mft_size as u32 * cluster_size
    } else {
        1u32.checked_shl(u32::from(raw_mft_size.unsigned_abs()))
            .ok_or_else(|| ParseError::Generic("invalid mft record size".into()))?
    };

    // Index record size uses the same encoding.
    let raw_index_size = read_i8(buf, 0x44)?;
    let index_record_size = if raw_index_size > 0 {
        raw_index_size as u32 * cluster_size
    } else {
        1u32.checked_shl(u32::from(raw_index_size.unsigned_abs()))
            .ok_or_else(|| ParseError::Generic("invalid index record size".into()))?
    };

    let volume_serial = read_u64_le(buf, 0x48)?;

    Ok(BootSector {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        mft_start_cluster,
        mft_mirror_start_cluster,
        mft_record_size,
        index_record_size,
        volume_serial,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_boot_sector_valid() {
        let mut buf = vec![0u8; 512];
        // Jump instruction
        buf[0] = 0xEB;
        buf[1] = 0x52;
        buf[2] = 0x90;
        // OEM ID
        buf[0x03..0x0B].copy_from_slice(b"NTFS    ");
        // Bytes per sector = 512
        buf[0x0B] = 0x00;
        buf[0x0C] = 0x02;
        // Sectors per cluster = 8
        buf[0x0D] = 0x08;
        // Total sectors
        buf[0x28..0x30].copy_from_slice(&1000000u64.to_le_bytes());
        // MFT start cluster
        buf[0x30..0x38].copy_from_slice(&786432u64.to_le_bytes());
        // MFT mirror start cluster
        buf[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        // Clusters per MFT record = -10 means 2^10 = 1024
        buf[0x40] = (-10i8) as u8;
        // Clusters per index record = -12 means 2^12 = 4096
        buf[0x44] = (-12i8) as u8;
        // Volume serial
        buf[0x48..0x50].copy_from_slice(&0xDEADBEEF_u64.to_le_bytes());

        let bs = parse_boot_sector(&buf).unwrap();
        assert_eq!(bs.bytes_per_sector, 512);
        assert_eq!(bs.sectors_per_cluster, 8);
        assert_eq!(bs.cluster_size, 4096);
        assert_eq!(bs.mft_record_size, 1024);
        assert_eq!(bs.index_record_size, 4096);
        assert_eq!(bs.total_sectors, 1000000);
        assert_eq!(bs.volume_serial, 0xDEADBEEF);
    }
}
