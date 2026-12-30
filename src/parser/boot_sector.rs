use super::error::*;

/// Parsed NTFS boot sector (BPB).
#[derive(Debug, Clone)]
pub struct BootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u32,
    pub cluster_size: u32,
    pub total_sectors: u64,
    pub mft_start_cluster: u64,
    pub mft_mirror_start_cluster: u64,
    pub mft_record_size: u32,
    pub index_record_size: u32,
    pub volume_serial: u64,
}

fn parse_record_size(raw: i8, cluster_size: u32, kind: &str) -> Result<u32, ParseError> {
    if raw > 0 {
        let clusters = raw as u32;
        if !matches!(clusters, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
            return Err(ParseError::Generic(format!(
                "invalid {kind} record size cluster count {clusters}"
            )));
        }
        clusters
            .checked_mul(cluster_size)
            .ok_or_else(|| ParseError::Generic(format!("{kind} record size overflow")))
    } else {
        let shift = raw.unsigned_abs();
        if !(9..=31).contains(&shift) {
            return Err(ParseError::Generic(format!(
                "invalid {kind} record size encoding {raw}"
            )));
        }
        1u32.checked_shl(u32::from(shift))
            .ok_or_else(|| ParseError::Generic(format!("invalid {kind} record size")))
    }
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
    let raw_sectors_per_cluster = read_u8(buf, 0x0D)?;
    // NTFS encodes sectors per cluster as a power of two; values 240..=253
    // encode 2^(256 - value) for cluster sizes above 64 KiB (up to 2 MiB).
    let sectors_per_cluster = if matches!(raw_sectors_per_cluster, 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128) {
        u32::from(raw_sectors_per_cluster)
    } else if (240..=253).contains(&raw_sectors_per_cluster) {
        1u32 << (256 - u32::from(raw_sectors_per_cluster))
    } else {
        return Err(ParseError::Generic(format!(
            "invalid sectors per cluster value {raw_sectors_per_cluster}"
        )));
    };
    let cluster_size = u32::from(bytes_per_sector)
        .checked_mul(sectors_per_cluster)
        .ok_or_else(|| ParseError::Generic("cluster size overflow".into()))?;

    let total_sectors = read_u64_le(buf, 0x28)?;
    let mft_start_cluster = read_u64_le(buf, 0x30)?;
    let mft_mirror_start_cluster = read_u64_le(buf, 0x38)?;

    // MFT record size: if value > 0, it's clusters per record.
    // If < 0, record size = 2^(-value) bytes.
    let raw_mft_size = read_i8(buf, 0x40)?;
    let mft_record_size = parse_record_size(raw_mft_size, cluster_size, "mft")?;

    // Index record size uses the same encoding.
    let raw_index_size = read_i8(buf, 0x44)?;
    let index_record_size = parse_record_size(raw_index_size, cluster_size, "index")?;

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

    fn boot_with_spc(spc: u8) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0x03..0x0B].copy_from_slice(b"NTFS    ");
        buf[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        buf[0x0D] = spc;
        buf[0x28..0x30].copy_from_slice(&1000000u64.to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&10u64.to_le_bytes());
        buf[0x38..0x40].copy_from_slice(&20u64.to_le_bytes());
        buf[0x40] = (-10i8) as u8;
        buf[0x44] = (-12i8) as u8;
        buf
    }

    #[test]
    fn decodes_encoded_sectors_per_cluster_above_64k() {
        for (spc_byte, sectors_per_cluster) in [(248, 256u32), (247, 512), (244, 4096)] {
            let bs = parse_boot_sector(&boot_with_spc(spc_byte)).unwrap();
            assert_eq!(bs.sectors_per_cluster, sectors_per_cluster);
            assert_eq!(bs.cluster_size, 512 * sectors_per_cluster);
        }
        let mut hmm = boot_with_spc(247);
        hmm[0x0B..0x0D].copy_from_slice(&4096u16.to_le_bytes());
        let bs = parse_boot_sector(&hmm).unwrap();
        assert_eq!(bs.sectors_per_cluster, 512);
        assert_eq!(bs.cluster_size, 2 * 1024 * 1024);
    }

    #[test]
    fn rejects_invalid_cluster_or_record_geometry() {
        for spc in [0u8, 3, 129, 239, 254, 255] {
            assert!(parse_boot_sector(&boot_with_spc(spc)).is_err(), "spc {spc}");
        }
        let mut zero_record = boot_with_spc(8);
        zero_record[0x40] = 0;
        assert!(parse_boot_sector(&zero_record).is_err());
        let mut zero_index = boot_with_spc(8);
        zero_index[0x44] = 0;
        assert!(parse_boot_sector(&zero_index).is_err());
    }
}
