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

    fn boot_with(bytes_per_sector: u16, spc: u8, mft_record: i8, index_record: i8) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0x03..0x0B].copy_from_slice(b"NTFS    ");
        buf[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
        buf[0x0D] = spc;
        buf[0x28..0x30].copy_from_slice(&1_000_000u64.to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&10u64.to_le_bytes());
        buf[0x38..0x40].copy_from_slice(&20u64.to_le_bytes());
        buf[0x40] = mft_record as u8;
        buf[0x44] = index_record as u8;
        buf
    }

    #[test]
    fn accepts_valid_cluster_sizes_through_128kib_and_2mib() {
        // (bytes_per_sector, sectors_per_cluster byte, expected cluster_size)
        let cases = [
            (512u16, 1u8, 512u32),
            (512, 8, 4096),
            (512, 128, 65536),
            (512, 248, 131072),  // 256 sectors = 128 KiB
            (512, 247, 262144),  // 512 sectors = 256 KiB
            (512, 244, 2_097_152), // 4096 sectors = 2 MiB
            (1024, 128, 131072),
            (1024, 249, 131072), // 128 sectors = 128 KiB
            (1024, 245, 2_097_152), // 2048 sectors = 2 MiB
            (2048, 64, 131072),
            (2048, 250, 131072), // 64 sectors = 128 KiB
            (2048, 246, 2_097_152), // 1024 sectors = 2 MiB
            (4096, 32, 131072),  // direct 32 sectors = 128 KiB
            (4096, 251, 131072), // encoded 32 sectors = 128 KiB
            (4096, 247, 2_097_152), // encoded 512 sectors = 2 MiB
        ];
        for (bps, spc, cluster) in cases {
            let bs = parse_boot_sector(&boot_with(bps, spc, -10, -12))
                .unwrap_or_else(|error| panic!("{bps}/{spc}: {error}"));
            assert_eq!(bs.cluster_size, cluster, "{bps}/{spc}");
            assert_eq!(u32::from(bs.bytes_per_sector) * bs.sectors_per_cluster, cluster);
        }
    }

    #[test]
    fn rejects_every_non_ntfs_sectors_per_cluster_byte() {
        // The previous parser accepted every byte and multiplied by
        // bytes_per_sector; whole-volume geometry then rejected products that
        // were not a power of two. Every byte rejected by the stricter parser
        // below is therefore already invalid under the previous whole-volume
        // rule (the new encoded form is accepted only for 240..=253).
        let direct = [1u8, 2, 4, 8, 16, 32, 64, 128];
        for raw in 0u8..=255 {
            let parsed = parse_boot_sector(&boot_with(512, raw, -10, -12));
            let expected_valid = direct.contains(&raw) || (240..=253).contains(&raw);
            assert_eq!(
                parsed.is_ok(),
                expected_valid,
                "spc byte {raw}: {parsed:?}"
            );
            if parsed.is_err() {
                for bps in [512u32, 1024, 2048, 4096] {
                    let old_cluster = bps * u32::from(raw);
                    assert!(
                        !old_cluster.is_power_of_two(),
                        "old volume geometry would have accepted spc byte {raw} at sector {bps}"
                    );
                }
            }
        }
        // Values 254/255 encode 4/2 sectors mathematically, but are noncanonical
        // duplicate encodings of direct values 4/2; the previous parser
        // produced non-power-of-two clusters for them as well.
        assert!(parse_boot_sector(&boot_with(512, 254, -10, -12)).is_err());
        assert!(parse_boot_sector(&boot_with(512, 255, -10, -12)).is_err());
    }

    fn old_record_size(raw: i8, cluster: u32) -> Option<u32> {
        let magnitude = u32::from(raw.unsigned_abs());
        if raw > 0 {
            magnitude.checked_mul(cluster)
        } else {
            1u32.checked_shl(magnitude)
        }
    }

    fn old_record_geometry_valid(raw: i8, cluster: u32) -> bool {
        old_record_size(raw, cluster)
            .is_some_and(|size| {
                size.is_power_of_two() && (crate::check_volume::UPDATE_STRIDE as u32..=65536).contains(&size)
            })
    }

    #[test]
    fn record_size_restriction_gap_values_were_already_invalid() {
        for cluster in [512u32, 1024, 2048, 4096, 65536] {
            for raw in i8::MIN..=i8::MAX {
                let new = parse_record_size(raw, cluster, "mft");
                let old_valid = old_record_geometry_valid(raw, cluster);
                match &new {
                    Err(_) => assert!(
                        !old_valid,
                        "new parser rejected old-valid record encoding {raw} at cluster {cluster}"
                    ),
                    Ok(size) => {
                        if old_valid {
                            assert_eq!(
                                *size,
                                old_record_size(raw, cluster).unwrap(),
                                "record encoding {raw} at cluster {cluster} changed size"
                            );
                        }
                    }
                }
            }
        }
        assert!(parse_record_size(0, 4096, "mft").is_err());
        for raw in [3i8, 5, 6, 7, 9, 127] {
            assert!(parse_record_size(raw, 1024, "mft").is_err(), "raw {raw}");
        }
        for raw in [-1i8, -2, -8, -32, -127] {
            assert!(parse_record_size(raw, 4096, "mft").is_err(), "raw {raw}");
        }
        // 64 clusters per record fits the volume-level 64 KiB record cap only
        // for cluster sizes up to 1 KiB; larger clusters are rejected later by
        // Volume geometry rather than by this parser helper.
        assert_eq!(parse_record_size(64, 1024, "mft").unwrap(), 65536);
        assert_eq!(parse_record_size(64, 4096, "mft").unwrap(), 262144);
        for raw in [1i8, 2, 4, 8, 16, 32, 64] {
            assert!(parse_record_size(raw, 512, "mft").is_ok(), "raw {raw}");
        }
        for raw in [-9i8, -10, -12, -16, -31] {
            assert!(parse_record_size(raw, 512, "mft").is_ok(), "raw {raw}");
        }
    }
}
