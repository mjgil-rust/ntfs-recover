use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const MFT: usize = 4096;
pub const RECORD: usize = 1024;
pub const INDEX: usize = 6 * 4096;
const CLUSTER: usize = 4096;
const IN_USE: u16 = 1;

pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "ntfs-recover-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn put16(buf: &mut [u8], pos: usize, val: u16) {
    buf[pos..pos + 2].copy_from_slice(&val.to_le_bytes());
}

pub fn put32(buf: &mut [u8], pos: usize, val: u32) {
    buf[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
}

pub fn put64(buf: &mut [u8], pos: usize, val: u64) {
    buf[pos..pos + 8].copy_from_slice(&val.to_le_bytes());
}

fn reference(number: u64, sequence: u64) -> u64 {
    number | (sequence << 48)
}

fn resident(kind: u32, name: &str, data: &[u8]) -> Vec<u8> {
    let offset = (24 + name.len() * 2).next_multiple_of(8);
    let length = (offset + data.len()).next_multiple_of(8);
    let mut attr = vec![0; length];
    put32(&mut attr, 0, kind);
    put32(&mut attr, 4, length as u32);
    attr[9] = name.len() as u8;
    put16(&mut attr, 10, 24);
    put32(&mut attr, 16, data.len() as u32);
    put16(&mut attr, 20, offset as u16);
    for (i, ch) in name.encode_utf16().enumerate() {
        put16(&mut attr, 24 + i * 2, ch);
    }
    attr[offset..offset + data.len()].copy_from_slice(data);
    attr
}

fn nonresident(kind: u32, name: &str, cluster: u8, count: u8) -> Vec<u8> {
    let offset = 64 + name.len() * 2;
    let length = (offset + 4).next_multiple_of(8);
    let mut attr = vec![0; length];
    put32(&mut attr, 0, kind);
    put32(&mut attr, 4, length as u32);
    attr[8] = 1;
    attr[9] = name.len() as u8;
    put16(&mut attr, 10, 64);
    put64(&mut attr, 24, u64::from(count - 1));
    put16(&mut attr, 32, offset as u16);
    for field in [40, 48, 56] {
        put64(&mut attr, field, u64::from(count) * CLUSTER as u64);
    }
    for (i, ch) in name.encode_utf16().enumerate() {
        put16(&mut attr, 64 + i * 2, ch);
    }
    attr[offset..offset + 4].copy_from_slice(&[0x11, count, cluster, 0]);
    attr
}

fn protect(buf: &mut [u8], offset: usize) {
    let sector_count = buf.len() / 512;
    put16(buf, 4, offset as u16);
    put16(buf, 6, (sector_count + 1) as u16);
    put16(buf, offset, 0x4321);
    for n in 1..=sector_count {
        let tail = n * 512 - 2;
        let original = u16::from_le_bytes(buf[tail..tail + 2].try_into().unwrap());
        put16(buf, offset + n * 2, original);
        put16(buf, tail, 0x4321);
    }
}

fn write_backup_sector(disk: &mut [u8]) {
    let sector = usize::from(u16::from_le_bytes([disk[11], disk[12]]));
    let total = u64::from_le_bytes(disk[40..48].try_into().unwrap()) as usize;
    let offset = total * sector;
    assert!(offset + sector <= disk.len(), "backup boot sector out of range");
    let boot = disk[..sector].to_vec();
    disk[offset..offset + sector].copy_from_slice(&boot);
}

#[allow(dead_code)]
pub fn corrupt_backup_boot_sector(path: &Path) -> usize {
    let mut disk = fs::read(path).unwrap();
    let sector = usize::from(u16::from_le_bytes([disk[11], disk[12]]));
    let total = u64::from_le_bytes(disk[40..48].try_into().unwrap()) as usize;
    let offset = total * sector;
    disk[offset] ^= 0xff;
    fs::write(path, &disk).unwrap();
    offset
}

#[allow(dead_code)]
pub fn reverse_index_entries(path: &Path, block_offset: usize) {
    let mut disk = fs::read(path).unwrap();
    let block = &mut disk[block_offset..block_offset + CLUSTER];
    let usa = usize::from(u16::from_le_bytes([block[4], block[5]]));
    let count = usize::from(u16::from_le_bytes([block[6], block[7]]));
    assert_eq!(count, CLUSTER / 512 + 1);
    for sector in 1..count {
        let tail = sector * 512 - 2;
        let original = u16::from_le_bytes([block[usa + sector * 2], block[usa + sector * 2 + 1]]);
        block[tail..tail + 2].copy_from_slice(&original.to_le_bytes());
    }
    let node = &mut block[24..];
    let first = u32::from_le_bytes(node[0..4].try_into().unwrap()) as usize;
    let end = u32::from_le_bytes(node[4..8].try_into().unwrap()) as usize;
    let mut entries = Vec::new();
    let mut cursor = first;
    let terminal = loop {
        assert!(cursor + 16 <= end, "missing index terminal entry");
        let len = usize::from(u16::from_le_bytes([node[cursor + 8], node[cursor + 9]]));
        let flags = u16::from_le_bytes([node[cursor + 12], node[cursor + 13]]);
        assert!(len >= 16 && cursor + len <= end);
        let entry = node[cursor..cursor + len].to_vec();
        if flags & 2 != 0 {
            break entry;
        }
        entries.push(entry);
        cursor += len;
    };
    entries.reverse();
    let mut out = first;
    node[first..end].fill(0);
    for entry in entries {
        node[out..out + entry.len()].copy_from_slice(&entry);
        out += entry.len();
    }
    node[out..out + terminal.len()].copy_from_slice(&terminal);
    out += terminal.len();
    put32(node, 4, out as u32);
    protect(block, 40);
    fs::write(path, disk).unwrap();
}

#[allow(dead_code)]
pub fn swap_first_two_attributes(path: &Path, number: usize) {
    let mut disk = fs::read(path).unwrap();
    let raw = &mut disk[MFT + number * RECORD..MFT + (number + 1) * RECORD];
    let usa = usize::from(u16::from_le_bytes([raw[4], raw[5]]));
    let count = usize::from(u16::from_le_bytes([raw[6], raw[7]]));
    for sector in 1..count {
        let tail = sector * 512 - 2;
        let original = u16::from_le_bytes([raw[usa + sector * 2], raw[usa + sector * 2 + 1]]);
        raw[tail..tail + 2].copy_from_slice(&original.to_le_bytes());
    }
    let first = usize::from(u16::from_le_bytes([raw[20], raw[21]]));
    let used = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
    let end = used - 8;
    let mut attrs = Vec::new();
    let mut cursor = first;
    while cursor < end {
        let len = u32::from_le_bytes(raw[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
        assert!(len > 0 && cursor + len <= end);
        attrs.push(raw[cursor..cursor + len].to_vec());
        cursor += len;
    }
    assert!(attrs.len() >= 2);
    attrs.swap(0, 1);
    raw[first..end].fill(0);
    let mut out = first;
    for attr in attrs {
        raw[out..out + attr.len()].copy_from_slice(&attr);
        out += attr.len();
    }
    protect(raw, usa);
    fs::write(path, disk).unwrap();
}

fn record(disk: &mut [u8], number: usize, seq: u16, flags: u16, attrs: &[Vec<u8>]) {
    let offset = MFT + number * RECORD;
    let buf = &mut disk[offset..offset + RECORD];
    buf[..4].copy_from_slice(b"FILE");
    put16(buf, 16, seq);
    put16(buf, 18, 1);
    put16(buf, 20, 56);
    put16(buf, 22, flags);
    put32(buf, 28, RECORD as u32);
    put32(buf, 44, number as u32);
    let mut cursor = 56;
    for (id, attr) in attrs.iter().enumerate() {
        buf[cursor..cursor + attr.len()].copy_from_slice(attr);
        put16(buf, cursor + 14, id as u16);
        cursor += attr.len();
    }
    put32(buf, cursor, u32::MAX);
    put32(buf, 24, (cursor + 8) as u32);
    protect(buf, 48);
}

fn filename(name: &str) -> Vec<u8> {
    let raw: Vec<_> = name.encode_utf16().collect();
    let mut data = vec![0; 66 + raw.len() * 2];
    put64(&mut data, 0, reference(5, 5));
    data[64] = raw.len() as u8;
    data[65] = 1;
    for (i, unit) in raw.into_iter().enumerate() {
        put16(&mut data, 66 + i * 2, unit);
    }
    data
}

fn entry(number: u64, sequence: u64, name: &str) -> Vec<u8> {
    let key = filename(name);
    let size = (16 + key.len()).next_multiple_of(8);
    let mut result = vec![0; size];
    put64(&mut result, 0, reference(number, sequence));
    put16(&mut result, 8, size as u16);
    put16(&mut result, 10, key.len() as u16);
    result[16..16 + key.len()].copy_from_slice(&key);
    result
}

fn node(buf: &mut [u8], first: usize, entries: &[Vec<u8>], child: Option<u64>) {
    let mut cursor = first;
    for entry in entries {
        buf[cursor..cursor + entry.len()].copy_from_slice(entry);
        cursor += entry.len();
    }
    let tail = if child.is_some() { 24 } else { 16 };
    put16(buf, cursor + 8, tail as u16);
    put16(buf, cursor + 12, if child.is_some() { 3 } else { 2 });
    if let Some(vcn) = child {
        buf[12] = 1;
        put64(buf, cursor + 16, vcn);
    }
    put32(buf, 0, first as u32);
    put32(buf, 4, (cursor + tail) as u32);
    put32(buf, 8, buf.len() as u32);
}

pub fn image(path: &Path, external: bool, stale: bool, missing: bool) -> Vec<u8> {
    let mut disk = vec![0u8; 16 * CLUSTER];
    disk[3..11].copy_from_slice(b"NTFS    ");
    put16(&mut disk, 11, 512);
    disk[13] = 8;
    let sectors = disk.len() as u64 / 512;
    put64(&mut disk, 40, sectors - 1);
    put64(&mut disk, 48, 1);
    put64(&mut disk, 56, 5);
    disk[64] = (-10i8) as u8;
    disk[68] = 1;
    put64(&mut disk, 72, 0x0123456789abcdef);
    put16(&mut disk, 510, 0xaa55);
    record(
        &mut disk,
        0,
        1,
        IN_USE,
        &[
            nonresident(0x80, "", 1, 4),
            resident(0xb0, "", &[0x29, 0x05]),
        ],
    );
    record(&mut disk, 3, 3, IN_USE, &[resident(0x70, "", &[0; 12])]);
    let mut entries = vec![];
    if stale {
        // Record 10 was reused for a different name with sequence 2.
        entries.push(entry(10, 1, "._sample.mkv"));
    }
    entries.push(entry(8, 4, "Keep.txt"));
    if !missing {
        entries.push(entry(10, 2, "Other.txt"));
    }
    let root_node_len = if external {
        40
    } else {
        32 + entries.iter().map(Vec::len).sum::<usize>()
    };
    let mut root = vec![0; 16 + root_node_len];
    put32(&mut root, 0, 0x30);
    put32(&mut root, 4, 1);
    put32(&mut root, 8, CLUSTER as u32);
    root[12] = 1;
    let mut attrs = vec![];
    if external {
        node(&mut root[16..], 16, &[], Some(0));
        let block = &mut disk[INDEX..INDEX + CLUSTER];
        block[..4].copy_from_slice(b"INDX");
        node(&mut block[24..], 40, &entries, None);
        protect(block, 40);
        attrs.extend([
            nonresident(0xa0, "$I30", (INDEX / CLUSTER) as u8, 1),
            resident(0xb0, "$I30", &[1]),
        ]);
    } else {
        node(&mut root[16..], 16, &entries, None);
    }
    attrs.insert(0, resident(0x90, "$I30", &root));
    record(&mut disk, 5, 5, IN_USE | 2, &attrs);
    record(
        &mut disk,
        8,
        4,
        IN_USE,
        &[
            resident(0x30, "", &filename("Keep.txt")),
            resident(0x80, "", b"keep me"),
        ],
    );
    record(
        &mut disk,
        10,
        2,
        IN_USE,
        &[resident(0x30, "", &filename("Other.txt"))],
    );
    write_backup_sector(&mut disk);
    fs::write(path, &disk).unwrap();
    disk
}

#[allow(dead_code)]
pub fn clean_volume_with_upcase(path: &Path) {
    let mut disk = volume_check_image(path, false, false, false);
    disk.resize(49 * CLUSTER, 0);
    let sectors = disk.len() as u64 / 512;
    put64(&mut disk, 40, sectors - 1);
    for unit in 0u16..=u16::MAX {
        let folded = if unit <= 127 {
            u16::from((unit as u8).to_ascii_uppercase())
        } else {
            unit
        };
        put16(&mut disk, 16 * CLUSTER + usize::from(unit) * 2, folded);
    }
    record(
        &mut disk,
        10,
        2,
        IN_USE,
        &[
            resident(0x30, "", &filename("Other.txt")),
            nonresident(0x80, "", 16, 32),
        ],
    );
    let mut bitmap = [0u8; 6];
    bitmap[0] = 0xff;
    bitmap[1] = 0x01;
    bitmap[2..].fill(0xff);
    record(&mut disk, 6, 6, IN_USE, &[resident(0x80, "", &bitmap)]);
    write_backup_sector(&mut disk);
    fs::write(path, &disk).unwrap();
}

pub fn cross_link_index_cluster(path: &Path) {
    let mut disk = fs::read(path).unwrap();
    record(
        &mut disk,
        10,
        2,
        IN_USE,
        &[
            resident(0x30, "", &filename("Other.txt")),
            nonresident(0x80, "", (INDEX / CLUSTER) as u8, 1),
        ],
    );
    fs::write(path, disk).unwrap();
}

fn add_upcase_space(disk: &mut Vec<u8>) {
    disk.resize(49 * CLUSTER, 0);
    let sectors = disk.len() as u64 / 512;
    put64(disk, 40, sectors - 1);
    for unit in 0u16..=u16::MAX {
        let folded = if unit <= 127 {
            u16::from((unit as u8).to_ascii_uppercase())
        } else {
            unit
        };
        put16(disk, 16 * CLUSTER + usize::from(unit) * 2, folded);
    }
    write_backup_sector(disk);
}

#[allow(dead_code)]
pub fn index_with_bad_child_and_later_slot(path: &Path) {
    let mut disk = volume_check_image(path, false, false, false);
    add_upcase_space(&mut disk);
    disk[MFT + 56 + 72 + 25] = 0xff;
    disk.copy_within(MFT..MFT + CLUSTER, 5 * CLUSTER);
    let allocation_bits = [0xff, 0x03, 0xff, 0xff, 0xff, 0xff, 1];
    record(&mut disk, 6, 6, IN_USE, &[resident(0x80, "", &allocation_bits)]);
    let mut root = vec![0; 56];
    put32(&mut root, 0, 0x30);
    put32(&mut root, 4, 1);
    put32(&mut root, 8, CLUSTER as u32);
    root[12] = 1;
    node(&mut root[16..], 16, &[], Some(3));
    let mut allocation = nonresident(0xa0, "$I30", 6, 2);
    allocation[72..80].copy_from_slice(&[0x11, 1, 6, 0x11, 1, 3, 0, 0]);
    record(
        &mut disk,
        5,
        5,
        IN_USE | 2,
        &[resident(0x90, "$I30", &root), allocation, resident(0xb0, "$I30", &[1])],
    );
    for number in 8..16 {
        let name = format!("{number:02}-{}", "x".repeat(230));
        let mut attrs = vec![resident(0x30, "", &filename(&name))];
        if number == 10 {
            attrs.push(nonresident(0x80, "", 16, 32));
        }
        record(&mut disk, number, 1, IN_USE, &attrs);
    }
    fs::write(path, disk).unwrap();
}

#[allow(dead_code)]
pub fn cross_link_with_full_later_record(path: &Path) {
    let mut disk = volume_check_image(path, false, false, false);
    add_upcase_space(&mut disk);
    record(&mut disk, 2, 2, IN_USE, &[nonresident(0x80, "", 12, 2)]);
    disk.copy_within(MFT..MFT + CLUSTER, 5 * CLUSTER);
    disk[7 * CLUSTER..9 * CLUSTER].fill(0);
    disk[12 * CLUSTER..14 * CLUSTER].fill(0xff);
    let allocation_bits = [0xff, 0x3e, 0xff, 0xff, 0xff, 0xff, 1];
    disk[9 * CLUSTER..9 * CLUSTER + allocation_bits.len()].copy_from_slice(&allocation_bits);
    record(&mut disk, 6, 6, IN_USE, &[nonresident(0x80, "", 9, 2)]);
    record(
        &mut disk,
        10,
        2,
        IN_USE,
        &[resident(0x30, "", &filename("Other.txt")), nonresident(0x80, "", 16, 32)],
    );

    let mut data = nonresident(0x80, "", 6, 3);
    data[64..72].copy_from_slice(&[0x11, 2, 6, 0x11, 1, 5, 0, 0]);
    let name = resident(0x30, "", &filename("Keep.txt"));
    let padding = RECORD - 56 - name.len() - data.len() - 8 - 24;
    record(
        &mut disk,
        8,
        4,
        IN_USE,
        &[name, data, resident(0x100, "", &vec![0; padding])],
    );
    fs::write(path, disk).unwrap();
}

#[allow(dead_code)]
pub fn image_with_hard_link(path: &Path, alias_indexed: bool) -> Vec<u8> {
    let mut disk = volume_check_image(path, false, false, false);
    let alias = "Alias-é.txt";
    let slot = MFT + 8 * RECORD;
    disk[slot..slot + RECORD].fill(0);
    record(
        &mut disk,
        8,
        4,
        IN_USE,
        &[
            resident(0x30, "", &filename("Keep.txt")),
            resident(0x30, "", &filename(alias)),
            resident(0x80, "", b"keep me"),
        ],
    );
    put16(&mut disk, slot + 18, 2);

    let mut entries = Vec::new();
    if alias_indexed {
        entries.push(entry(8, 4, alias));
    }
    entries.extend([entry(8, 4, "Keep.txt"), entry(10, 2, "Other.txt")]);
    let block = &mut disk[INDEX..INDEX + CLUSTER];
    block.fill(0);
    block[..4].copy_from_slice(b"INDX");
    node(&mut block[24..], 40, &entries, None);
    protect(block, 40);
    fs::write(path, &disk).unwrap();
    disk
}

/// Insert a stale alias before Keep.txt in an index created by mkntfs/ntfscp.
pub fn inject_stale_alias(path: &Path) {
    let mut disk = fs::read(path).unwrap();
    let existing: Vec<_> = "Keep.txt"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let ghost: Vec<_> = "Hush.txt"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let (block, _) = disk
        .chunks_exact_mut(CLUSTER)
        .enumerate()
        .find(|(_, block)| {
            block.starts_with(b"INDX")
                && block.windows(existing.len()).any(|bytes| bytes == existing)
        })
        .expect("formatter's root INDX with Keep.txt");
    let bytes = &mut disk[block * CLUSTER..][..CLUSTER];
    let word = |buf: &[u8], pos| u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap());
    let dword = |buf: &[u8], pos| u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
    let usa = usize::from(word(bytes, 4));
    assert_eq!(word(bytes, 6), 9);
    for sector in 1..=8 {
        let tail = sector * 512 - 2;
        assert_eq!(word(bytes, tail), word(bytes, usa));
        let original = word(bytes, usa + sector * 2);
        put16(bytes, tail, original);
    }
    let end = 24 + dword(bytes, 28) as usize;
    let mut cursor = 24 + dword(bytes, 24) as usize;
    let entry = loop {
        assert!(cursor < end, "Keep.txt missing from decoded INDX");
        let len = usize::from(word(bytes, cursor + 8));
        assert!(len >= 16 && cursor + len <= end);
        let name = cursor + 16 + 66;
        if name + existing.len() <= cursor + len && bytes[name..name + existing.len()] == existing {
            break bytes[cursor..cursor + len].to_vec();
        }
        cursor += len;
    };
    let mut stale = entry;
    let sequence = word(&stale, 6);
    put16(&mut stale, 6, if sequence == 1 { 2 } else { 1 });
    stale[82..82 + ghost.len()].copy_from_slice(&ghost);
    bytes.copy_within(cursor..end, cursor + stale.len());
    bytes[cursor..cursor + stale.len()].copy_from_slice(&stale);
    put32(bytes, 28, (end + stale.len() - 24) as u32);
    protect(bytes, usa);
    fs::write(path, disk).unwrap();
}

fn attribute_list_entry(kind: u32, vcn: u64, target: u64, attribute_id: u16) -> [u8; 32] {
    let mut entry = [0; 32];
    put32(&mut entry, 0, kind);
    put16(&mut entry, 4, 32);
    put64(&mut entry, 8, vcn);
    put64(&mut entry, 16, target);
    put16(&mut entry, 24, attribute_id);
    entry
}

pub fn move_mft_bitmap(path: &Path, split: bool, stale_extension: bool) {
    let mut disk = fs::read(path).unwrap();
    let bitmap = [0x2b, 0x05]; // Includes allocated extension record 1.
    let mut first_extent = nonresident(0xb0, "", 7, 1);
    for field in [40, 48, 56] {
        put64(&mut first_extent, field, (2 * CLUSTER) as u64);
    }
    let mut second_extent = nonresident(0xb0, "", 9, 1);
    put64(&mut second_extent, 16, 1);
    put64(&mut second_extent, 24, 1);
    for field in [40, 48, 56] {
        put64(&mut second_extent, field, 0); // Only the first extent has sizes.
    }
    let extension_ref = reference(1, if stale_extension { 8 } else { 7 });
    let mut entries = Vec::new();
    entries.extend(attribute_list_entry(0x80, 0, reference(0, 1), 1));
    if split {
        entries.extend(attribute_list_entry(0xb0, 0, reference(0, 1), 2));
    }
    entries.extend(attribute_list_entry(
        0xb0,
        u64::from(split),
        extension_ref,
        0,
    ));
    let list = if split {
        let mut list = nonresident(0x20, "", 11, 1);
        for field in [48, 56] {
            put64(&mut list, field, entries.len() as u64);
        }
        disk[11 * CLUSTER..11 * CLUSTER + entries.len()].copy_from_slice(&entries);
        list
    } else {
        resident(0x20, "", &entries)
    };
    let mut attrs = vec![list, nonresident(0x80, "", 1, 4)];
    if split {
        attrs.push(first_extent);
        disk[7 * CLUSTER..7 * CLUSTER + 2].copy_from_slice(&bitmap);
    }
    disk[MFT..MFT + 2 * RECORD].fill(0);
    record(&mut disk, 0, 1, IN_USE, &attrs);
    let extension = if split {
        second_extent
    } else {
        resident(0xb0, "", &bitmap)
    };
    record(&mut disk, 1, 7, IN_USE, &[extension]);
    let raw = &mut disk[MFT + RECORD..MFT + 2 * RECORD];
    put64(raw, 32, reference(0, 1));
    fs::write(path, disk).unwrap();
}

pub fn remove_mft_bitmap(path: &Path) {
    let mut disk = fs::read(path).unwrap();
    disk[MFT..MFT + RECORD].fill(0);
    record(&mut disk, 0, 1, IN_USE, &[nonresident(0x80, "", 1, 4)]);
    fs::write(path, disk).unwrap();
}

pub fn use_legacy_mft_extension_header(path: &Path) {
    let mut disk = fs::read(path).unwrap();
    let raw = &mut disk[MFT + RECORD..MFT + 2 * RECORD];
    for sector in 1..=2 {
        let original =
            u16::from_le_bytes(raw[48 + sector * 2..50 + sector * 2].try_into().unwrap());
        put16(raw, sector * 512 - 2, original);
    }
    let used = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
    raw.copy_within(56..used, 48);
    raw[used - 8..used].fill(0);
    put16(raw, 20, 48);
    put32(raw, 24, (used - 8) as u32);
    protect(raw, 42);
    fs::write(path, disk).unwrap();
}

pub fn mark_reused_record_unused(path: &Path) {
    let mut disk = fs::read(path).unwrap();
    let raw = &mut disk[MFT + 10 * RECORD..MFT + 11 * RECORD];
    put16(raw, 18, 0);
    put16(raw, 22, 0);
    fs::write(path, disk).unwrap();
}

pub fn sole_stale_link_to_reserved_record(path: &Path, stale: bool) {
    let mut disk = fs::read(path).unwrap();
    let block = &mut disk[INDEX..INDEX + CLUSTER];
    block.fill(0);
    block[..4].copy_from_slice(b"INDX");
    node(
        &mut block[24..],
        40,
        &[entry(10, if stale { 1 } else { 2 }, "._sample.mkv")],
        None,
    );
    protect(block, 40);
    // The MFT bitmap still owns record 10. Record 8 has no role in this directory.
    disk[MFT + 56 + 72 + 24 + 1] = 0x04;
    disk[MFT + 8 * RECORD..MFT + 9 * RECORD].fill(0);
    disk[MFT + 10 * RECORD..MFT + 11 * RECORD].fill(0);
    record(
        &mut disk,
        10,
        2,
        0,
        &[
            resident(0x30, "", &filename("._sample.mkv")),
            nonresident(0x80, "", 10, 1),
        ],
    );
    put16(&mut disk, MFT + 10 * RECORD + 18, 0);
    disk[10 * CLUSTER..10 * CLUSTER + 9].copy_from_slice(b"keep data");
    fs::write(path, disk).unwrap();
}

#[allow(dead_code)]
pub fn volume_check_image(path: &Path, dirty: bool, pending_log: bool, conflicts: bool) -> Vec<u8> {
    volume_check_image_with_missing(path, dirty, pending_log, conflicts, false)
}

pub fn volume_check_image_with_missing(
    path: &Path,
    dirty: bool,
    pending_log: bool,
    conflicts: bool,
    missing: bool,
) -> Vec<u8> {
    let mut disk = image(path, true, false, missing);
    disk[MFT + 56 + 72 + 24] = 0x6f;
    put64(&mut disk, 56, 5);
    if conflicts {
        // Slot 8 is live but the MFT bitmap says it is free. Slot 10 is the reverse.
        disk[MFT + 56 + 72 + 25] = 0x04;
        put16(&mut disk, MFT + 10 * RECORD + 22, 0);
        record(
            &mut disk,
            8,
            4,
            IN_USE,
            &[
                resident(0x30, "", &filename("Keep.txt")),
                nonresident(0x80, "", 10, 1),
            ],
        );
        disk[MFT + 10 * RECORD..MFT + 11 * RECORD].fill(0);
        record(
            &mut disk,
            10,
            2,
            0,
            &[
                resident(0x30, "", &filename("Other.txt")),
                nonresident(0x80, "", 10, 1),
            ],
        );
    }
    // Mirror records 0 through 3; LogFile currently has two 4 KiB pages.
    record(&mut disk, 1, 1, IN_USE, &[nonresident(0x80, "", 5, 1)]);
    record(&mut disk, 2, 2, IN_USE, &[nonresident(0x80, "", 7, 2)]);
    let mut flags = [0; 12];
    flags[8] = 3;
    flags[9] = 1;
    flags[10] = u8::from(dirty);
    record(&mut disk, 3, 3, IN_USE, &[resident(0x70, "", &flags)]);
    // Cluster 0 is reserved for boot, clusters 1-4 for MFT, 5 mirror, 6 INDX, 7-8 log.
    let bits = if conflicts {
        [0xff, 0x83]
    } else {
        [0xff, 0x81]
    };
    record(&mut disk, 6, 6, IN_USE, &[resident(0x80, "", &bits)]);
    disk.copy_within(MFT..MFT + CLUSTER, 5 * CLUSTER);
    disk[7 * CLUSTER..9 * CLUSTER].fill(0xff);
    if pending_log {
        for slot in 7..9 {
            let page = &mut disk[slot * CLUSTER..(slot + 1) * CLUSTER];
            page.fill(0);
            page[..4].copy_from_slice(b"RSTR");
            put32(page, 16, CLUSTER as u32);
            put32(page, 20, CLUSTER as u32);
            put16(page, 24, 56);
            put16(page, 26, 1);
            put16(page, 28, 1);
            put64(page, 56, slot as u64);
            put16(page, 64, 1);
            put16(page, 66, 0xffff);
            put16(page, 68, 0);
            put16(page, 70, 0);
            put16(page, 76, 208);
            put16(page, 78, 48);
            put64(page, 80, 2 * CLUSTER as u64);
            protect(page, 32);
        }
    }
    fs::write(path, &disk).unwrap();
    disk
}

#[allow(dead_code)]
pub fn add_unlisted_cluster_claim(path: &Path) {
    let mut disk = fs::read(path).unwrap();
    // Slot 8 is clear in the MFT bitmap. Its FILE header and data run still
    // claim the MFT cluster containing the root directory's FILE record.
    record(&mut disk, 8, 4, IN_USE, &[nonresident(0x80, "", 2, 1)]);
    fs::write(path, disk).unwrap();
}

#[allow(dead_code)]
pub fn split_recovery_file(path: &Path, stale_extension: bool) {
    let mut disk = volume_check_image(path, false, false, false);
    let base = reference(8, 4);
    let ext = reference(9, 2);
    let mut list = Vec::new();
    list.extend_from_slice(&attribute_list_entry(0x80, 0, base, 1));
    list.extend_from_slice(&attribute_list_entry(
        0x80,
        1,
        if stale_extension {
            reference(9, 1)
        } else {
            ext
        },
        0,
    ));
    let mut first = nonresident(0x80, "", 10, 1);
    for field in [40, 48, 56] {
        put64(&mut first, field, 2 * CLUSTER as u64);
    }
    record(
        &mut disk,
        8,
        4,
        IN_USE,
        &[
            resident(0x30, "", &filename("Keep.txt")),
            first,
            resident(0x20, "", &list),
        ],
    );
    let mut second = nonresident(0x80, "", 11, 1);
    put64(&mut second, 16, 1);
    put64(&mut second, 24, 1);
    record(&mut disk, 9, 2, IN_USE, &[second]);
    put64(&mut disk, MFT + 9 * RECORD + 32, base);
    disk[MFT + 56 + 72 + 25] |= 2;
    disk[10 * CLUSTER..11 * CLUSTER].fill(b'A');
    disk[11 * CLUSTER..12 * CLUSTER].fill(b'B');
    fs::write(path, disk).unwrap();
}

#[allow(dead_code)]
pub fn damaged_mft_runs(path: &Path, complete: bool) -> Vec<u8> {
    let mut disk = volume_check_image(path, false, false, false);
    if complete {
        // A live FILE record independently identifies the last MFT cluster.
        record(&mut disk, 12, 1, IN_USE, &[]);
        disk[MFT + 56 + 72 + 25] |= 1 << 4;
        disk.copy_within(MFT..MFT + CLUSTER, 5 * CLUSTER);
    }
    for offset in [MFT, 5 * CLUSTER] {
        disk[offset + 56 + 65] = 3;
    }
    fs::write(path, &disk).unwrap();
    disk
}

#[allow(dead_code)]
pub fn move_directory_index_to_extension(path: &Path) {
    let mut disk = volume_check_image(path, false, false, false);
    // Extend the image to 64 clusters so record 10 can hold a real $UpCase table.
    disk.resize(64 * CLUSTER, 0);
    let sectors = (64 * CLUSTER / 512) as u64;
    put64(&mut disk, 40, sectors - 1);
    let mut upcase = vec![0u8; 32 * CLUSTER];
    for unit in 0..=u16::MAX as usize {
        let value = if (b'a' as usize..=b'z' as usize).contains(&unit) {
            unit as u16 - 32
        } else {
            unit as u16
        };
        put16(&mut upcase, unit * 2, value);
    }
    disk[20 * CLUSTER..52 * CLUSTER].copy_from_slice(&upcase);
    record(&mut disk, 10, 2, IN_USE, &[nonresident(0x80, "", 20, 32)]);
    let mut volume_bitmap = vec![0u8; 8];
    volume_bitmap[0] = 0xff;
    volume_bitmap[1] = 0x01;
    for cluster in 20..52 {
        volume_bitmap[cluster / 8] |= 1 << (cluster % 8);
    }
    record(
        &mut disk,
        6,
        6,
        IN_USE,
        &[resident(0x80, "", &volume_bitmap)],
    );

    // Move record 5's $I30 INDEX_ALLOCATION and BITMAP into extension record 11.
    record(
        &mut disk,
        11,
        1,
        IN_USE,
        &[
            nonresident(0xa0, "$I30", (INDEX / CLUSTER) as u8, 1),
            resident(0xb0, "$I30", &[1]),
        ],
    );
    let base_ref = reference(5, 5);
    put64(&mut disk, MFT + 11 * RECORD + 32, base_ref);
    let named_entry = |kind: u32, target: u64, attribute_id: u16| -> Vec<u8> {
        let mut entry = vec![0u8; 40];
        put32(&mut entry, 0, kind);
        put16(&mut entry, 4, 40);
        entry[6] = 4;
        entry[7] = 32;
        put64(&mut entry, 8, 0);
        put64(&mut entry, 16, target);
        put16(&mut entry, 24, attribute_id);
        for (i, unit) in "$I30".encode_utf16().enumerate() {
            put16(&mut entry, 32 + i * 2, unit);
        }
        entry
    };
    let mut list = Vec::new();
    list.extend_from_slice(&named_entry(0x90, base_ref, 1));
    list.extend_from_slice(&named_entry(0xa0, reference(11, 1), 0));
    list.extend_from_slice(&named_entry(0xb0, reference(11, 1), 1));
    let raw = &disk[MFT + 5 * RECORD..MFT + 6 * RECORD];
    let root_data = {
        let word = |pos: usize| u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap());
        let dword = |pos: usize| u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        let attr = 56usize;
        let resident_off = usize::from(word(attr + 20));
        let len = dword(attr + 16) as usize;
        raw[attr + resident_off..attr + resident_off + len].to_vec()
    };
    record(
        &mut disk,
        5,
        5,
        IN_USE | 2,
        &[
            resident(0x20, "", &list),
            resident(0x90, "$I30", &root_data),
        ],
    );
    // Mark MFT record 11 allocated in the MFT bitmap (record 0 and mirror).
    disk[MFT + 56 + 72 + 25] |= 0x08;
    disk[5 * CLUSTER + 56 + 72 + 25] |= 0x08;
    write_backup_sector(&mut disk);
    fs::write(path, &disk).unwrap();
}
