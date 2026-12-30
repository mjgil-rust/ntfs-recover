#!/usr/bin/env python3
"""Independent NTFS byte-level fault injector for conformance fixtures.

This module intentionally does not import or link the Rust implementation.
It parses only the boot sector, MFT record headers, resident attribute
headers, and non-resident runlists needed to apply deterministic, minimal
corruptions to real NTFS images created by mkntfs (Linux/macOS) or Windows.

Usage:
  faults.py inspect <image>
  faults.py list
  faults.py inject <fault> <source-image> <destination-image>

Exit status is 0 on success and 1 on a rejected/unsupported image.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

FAULTS = (
    "dirty",
    "stale_mirror",
    "claimed_unmarked",
    "unclaimed_marked",
    "bad_fixup",
)

VOLUME_INFORMATION = 0x70
# NTFS protects MFT records in fixed 512-byte update strides regardless of
# the volume sector size (4Kn volumes still use 9 USA entries for 4 KiB).
UPDATE_STRIDE = 512
ATTR_DATA = 0x80
ATTR_END = 0xFFFFFFFF


class NtfsError(Exception):
    pass


def u16(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


class Boot:
    def __init__(self, data: bytes | bytearray):
        if len(data) < 512 or data[3:7] != b"NTFS":
            raise NtfsError("not an NTFS volume image (missing NTFS oem id)")
        self.bytes_per_sector = u16(data, 0x0B)
        self.sectors_per_cluster = data[0x0D]
        if self.bytes_per_sector not in (512, 4096) or self.sectors_per_cluster == 0:
            raise NtfsError(
                f"unsupported geometry: sector={self.bytes_per_sector} "
                f"spc={self.sectors_per_cluster}"
            )
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.total_sectors = u64(data, 0x28)
        self.mft_lcn = u64(data, 0x30)
        self.mft_mirr_lcn = u64(data, 0x38)
        cpr = struct.unpack_from("<b", data, 0x40)[0]
        if cpr < 0:
            self.record_size = 1 << (-cpr)
        else:
            self.record_size = cpr * self.cluster_size
        if self.record_size < 512 or self.record_size % UPDATE_STRIDE:
            raise NtfsError(f"unsupported MFT record size {self.record_size}")
        self.clusters = self.total_sectors // self.sectors_per_cluster

    def as_dict(self) -> dict:
        return {
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "cluster_size": self.cluster_size,
            "total_sectors": self.total_sectors,
            "clusters": self.clusters,
            "mft_lcn": self.mft_lcn,
            "mft_mirr_lcn": self.mft_mirr_lcn,
            "record_size": self.record_size,
        }


class Record:
    """A decoded (unsealed) MFT record held in memory with its edit helpers."""

    def __init__(self, raw: bytes | bytearray, boot: Boot):
        self.boot = boot
        self.raw = bytes(raw)
        self.decoded, self.usn, self.usa_offset = unseal(raw, UPDATE_STRIDE)

    def save(self) -> bytes:
        return seal(self.decoded, self.usn, self.usa_offset, UPDATE_STRIDE)

    def attributes(self):
        pos = u16(self.decoded, 0x14)
        limit = len(self.decoded)
        while pos + 8 <= limit:
            atype = u32(self.decoded, pos)
            length = u32(self.decoded, pos + 4)
            if atype == ATTR_END or length < 16 or pos + length > limit:
                return
            nonresident = bool(self.decoded[pos + 8] & 1)
            name_len = self.decoded[pos + 9]
            name_off = u16(self.decoded, pos + 10)
            name = ""
            if name_len:
                raw_name = self.decoded[pos + name_off : pos + name_off + name_len * 2]
                name = raw_name.decode("utf-16-le", errors="replace")
            yield {
                "type": atype,
                "pos": pos,
                "len": length,
                "nonresident": nonresident,
                "name": name,
            }
            pos += length

    def find(self, atype: int, name: str = "", nonresident: bool | None = None):
        for attr in self.attributes():
            if attr["type"] != atype or attr["name"] != name:
                continue
            if nonresident is not None and attr["nonresident"] != nonresident:
                continue
            return attr
        return None

    def resident_value(self, attr) -> bytes:
        if attr["nonresident"]:
            raise NtfsError("attribute is not resident")
        content_off = u16(self.decoded, attr["pos"] + 0x14)
        content_len = u32(self.decoded, attr["pos"] + 0x10)
        start = attr["pos"] + content_off
        return bytes(self.decoded[start : start + content_len])

    def runs(self, attr):
        if not attr["nonresident"]:
            raise NtfsError("attribute is not non-resident")
        run_off = u16(self.decoded, attr["pos"] + 0x20)
        start = attr["pos"] + run_off
        end = attr["pos"] + attr["len"]
        return decode_runs(self.decoded[start:end])


def unseal(raw: bytes | bytearray, bps: int):
    if len(raw) % bps:
        raise NtfsError("record is not a multiple of the sector size")
    if raw[:4] != b"FILE":
        raise NtfsError("record signature is not FILE")
    usa_offset = u16(raw, 0x04)
    usa_count = u16(raw, 0x06)
    sectors = len(raw) // bps
    if usa_count != sectors + 1 or usa_offset + usa_count * 2 > len(raw):
        raise NtfsError(
            f"invalid update sequence array: offset={usa_offset} count={usa_count}"
        )
    usn = bytes(raw[usa_offset : usa_offset + 2])
    decoded = bytearray(raw)
    for i in range(1, usa_count):
        tail = i * bps - 2
        entry = raw[usa_offset + i * 2 : usa_offset + i * 2 + 2]
        if raw[tail : tail + 2] != usn:
            raise NtfsError(
                f"fixup mismatch in sector {i}: tail={raw[tail:tail+2].hex()} "
                f"usn={usn.hex()}"
            )
        decoded[tail : tail + 2] = entry
    return decoded, usn, usa_offset


def seal(decoded: bytearray, usn: bytes, usa_offset: int, bps: int) -> bytes:
    sectors = len(decoded) // bps
    if usa_offset + (sectors + 1) * 2 > len(decoded):
        raise NtfsError("update sequence array does not fit record")
    out = bytearray(decoded)
    for i in range(1, sectors + 1):
        tail = i * bps - 2
        out[usa_offset + i * 2 : usa_offset + i * 2 + 2] = decoded[tail : tail + 2]
        out[tail : tail + 2] = usn
    return bytes(out)


def decode_runs(stream: bytes | bytearray) -> list[tuple[int, int]]:
    """Return absolute (lcn, cluster_count) runs; sparse runs raise."""
    runs: list[tuple[int, int]] = []
    lcn = 0
    pos = 0
    while pos < len(stream):
        header = stream[pos]
        if header == 0:
            return runs
        pos += 1
        length_bytes = header & 0x0F
        offset_bytes = header >> 4
        if length_bytes == 0 or length_bytes > 8 or offset_bytes > 8:
            raise NtfsError(f"invalid runlist header {header:#x}")
        if pos + length_bytes + offset_bytes > len(stream):
            raise NtfsError("truncated runlist")
        count = int.from_bytes(stream[pos : pos + length_bytes], "little")
        pos += length_bytes
        delta = 0
        if offset_bytes:
            delta = int.from_bytes(
                stream[pos : pos + offset_bytes], "little", signed=True
            )
            pos += offset_bytes
            lcn += delta
        else:
            raise NtfsError("sparse run in metadata runlist is unsupported")
        if count == 0:
            raise NtfsError("zero-length run")
        runs.append((lcn, count))
    raise NtfsError("runlist has no terminator")


class Volume:
    def __init__(self, data: bytearray):
        self.data = data
        self.boot = Boot(data)

    def mft_offset(self) -> int:
        return self.boot.mft_lcn * self.boot.cluster_size

    def record_offset(self, number: int) -> int:
        return self.mft_offset() + number * self.boot.record_size

    def load_record(self, number: int) -> Record:
        off = self.record_offset(number)
        raw = self.data[off : off + self.boot.record_size]
        if len(raw) != self.boot.record_size:
            raise NtfsError(f"record {number} is past the end of the image")
        return Record(raw, self.boot)

    def store_record(self, number: int, record: Record) -> None:
        off = self.record_offset(number)
        self.data[off : off + self.boot.record_size] = record.save()

    def used_user_record(self) -> int:
        """Return the first in-use MFT record outside the reserved 0..15 range."""
        maximum = min(4096, (len(self.data) - self.mft_offset()) // self.boot.record_size)
        for number in range(16, maximum):
            off = self.record_offset(number)
            head = self.data[off : off + 4]
            if head != b"FILE":
                continue
            flags = u16(self.data, off + 0x16)
            if flags & 1:
                # Confirm this record has a valid fixup before selecting it.
                try:
                    Record(self.data[off : off + self.boot.record_size], self.boot)
                except NtfsError:
                    continue
                return number
        raise NtfsError("no in-use user MFT record found")

    def bitmap_data_runs(self):
        record = self.load_record(6)
        attr = record.find(ATTR_DATA, "", nonresident=True)
        if attr is None:
            raise NtfsError("$Bitmap has no unnamed non-resident DATA attribute")
        return record, attr, record.runs(attr)

    def bitmap_stream_offset(self, logical_byte: int) -> int:
        _record, _attr, runs = self.bitmap_data_runs()
        cluster_size = self.boot.cluster_size
        vcn = logical_byte // cluster_size
        within = logical_byte % cluster_size
        cursor = 0
        for lcn, count in runs:
            if cursor <= vcn < cursor + count:
                return (lcn + (vcn - cursor)) * cluster_size + within
            cursor += count
        raise NtfsError(f"$Bitmap logical byte {logical_byte} is not mapped")

    def bitmap_byte(self, cluster: int) -> int:
        logical = cluster // 8
        return self.data[self.bitmap_stream_offset(logical)]

    def write_bitmap_byte(self, cluster: int, value: int) -> None:
        off = self.bitmap_stream_offset(cluster // 8)
        self.data[off] = value & 0xFF

    def set_bitmap_bit(self, cluster: int, allocated: bool) -> None:
        byte = self.bitmap_byte(cluster)
        mask = 1 << (cluster % 8)
        new = (byte | mask) if allocated else (byte & ~mask)
        if new == byte:
            raise NtfsError(f"bitmap bit for cluster {cluster} already has that value")
        self.write_bitmap_byte(cluster, new)

    def free_cluster_near(self, fraction: float = 0.5) -> int:
        start = max(16, int(self.boot.clusters * fraction))
        for step in range(self.boot.clusters):
            for cluster in (start + step, start - step):
                if 16 <= cluster < self.boot.clusters - 1:
                    if not (self.bitmap_byte(cluster) & (1 << (cluster % 8))):
                        return cluster
        raise NtfsError("no free cluster found")


def inject(fault: str, source: Path, destination: Path) -> dict:
    data = bytearray(source.read_bytes())
    volume = Volume(data)
    details: dict = {"fault": fault}

    if fault == "dirty":
        record = volume.load_record(3)
        attr = record.find(VOLUME_INFORMATION, "", nonresident=False)
        if attr is None:
            raise NtfsError("$Volume record 3 has no resident VOLUME_INFORMATION")
        content_off = u16(record.decoded, attr["pos"] + 0x14)
        flags_pos = attr["pos"] + content_off + 10
        old = u16(record.decoded, flags_pos)
        # Bit 0 is the NTFS dirty flag; 0x0200 is the chkdsk-modified flag
        # that Windows sets alongside it. Set both, as a crashed Windows volume
        # would, so the repair path clears the full 0x0201 mask.
        new = old | 0x0201
        struct.pack_into("<H", record.decoded, flags_pos, new)
        volume.store_record(3, record)
        # Keep $MFTMirr's copy of record 3 consistent so this fault isolates the
        # dirty flag; Windows keeps the mirror of records 0..3 in sync on flush.
        mirror_offset = volume.boot.mft_mirr_lcn * volume.boot.cluster_size
        mirror_record = mirror_offset + 3 * volume.boot.record_size
        if mirror_record + volume.boot.record_size <= len(data):
            try:
                mirrored = Record(
                    data[mirror_record : mirror_record + volume.boot.record_size],
                    volume.boot,
                )
                old_record = Record(record.raw, volume.boot)
            except NtfsError:
                mirrored = None
            if mirrored is not None and mirrored.decoded == old_record.decoded:
                data[mirror_record : mirror_record + volume.boot.record_size] = (
                    volume.data[
                        volume.record_offset(3) : volume.record_offset(3)
                        + volume.boot.record_size
                    ]
                )
        details.update(record=3, old_flags=old, new_flags=new, offset=volume.record_offset(3))

    elif fault == "stale_mirror":
        offset = volume.boot.mft_mirr_lcn * volume.boot.cluster_size
        if offset + 4 > len(data):
            raise NtfsError("$MFTMirr cluster is past the end of the image")
        old = bytes(data[offset : offset + 4])
        data[offset : offset + 4] = b"XXXX"
        details.update(offset=offset, old_signature=old.hex())

    elif fault == "claimed_unmarked":
        record0 = volume.load_record(0)
        attr = record0.find(ATTR_DATA, "", nonresident=True)
        if attr is None:
            raise NtfsError("$MFT record 0 has no unnamed non-resident DATA attribute")
        runs = record0.runs(attr)
        if not runs:
            raise NtfsError("$MFT data runlist is empty")
        lcn, count = runs[0]
        if count < 1:
            raise NtfsError("$MFT first run has zero clusters")
        volume.set_bitmap_bit(lcn, False)
        details.update(cluster=lcn, run_count=count)

    elif fault == "unclaimed_marked":
        cluster = volume.free_cluster_near(0.5)
        volume.set_bitmap_bit(cluster, True)
        details.update(cluster=cluster)

    elif fault == "bad_fixup":
        number = volume.used_user_record()
        offset = volume.record_offset(number)
        tail = offset + UPDATE_STRIDE - 2
        old = bytes(data[tail : tail + 2])
        data[tail] ^= 0xFF
        details.update(
            record=number,
            offset=tail,
            old_tail=old.hex(),
            new_tail=bytes(data[tail : tail + 2]).hex(),
        )

    else:
        raise NtfsError(f"unknown fault {fault!r}; known: {', '.join(FAULTS)}")

    destination.write_bytes(data)
    details["source"] = str(source)
    details["destination"] = str(destination)
    return details


def inspect(path: Path) -> dict:
    data = bytearray(path.read_bytes())
    volume = Volume(data)
    result = {"path": str(path), "boot": volume.boot.as_dict()}
    records = []
    maximum = min(256, (len(data) - volume.mft_offset()) // volume.boot.record_size)
    for number in range(maximum):
        off = volume.record_offset(number)
        if data[off : off + 4] != b"FILE":
            continue
        try:
            record = volume.load_record(number)
        except NtfsError as error:
            records.append({"record": number, "error": str(error)})
            continue
        attrs = []
        for attr in record.attributes():
            entry = {
                "type": hex(attr["type"]),
                "name": attr["name"],
                "nonresident": attr["nonresident"],
                "length": attr["len"],
            }
            if attr["nonresident"]:
                try:
                    entry["runs"] = record.runs(attr)
                except NtfsError as error:
                    entry["runs_error"] = str(error)
            attrs.append(entry)
        records.append({"record": number, "attributes": attrs})
    result["records"] = records
    return result


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "list":
        for fault in FAULTS:
            print(fault)
        return 0
    if len(argv) == 3 and argv[1] == "inspect":
        print(json.dumps(inspect(Path(argv[2])), indent=2))
        return 0
    if len(argv) == 5 and argv[1] == "inject":
        fault = argv[2]
        details = inject(fault, Path(argv[3]), Path(argv[4]))
        print(json.dumps(details))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except NtfsError as error:
        print(f"faults.py: {error}", file=sys.stderr)
        raise SystemExit(1)
