#!/usr/bin/env python3
"""Validate restricted/malformed inputs against Windows NTFS behaviour.

Builds mutated copies of a Windows-created NTFS fixture for each restriction
introduced from ntfs-3g verification (boot/geometry encodings, MFT mirror
placement, opt-in backup boot sector, unordered attributes, unordered index entries)
and checks two things:

  1. our binary rejects/reports the input (tool expectations), and
  2. Windows itself rejects/detects the volume when attached through the
     conformance oracle (chkdsk nonzero, volume unavailable, or golden files
     unreadable). Cases Windows tolerates are reported as tolerated rather
     than treated as a tool failure.

Run on a Windows runner for the Windows oracle. On other platforms the script
still validates the tool-side expectations with --oracle-script omitted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

CONFORMANCE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CONFORMANCE_DIR))
import faults  # noqa: E402

UPDATE_STRIDE = 512


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


class MutationError(Exception):
    pass


# ---------------------------------------------------------------------------
# Mutations


def patch_boot_bytes(path: Path, changes: list[tuple[int, bytes]], sync_backup: bool = True):
    data = bytearray(path.read_bytes())
    boot = faults.Boot(data)
    for offset, value in changes:
        data[offset : offset + len(value)] = value
    if sync_backup:
        backup_offset = boot.total_sectors * boot.bytes_per_sector
        if backup_offset + boot.bytes_per_sector <= len(data):
            data[backup_offset : backup_offset + boot.bytes_per_sector] = data[
                : boot.bytes_per_sector
            ]
    path.write_bytes(data)


def mutate_spc(byte: int):
    def apply(path: Path):
        patch_boot_bytes(path, [(0x0D, bytes([byte & 0xFF]))])

    return apply


def mutate_mft_record_size(raw: int):
    def apply(path: Path):
        patch_boot_bytes(path, [(0x40, bytes([raw & 0xFF]))])

    return apply


def mutate_index_record_size(raw: int):
    def apply(path: Path):
        patch_boot_bytes(path, [(0x44, bytes([raw & 0xFF]))])

    return apply


def mutate_mirror(kind: str):
    def apply(path: Path):
        data = bytearray(path.read_bytes())
        boot = faults.Boot(data)
        cluster = boot.cluster_size
        clusters = boot.total_sectors // boot.sectors_per_cluster
        if kind == "zero":
            value = 0
        elif kind == "same-as-mft":
            value = boot.mft_lcn
        elif kind == "out-of-range":
            value = clusters
        elif kind == "max":
            value = 0xFFFF_FFFF_FFFF_FFFF
        else:
            raise MutationError(f"unknown mirror kind {kind}")
        patch_boot_bytes(path, [(0x38, struct.pack("<Q", value))])

    return apply


def mutate_backup_corrupt(path: Path):
    data = bytearray(path.read_bytes())
    boot = faults.Boot(data)
    offset = boot.total_sectors * boot.bytes_per_sector
    if offset >= len(data):
        raise MutationError("backup boot sector outside image")
    data[offset] ^= 0xFF
    path.write_bytes(data)


def mutate_backup_truncated(path: Path):
    data = bytearray(path.read_bytes())
    boot = faults.Boot(data)
    offset = boot.total_sectors * boot.bytes_per_sector
    if offset >= len(data):
        raise MutationError("backup boot sector outside image")
    path.write_bytes(data[:offset])


def find_record_with_name(volume: faults.Volume, name: str):
    max_records = (len(volume.data) - volume.mft_offset()) // volume.boot.record_size
    for number in range(16, min(max_records, 1024)):
        try:
            record = volume.load_record(number)
        except faults.NtfsError:
            continue
        if not (u16(record.decoded, 0x16) & 1):
            continue
        for attr in record.attributes():
            if attr["type"] == 0x30 and not attr["nonresident"]:
                value = record.resident_value(attr)
                length = value[64]
                text = value[66 : 66 + 2 * length].decode("utf-16-le", errors="replace")
                if text.lower() == name.lower():
                    return number, record
    raise MutationError(f"MFT record named {name!r} not found")


def mutate_unordered_attributes(path: Path):
    data = bytearray(path.read_bytes())
    volume = faults.Volume(data)
    number, record = find_record_with_name(volume, "Hello.txt")
    attrs = list(record.attributes())
    if len(attrs) < 2 or attrs[0]["type"] == attrs[1]["type"]:
        raise MutationError("Hello.txt record has no two differing attribute types")
    first, second = attrs[0], attrs[1]
    if first["pos"] + first["len"] != second["pos"]:
        raise MutationError("first two attributes are not adjacent")
    start = first["pos"]
    first_bytes = bytes(record.decoded[start : start + first["len"]])
    second_bytes = bytes(record.decoded[start + first["len"] : start + first["len"] + second["len"]])
    record.decoded[start : start + len(second_bytes)] = second_bytes
    record.decoded[start + len(second_bytes) : start + len(second_bytes) + len(first_bytes)] = first_bytes
    volume.store_record(number, record)
    path.write_bytes(data)
    return {"record": number, "first": hex(first["type"]), "second": hex(second["type"])}


def unseal_indx(block: bytearray):
    usa = u16(block, 4)
    count = u16(block, 6)
    sectors = len(block) // UPDATE_STRIDE
    if count != sectors + 1 or usa + count * 2 > len(block):
        raise MutationError(f"invalid INDX update sequence count {count} for {len(block)}")
    usn = bytes(block[usa : usa + 2])
    for index in range(1, count):
        tail = index * UPDATE_STRIDE - 2
        if bytes(block[tail : tail + 2]) != usn:
            raise MutationError(f"INDX fixup mismatch in sector {index}")
        block[tail : tail + 2] = block[usa + 2 * index : usa + 2 * index + 2]
    return bytes(usn), usa


def seal_indx(block: bytearray, usn: bytes, usa: int):
    count = len(block) // UPDATE_STRIDE + 1
    for index in range(1, count):
        tail = index * UPDATE_STRIDE - 2
        block[usa + 2 * index : usa + 2 * index + 2] = block[tail : tail + 2]
        block[tail : tail + 2] = usn


def directory_allocation(volume: faults.Volume, number: int):
    try:
        record = volume.load_record(number)
    except faults.NtfsError:
        return None
    flags = u16(record.decoded, 0x16)
    if not (flags & 1) or not (flags & 2):
        return None
    attrs = list(record.attributes())
    allocation = next(
        (
            attr
            for attr in attrs
            if attr["type"] == 0xA0 and attr["nonresident"] and attr["name"] == "$I30"
        ),
        None,
    )
    if allocation is None:
        return None
    runs = record.runs(allocation)
    if not runs:
        return None
    return record, runs


def find_directory_index_block(volume: faults.Volume):
    # Prefer the multi-block "Many" directory created by the Windows fixture.
    try:
        number, _ = find_record_with_name(volume, "Many")
        found = directory_allocation(volume, number)
        if found is not None:
            return number, found[0], found[1]
    except MutationError:
        pass
    max_records = (len(volume.data) - volume.mft_offset()) // volume.boot.record_size
    for number in range(16, min(max_records, 1024)):
        found = directory_allocation(volume, number)
        if found is not None:
            return number, found[0], found[1]
    raise MutationError("no directory with a non-resident $I30 index allocation found")


def mutate_unordered_index(path: Path):
    data = bytearray(path.read_bytes())
    volume = faults.Volume(data)
    number, _record, runs = find_directory_index_block(volume)
    lcn, count = runs[0]
    raw_index_record = struct.unpack_from("<b", volume.data, 0x44)[0]
    if raw_index_record < 0:
        block_size = 1 << (-raw_index_record)
    else:
        block_size = raw_index_record * volume.boot.cluster_size
    if count < 1 or block_size > volume.boot.cluster_size:
        raise MutationError("unsupported first index run geometry")
    offset = lcn * volume.boot.cluster_size
    block = bytearray(data[offset : offset + block_size])
    if len(block) != block_size or block[:4] != b"INDX":
        raise MutationError("first index block has no INDX signature")
    usn, usa = unseal_indx(block)
    entries_offset = u32(block, 24)
    end = u32(block, 28)
    node_flags = block[36]
    if node_flags != 0:
        raise MutationError(f"first index block is not a leaf (flags {node_flags})")
    start = 24 + entries_offset
    stop = 24 + end
    entries = []
    terminal = None
    cursor = start
    while cursor < stop:
        size = u16(block, cursor + 8)
        entry_flags = u16(block, cursor + 12)
        if size < 16 or cursor + size > stop:
            raise MutationError("invalid index entry bounds")
        chunk = bytes(block[cursor : cursor + size])
        if entry_flags & 2:
            terminal = chunk
            break
        entries.append(chunk)
        cursor += size
    if terminal is None or not entries:
        raise MutationError("index leaf has no reversible entries")
    entries.reverse()
    out = start
    for chunk in entries:
        block[out : out + len(chunk)] = chunk
        out += len(chunk)
    block[out : out + len(terminal)] = terminal
    out += len(terminal)
    struct.pack_into("<I", block, 28, out - 24)
    seal_indx(block, usn, usa)
    data[offset : offset + block_size] = block
    path.write_bytes(data)
    return {"record": number, "lcn": lcn, "reversed_entries": len(entries)}


# ---------------------------------------------------------------------------
# Cases


def build_cases():
    cases = []
    # Every byte value rejected by the new parser / volume geometry that the
    # previous parser accepted (0..255 minus valid direct/encoded values).
    for spc in [0, 3, 5, 7, 15, 129, 200, 239, 240, 243, 254, 255]:
        cases.append(
            {
                "name": f"spc-{spc}",
                "category": "boot_geometry",
                "description": f"sectors_per_cluster byte {spc}",
                "mutate": mutate_spc(spc),
                "tool_exit": 1,
                "tool_error_contains": ["invalid sectors per cluster", "invalid NTFS volume geometry"],
            }
        )
    for raw in [0, 3, 127, -3, -8, 64]:
        cases.append(
            {
                "name": f"mft-record-size-{raw}",
                "category": "record_geometry",
                "description": f"MFT record size encoding {raw}",
                "mutate": mutate_mft_record_size(raw),
                "tool_exit": 1,
                "tool_error_contains": ["invalid mft record size", "unsupported NTFS record geometry"],
            }
        )
    for raw in [0, -3, -31]:
        cases.append(
            {
                "name": f"index-record-size-{raw}",
                "category": "record_geometry",
                "description": f"index record size encoding {raw}",
                "mutate": mutate_index_record_size(raw),
                "tool_exit": 1,
                "tool_error_contains": ["invalid index record size", "unsupported NTFS record geometry"],
            }
        )
    for kind in ["zero", "same-as-mft", "out-of-range", "max"]:
        cases.append(
            {
                "name": f"mirror-{kind}",
                "category": "mirror_placement",
                "description": f"$MFTMirr boot cluster field {kind}",
                "mutate": mutate_mirror(kind),
                "tool_exit": 1,
                "tool_error_contains": ["invalid NTFS volume geometry"],
            }
        )
    cases.append(
        {
            "name": "backup-boot-corrupt",
            "category": "backup_boot_opt_in",
            "description": "flip a byte in the backup boot sector (opt-in flag)",
            "mutate": mutate_backup_corrupt,
            "tool_args": ["--check-backup-boot"],
            "tool_exit": 2,
            "tool_findings": ["backup_boot_sector_mismatch"],
        }
    )
    cases.append(
        {
            "name": "backup-boot-truncated",
            "category": "backup_boot_opt_in",
            "description": "truncate the image at the backup boot sector (opt-in flag)",
            "mutate": mutate_backup_truncated,
            "tool_args": ["--check-backup-boot"],
            "tool_exit": 2,
            "tool_findings": ["backup_boot_sector_mismatch"],
        }
    )
    cases.append(
        {
            "name": "unordered-mft-attributes",
            "category": "attribute_order",
            "description": "swap the first two attributes of a Windows file record",
            "mutate": mutate_unordered_attributes,
            "tool_exit": 2,
            "tool_findings": ["unordered_mft_attributes"],
        }
    )
    cases.append(
        {
            "name": "unordered-index-entries",
            "category": "index_order",
            "description": "reverse the keys of the first allocated directory index leaf",
            "mutate": mutate_unordered_index,
            "tool_exit": 2,
            "tool_findings": ["unordered_index_entry"],
        }
    )
    return cases


# ---------------------------------------------------------------------------
# Runner


def run_command(command: list[str], timeout: int = 600):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    return result


def check_tool(binary: Path, image: Path, case: dict):
    result = run_command(
        [
            str(binary),
            "fsck",
            "--check",
            "--json",
            *case.get("tool_args", []),
            str(image),
        ]
    )
    findings = []
    try:
        report = json.loads(result.stdout)
        findings = sorted(report.get("finding_counts", {}).keys())
    except json.JSONDecodeError:
        report = None
    ok = result.returncode == case["tool_exit"]
    if "tool_findings" in case:
        ok = ok and all(kind in findings for kind in case["tool_findings"])
    if "tool_error_contains" in case:
        error = result.stderr + result.stdout
        ok = ok and any(needle in error for needle in case["tool_error_contains"])
    return {
        "passed": ok,
        "exit": result.returncode,
        "findings": findings,
        "stdout_tail": result.stdout[-600:],
        "stderr_tail": result.stderr[-600:],
    }


def check_windows(oracle: Path, image: Path, manifest: Path, work: Path):
    out = work / "oracle.json"
    result = run_command(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(oracle),
            "-Image",
            str(image),
            "-Manifest",
            str(manifest),
            "-OutJson",
            str(out),
        ],
        timeout=900,
    )
    if not out.exists():
        return {
            "ran": False,
            "error": f"oracle produced no result (exit {result.returncode}): {result.stderr[-400:]}",
            "windows_failure": None,
        }
    evidence = json.loads(out.read_text(encoding="utf-8-sig"))
    if evidence.get("error"):
        return {"ran": False, "error": evidence["error"], "windows_failure": None}
    files_ok = bool(evidence.get("files_ok"))
    chkdsk_exit = evidence.get("chkdsk_exit")
    windows_failure = (chkdsk_exit != 0) or (not files_ok)
    return {
        "ran": True,
        "windows_failure": windows_failure,
        "chkdsk_exit": chkdsk_exit,
        "dirty_before": evidence.get("dirty_before"),
        "files_ok": files_ok,
        "checked": evidence.get("checked"),
        "missing": evidence.get("missing", [])[:5],
        "mismatched": evidence.get("mismatched", [])[:5],
        "chkdsk_output_tail": (evidence.get("chkdsk_output") or "")[-500:],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--base", default="windows-s512-c4k")
    parser.add_argument("--oracle-script", default=None)
    parser.add_argument("--report", required=True)
    parser.add_argument("--filter", default=None)
    args = parser.parse_args()

    fixtures = Path(args.fixtures).resolve()
    binary = Path(args.binary).resolve()
    manifest_path = fixtures / f"manifest-{args.base}.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_image = fixtures / manifest["image"]
    if not base_image.exists():
        print(f"base image missing: {base_image}", file=sys.stderr)
        return 2
    oracle = Path(args.oracle_script).resolve() if args.oracle_script else None
    if oracle and not oracle.exists():
        print(f"oracle script missing: {oracle}", file=sys.stderr)
        return 2

    cases = build_cases()
    if args.filter:
        cases = [case for case in cases if args.filter in case["name"]]

    results = []
    work_root = Path(tempfile.mkdtemp(prefix="ntfs-restrictions-"))
    try:
        for case in cases:
            case_dir = work_root / case["name"]
            case_dir.mkdir(parents=True, exist_ok=True)
            image = case_dir / manifest["image"]
            shutil.copyfile(base_image, image)
            details = {}
            try:
                mutation = case["mutate"](image)
                if isinstance(mutation, dict):
                    details = mutation
            except Exception as error:  # noqa: BLE001
                results.append(
                    {
                        "name": case["name"],
                        "category": case["category"],
                        "description": case["description"],
                        "mutation": details,
                        "status": "harness_error",
                        "error": f"mutation failed: {error}",
                    }
                )
                print(f"[ERROR] {case['name']}: {error}")
                continue

            tool = check_tool(binary, image, case)
            entry = {
                "name": case["name"],
                "category": case["category"],
                "description": case["description"],
                "mutation": details,
                "tool": tool,
            }
            if oracle is not None:
                windows = check_windows(oracle, image, manifest_path, case_dir)
                entry["windows"] = windows
                if not windows["ran"]:
                    status = "harness_error"
                elif windows["windows_failure"]:
                    status = "windows_rejected" if tool["passed"] else "tool_mismatch"
                else:
                    status = "windows_tolerated" if tool["passed"] else "tool_mismatch"
            else:
                status = "tool_ok" if tool["passed"] else "tool_mismatch"
            entry["status"] = status
            results.append(entry)
            print(f"[{status.upper()}] {case['name']}: tool_exit={tool['exit']}")
    finally:
        shutil.rmtree(work_root, ignore_errors=True)

    summary = {
        "total": len(results),
        "windows_rejected": sum(1 for r in results if r["status"] == "windows_rejected"),
        "windows_tolerated": sum(1 for r in results if r["status"] == "windows_tolerated"),
        "tool_ok": sum(1 for r in results if r["status"] == "tool_ok"),
        "tool_mismatch": sum(1 for r in results if r["status"] == "tool_mismatch"),
        "harness_error": sum(1 for r in results if r["status"] == "harness_error"),
    }
    report = {
        "base": args.base,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "manifest_files": len(manifest.get("files", {})),
        "summary": summary,
        "results": results,
    }
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if summary["harness_error"] == 0 and summary["tool_mismatch"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
