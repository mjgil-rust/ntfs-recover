#!/usr/bin/env python3
"""Create the Linux/macOS (mkntfs + ntfscp) conformance fixture matrix.

Each fixture is a real NTFS partition image populated with deterministic files
and a matching manifest-<name>.json describing golden SHA-256 hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# name, sector size, cluster size, size in MiB
MATRIX = [
    ("linux-s512-c4k", 512, 4096, 32),
    ("linux-s4096-c4k", 4096, 4096, 32),
    ("linux-s512-c64k", 512, 65536, 64),
]

PATTERN_LENGTHS = {
    "Hello.txt": None,  # literal text
    "Medium.bin": 64 * 1024,
    "Big.bin": 1024 * 1024,
}
HELLO = b"rust-ntfs-recover conformance fixture\n"


def find_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for directory in ("/opt/homebrew/sbin", "/usr/local/sbin", "/usr/sbin", "/sbin"):
        candidate = Path(directory) / name
        if candidate.exists():
            return str(candidate)
    raise SystemExit(f"required tool {name!r} was not found")


def pattern(length: int, seed: int) -> bytes:
    """Deterministic non-repeating-looking payload, cheap to generate."""
    block = bytes((i * 31 + seed * 17 + 7) & 0xFF for i in range(4096))
    repeats = (length + len(block) - 1) // len(block)
    return (block * repeats)[:length]


def run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def create_fixture(
    out_dir: Path,
    name: str,
    sector_size: int,
    cluster_size: int,
    size_mib: int,
    payload_dir: Path,
    mkntfs: str,
    ntfscp: str,
) -> dict:
    image = out_dir / f"{name}.img"
    with image.open("wb") as handle:
        handle.truncate(size_mib * 1024 * 1024)

    # Rebuild payloads for every image so we can assert the tool does not
    # depend on residual state from an earlier fixture.
    files: dict[str, str] = {}
    payloads: dict[str, bytes] = {}
    for file_name, length in PATTERN_LENGTHS.items():
        payload = HELLO if length is None else pattern(length, seed=len(file_name) + length)
        payloads[file_name] = payload
        payload_path = payload_dir / file_name
        payload_path.write_bytes(payload)
        files[file_name] = hashlib.sha256(payload).hexdigest()

    mkntfs_output = run(
        [
            mkntfs,
            "-F",
            "-Q",
            "-s",
            str(sector_size),
            "-c",
            str(cluster_size),
            str(image),
        ]
    )
    for file_name in payloads:
        run([ntfscp, str(image), str(payload_dir / file_name), f"/{file_name}"])

    manifest = {
        "name": name,
        "image": image.name,
        "origin": "mkntfs",
        "tool_version": mkntfs_output.splitlines()[0] if mkntfs_output else "mkntfs",
        "sector_size": sector_size,
        "cluster_size": cluster_size,
        "size_bytes": image.stat().st_size,
        "files": files,
        "extract_required": sorted(files),
        "streams": [],
    }
    manifest_path = out_dir / f"manifest-{name}.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="conformance-fixtures")
    parser.add_argument(
        "--only",
        action="append",
        help="only build the named fixture (repeatable)",
    )
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    mkntfs = find_tool("mkntfs")
    ntfscp = find_tool("ntfscp")

    with tempfile.TemporaryDirectory(prefix="ntfs-conformance-payload-") as temp:
        payload_dir = Path(temp)
        for name, sector, cluster, size_mib in MATRIX:
            if args.only and name not in args.only:
                continue
            manifest = create_fixture(
                out_dir, name, sector, cluster, size_mib, payload_dir, mkntfs, ntfscp
            )
            print(
                f"created {manifest['name']}: {manifest['size_bytes']} bytes, "
                f"sector={sector}, cluster={cluster}, files={len(manifest['files'])}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
