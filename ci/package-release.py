#!/usr/bin/env python3
"""Package and smoke-test a native rust-ntfs-recover release binary."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def smoke(executable, tag):
    reported = subprocess.check_output([str(executable), "--version"], text=True).strip()
    expected_prefix = "rust-ntfs-recover " + tag.removeprefix("v")
    if not reported.startswith(expected_prefix):
        raise SystemExit(
            f"{executable} reports {reported!r}, expected it to start with {expected_prefix!r}"
        )
    if "(revision " not in reported or not reported.endswith(")"):
        raise SystemExit(f"{executable} --version is missing the embedded revision: {reported!r}")

    help_text = subprocess.run(
        [str(executable), "--help"], text=True, capture_output=True
    )
    if help_text.returncode != 0:
        raise SystemExit(f"{executable} --help failed with exit code {help_text.returncode}")
    if "Usage:" not in help_text.stdout:
        raise SystemExit(f"{executable} --help produced unexpected output: {help_text.stdout!r}")

    # A missing/empty volume must fail cleanly (non-zero, no panic/signal).
    with tempfile.TemporaryDirectory() as directory:
        probe = Path(directory) / "not-an-ntfs-image.bin"
        probe.write_bytes(b"")
        result = subprocess.run(
            [str(executable), "fsck", str(probe)], text=True, capture_output=True
        )
        if result.returncode in (0, 101):
            raise SystemExit(
                f"{executable} fsck on an empty file returned {result.returncode}: "
                f"{result.stdout!r} {result.stderr!r}"
            )
        if not (result.stdout or result.stderr).strip():
            raise SystemExit(f"{executable} fsck on an empty file produced no diagnostic output")


def main():
    binary, name, tag = sys.argv[1:4]
    binary = Path(binary)
    dist = Path("dist")
    dist.mkdir(exist_ok=True)
    asset = dist / name
    if name.endswith(".zip"):
        with zipfile.ZipFile(asset, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(binary, binary.name)
    elif name.endswith(".tar.gz"):
        with tarfile.open(asset, "w:gz") as archive:
            archive.add(binary, binary.name)
    else:
        raise SystemExit(f"Unsupported archive format: {name}")

    with tempfile.TemporaryDirectory() as directory:
        executable = Path(directory) / binary.name
        if name.endswith(".zip"):
            with zipfile.ZipFile(asset) as archive:
                executable.write_bytes(archive.read(binary.name))
        else:
            with tarfile.open(asset) as archive:
                with archive.extractfile(binary.name) as packaged:
                    executable.write_bytes(packaged.read())
            executable.chmod(0o755)
        smoke(executable, tag)

    digest = hashlib.sha256(asset.read_bytes()).hexdigest()
    # Write bytes so Windows runners do not translate the newline to CRLF,
    # which would break `sha256sum -c` / `shasum -c` on other platforms.
    (dist / (name + ".sha256")).write_bytes(f"{digest}  {name}\n".encode("ascii"))


if __name__ == "__main__":
    main()
