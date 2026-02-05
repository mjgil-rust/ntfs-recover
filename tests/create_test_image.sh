#!/bin/bash
# Create a small NTFS test image with known files for integration testing.
# Usage: ./create_test_image.sh <output_image_path>

set -e

IMAGE="${1:-/tmp/ntfs_test.img}"
MOUNT_DIR="/tmp/ntfs_test_mount"
SIZE_MB=32

echo "Creating ${SIZE_MB}MB NTFS test image at ${IMAGE}..."

# Create sparse image file.
dd if=/dev/zero of="${IMAGE}" bs=1M count=${SIZE_MB} status=none

# Format as NTFS.
mkfs.ntfs -F -Q -s 512 -c 4096 "${IMAGE}" > /dev/null 2>&1

# Mount and populate.
mkdir -p "${MOUNT_DIR}"
sudo mount -o loop "${IMAGE}" "${MOUNT_DIR}"

# Create test directory structure and files.
sudo mkdir -p "${MOUNT_DIR}/Documents/Reports"
sudo mkdir -p "${MOUNT_DIR}/Photos"
sudo mkdir -p "${MOUNT_DIR}/Music"

# Small text file (resident data — fits in MFT record).
echo "Hello, NTFS recovery!" | sudo tee "${MOUNT_DIR}/readme.txt" > /dev/null

# Medium files.
sudo dd if=/dev/urandom of="${MOUNT_DIR}/Documents/report.bin" bs=1K count=16 status=none
sudo dd if=/dev/urandom of="${MOUNT_DIR}/Documents/Reports/q4_results.dat" bs=1K count=64 status=none

# Photo-like files (with .jpg extension for pattern matching tests).
sudo dd if=/dev/urandom of="${MOUNT_DIR}/Photos/sunset.jpg" bs=1K count=128 status=none
sudo dd if=/dev/urandom of="${MOUNT_DIR}/Photos/cat.jpg" bs=1K count=256 status=none

# Music-like file.
sudo dd if=/dev/urandom of="${MOUNT_DIR}/Music/song.mp3" bs=1K count=512 status=none

# Sync and unmount.
sudo sync
sudo umount "${MOUNT_DIR}"
rmdir "${MOUNT_DIR}" 2>/dev/null || true

echo "Test image created: ${IMAGE}"
echo "Files:"
echo "  /readme.txt (resident, ~23 bytes)"
echo "  /Documents/report.bin (16 KB)"
echo "  /Documents/Reports/q4_results.dat (64 KB)"
echo "  /Photos/sunset.jpg (128 KB)"
echo "  /Photos/cat.jpg (256 KB)"
echo "  /Music/song.mp3 (512 KB)"
