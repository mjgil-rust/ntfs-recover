#!/bin/bash
# Stop Mounty, unmount the 2TB partition, run repair-all in place without
# backups, then remount the repaired volume. NTFS-only: never touches OpenMTP.
set -uo pipefail

DEV="/dev/disk4s1"
RAW="/dev/rdisk4s1"
MOUNT_POINT="/Users/malcom/.mounty/2tb"
REPO="/Users/malcom/git/ntfs-recover"
BIN="$REPO/target/release/rust-ntfs-recover"
CACHE="/Users/malcom/ntfs-repair-backups/read-cache-2tb.bin"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="/Users/malcom/ntfs-repair-backups/repair-all-$STAMP.log"
STATUS="/tmp/repair-all-2tb.status"
mkdir -p /Users/malcom/ntfs-repair-backups
exec > >(tee -a "$LOG") 2>&1

echo "START $STAMP" > "$STATUS"
echo "[repair-all] log: $LOG"
if [ "$(id -u)" -ne 0 ]; then
    echo "[repair-all] ERROR: must run as root"
    echo "FAILED not-root" >> "$STATUS"
    exit 1
fi
if [ ! -x "$BIN" ]; then
    echo "[repair-all] ERROR: missing $BIN"
    echo "FAILED missing-binary" >> "$STATUS"
    exit 1
fi

echo "[repair-all] stopping Mounty and unmounting $DEV"
osascript -e 'tell application "Mounty" to quit' >/dev/null 2>&1 || true
pkill -x Mounty 2>/dev/null || true
sleep 1
sync
diskutil unmount "$DEV" >/dev/null 2>&1 || true
for _ in $(seq 1 30); do
    mount | grep -F " on $MOUNT_POINT " >/dev/null 2>&1 || break
    sleep 0.5
done
if mount | grep -F " on $MOUNT_POINT " >/dev/null 2>&1; then
    umount "$MOUNT_POINT" 2>/dev/null || true
    diskutil unmount force "$DEV" >/dev/null 2>&1 || true
    sleep 1
fi
if mount | grep -F " on $MOUNT_POINT " >/dev/null 2>&1; then
    echo "[repair-all] ERROR: could not unmount $MOUNT_POINT"
    echo "FAILED unmount" >> "$STATUS"
    exit 1
fi
echo "UNMOUNTED" >> "$STATUS"

echo "[repair-all] running full in-place repair on $RAW"
"$BIN" repair-all "$RAW" \
    --execute \
    --no-backup \
    --yes-no-backup \
    --allow-unverified-log \
    --allow-partial \
    --cross-link-policy quarantine-copy \
    --release-unclaimed \
    --cache "$CACHE"
RC=$?
echo "REPAIR_RC=$RC" >> "$STATUS"

echo "[repair-all] verifying with fsck --check (cached)"
"$BIN" fsck --check "$RAW" --cache "$CACHE" --json \
    > "/Users/malcom/ntfs-repair-backups/fsck-2tb-$STAMP.json" \
    2> "/Users/malcom/ntfs-repair-backups/fsck-2tb-$STAMP.err"
FSCK_RC=$?
echo "FSCK_RC=$FSCK_RC" >> "$STATUS"

echo "[repair-all] remounting $DEV"
if ! mount | grep -F " on $MOUNT_POINT " >/dev/null 2>&1; then
    mkdir -p "$MOUNT_POINT"
    nohup /opt/homebrew/bin/ntfs-3g \
        -o "volname=2tb,local,negative_vncache,auto_xattr,auto_cache,noatime,windows_names,streams_interface=openxattr,inherit,allow_other,big_writes,uid=501,gid=20" \
        "$DEV" "$MOUNT_POINT" >/dev/null 2>&1 &
    for _ in $(seq 1 80); do
        mount | grep -F " on $MOUNT_POINT " >/dev/null 2>&1 && break
        sleep 0.5
    done
fi
if mount | grep -F " on $MOUNT_POINT " >/dev/null 2>&1; then
    echo "MOUNTED" >> "$STATUS"
    ls -la "$MOUNT_POINT" | head -20
else
    echo "REMOUNT_FAILED" >> "$STATUS"
fi
echo "DONE rc=$RC" >> "$STATUS"
exit "$RC"
