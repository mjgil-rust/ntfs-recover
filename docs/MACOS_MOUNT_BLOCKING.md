# Preventing macOS from mounting an NTFS volume during repair

`repair-all --execute` and every cached scan assume the source volume cannot
change while the tool reads and writes it. On macOS the system can mount an
external volume without any user action, and a mid-run auto-mount both breaks
that assumption and makes the final write refuse to run:

```
Error: unmount the NTFS partition before repairing it
```

(A 2026-12-29 in-place run scanned and planned for ~45 minutes on an unmounted
volume, then hit exactly that error. `log show` showed the trigger:
`diskarbitrationd: Lock notification received - device is unlocked` at
17:30:11, followed by `mounted disk, id = disk5s1, success` at 17:30:15 — macOS
mounted the volume read-only via FSKit on session unlock.)

## What does NOT reliably keep it unmounted

- **`diskutil unmount` alone.** Works until `diskarbitrationd` decides to mount
  the volume again (session unlock/login, USB re-enumeration, or a Finder
  mount request). The volume re-appears read-only at `/Volumes/2tb` (FSKit,
  `fskit`), and the tool's Disk Arbitration claim then fails its
  `ensure_unmounted` check.
- **A polling watcher loop** (`while …; do diskutil unmount; sleep 1; done`).
  Racy: the mount can happen between polls and right before the write-phase
  claim, and each unmount attempt can itself block for a minute if some
  process holds files on the volume (for example an orphaned `find /` keeps
  it busy; `diskarbitrationd` logs `not responding` and the unmount returns
  `EBUSY`/`0xc010`).
- **`caffeinate -dims`** only prevents idle sleep; it does not stop the lock
  screen or the unlock-time auto-mount.
- **Being unmounted at the start of a long run** is not enough for the same
  reason: the unlock auto-mount can happen 40 minutes later, during planning.

## What reliably stops mounts

### 1. Disk Arbitration mount-approval dissenter (`scripts/ntfs-block-mounts.c`)

The public Disk Arbitration API provides a callback invoked whenever a volume
is about to be mounted:

```c
typedef DADissenterRef (*DADiskMountApprovalCallback)(DADiskRef disk, void *ctx);
void DARegisterDiskMountApprovalCallback(DASessionRef session,
                                         CFDictionaryRef match, // NULL = all
                                         DADiskMountApprovalCallback cb,
                                         void *context);
```

Return a `DADissenterRef` to deny the mount, or `NULL` to approve. `diskutil(8)`
documents this behaviour: `mount` may wait for "any Disk Arbitration dissenters
or disk claimers in the system to approve the mount".

`scripts/ntfs-block-mounts.c` implements a tiny helper:

```sh
clang -O2 -framework DiskArbitration -framework CoreFoundation \
    -o ntfs-block-mounts scripts/ntfs-block-mounts.c
sudo ./ntfs-block-mounts B4998090-5A3C-4207-9199-9F79838F6149 2tb
# prints READY and stays running until SIGTERM/SIGINT
```

- Creates a `DASession`, schedules it on a dispatch queue (`dispatch_main`),
  registers a mount-approval callback with match `NULL`.
- In the callback, copies `DADiskCopyDescription` and denies only the target
  volume, matching `kDADiskDescriptionVolumeUUIDKey`,
  `kDADiskDescriptionMediaUUIDKey`, or the volume name (`2tb`). Match by
  media UUID as well as volume UUID because for NTFS/FSKit `storagekitd` can
  report `Volume UUID: None` while the partition/media UUID is present.
- Denies with `DADissenterCreate(kCFAllocatorDefault,
  kDAReturnExclusiveAccess, CFSTR("ntfs-recover holds this volume"))`.
- Approves every other disk, so unrelated mounts still work.

Verified on macOS 27 (real 2 TB NTFS volume): with the helper running,
`diskutil mount /dev/disk5s1` fails with
`Volume 2tb on disk5s1 failed to mount: "ntfs-recover holds this volume"`;
after stopping the helper, `diskutil mount` succeeds (read-only FSKit mount at
`/Volumes/2tb`). Unmount is unaffected: the approval callback only gates
mounts, so `diskutil unmount /dev/disk5s1` still works while it runs.

Script pattern:

1. Start the helper and wait for `READY` **before** unmounting.
2. Unmount the volume (verify no `/dev/diskNsM` mount remains).
3. Keep the helper alive through the scan, planning, writes, and verification;
   abort if it dies (`kill -0`).
4. Kill the helper (and wait) **before** the intentional remount, otherwise
   the approval callback also denies our own `ntfs-3g` mount.
5. Trap `EXIT` to kill the helper so a failed run never leaves mounts blocked.

### 2. Disk Arbitration exclusive claim (built into `repair-all`)

`DADiskClaim` ("Claims the specified disk object for exclusive use") also makes
the disk a "claimer" that mount requests must wait for; the same `diskutil(8)`
text mentions claimers alongside dissenters. `macos_disk::Claim` in this repo
does that:

- `repair-all --execute` on an in-place device now acquires the claim **before
  the preflight scan** (`in_place_claim` in `src/repair_all.rs`, commit
  `d6da66b`) and holds it through planning and writing, so Disk Arbitration
  cannot auto-mount the volume mid-run. It releases and reacquires the claim
  around external journal replay.
- The claim is still validated with `DADiskCopyDescription` /
  `kDADiskDescriptionVolumePathKey` before claiming: if the volume is already
  mounted it fails fast with `unmount the NTFS partition before repairing it`.
- This protects the process that does the repair; the approval-dissenter helper
  additionally protects the window before the tool starts and the time between
  `repair-all` finishing and the script's remount.

### 3. Persistent legacy option: `/etc/fstab` `noauto`

`diskarbitrationd(8)` reads `/etc/fstab` and `fstab(5)` documents the `noauto`
mount option (filesystems "not mounted automatically"). A persistent entry
such as:

```
UUID=B4998090-5A3C-4207-9199-9F79838F6149 none ntfs ro,noauto 0 0
```

is the traditional way to stop a volume being auto-mounted at boot/login, but
it is system-wide and persistent (requires editing `/etc/fstab` via `sudo
vifs` and cleanup afterwards), and it does not prevent a mount requested
explicitly by another process. Prefer the ephemeral approval dissenter for
repair runs.

## Useful diagnostics

```sh
# Observe Disk Arbitration activity system-wide
diskutil activity
# See who mounted/unmounted or dissented
log show --last 2h --style compact \
  --predicate 'process == "diskarbitrationd" OR eventMessage CONTAINS[c] "disk5"'
# Current mounts and whether the target is mounted
mount | grep -E 'disk5|2tb'
```

`diskarbitrationd` logs `<private> not responding` and later a dissenter PID
when an unmount waits on a process; check `ps` for stray commands that walked
the volume (an orphaned `find /` was the cause of one unexplained unmount
failure in this work).

## Current operational script

`~/ntfs-repair-backups/rerun-v9.sh` implements the pattern above: it detects
the `2tb` partition, starts `ntfs-block-mounts` (waiting for `READY`), unmounts,
runs `repair-all --execute … --cache`, runs the cached `fsck --check`, kills
the helper, and remounts via `ntfs-3g` at `~/.mounty/2tb`. Status lines record
`MOUNT_BLOCKER_READY`, `UNMOUNTED`, `REPAIR_RC`, `FSCK_RC` and `MOUNTED`.
