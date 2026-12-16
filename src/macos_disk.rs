//! Disk Arbitration claim and durable writes for an unmounted macOS partition.
use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, NonNull};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};

type Cf = *const c_void;

#[link(name = "DiskArbitration", kind = "framework")]
extern "C" {
    fn DASessionCreate(allocator: Cf) -> Cf;
    fn DASessionSetDispatchQueue(session: Cf, queue: Cf);
    fn DADiskCreateFromBSDName(allocator: Cf, session: Cf, name: *const c_char) -> Cf;
    fn DADiskClaim(
        disk: Cf,
        options: u32,
        release: extern "C" fn(Cf, *mut c_void) -> Cf,
        release_context: *mut c_void,
        callback: extern "C" fn(Cf, Cf, *mut c_void),
        context: *mut c_void,
    );
    fn DADiskUnclaim(disk: Cf);
    fn DADiskCopyDescription(disk: Cf) -> Cf;
    fn DADissenterCreate(allocator: Cf, status: c_int, description: Cf) -> Cf;
    fn DADissenterGetStatus(dissenter: Cf) -> c_int;
    static kDADiskDescriptionVolumePathKey: Cf;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFDictionaryContainsKey(dictionary: Cf, key: Cf) -> u8;
    fn CFRelease(object: Cf);
}

extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: Cf) -> Cf;
    fn dispatch_sync_f(queue: Cf, context: *mut c_void, callback: extern "C" fn(*mut c_void));
    fn dispatch_release(object: Cf);
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
}

struct Owned(NonNull<c_void>);

impl Owned {
    fn new(value: Cf) -> Option<Self> {
        NonNull::new(value.cast_mut()).map(Self)
    }

    fn get(&self) -> Cf {
        self.0.as_ptr()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CFRelease(self.get()) };
    }
}

pub(crate) struct Claim {
    disk: Owned,
    session: Owned,
    queue: Cf,
    status: Box<AtomicI64>,
}

const PENDING: i64 = i64::MAX;

impl Claim {
    pub(crate) fn new(path: &Path) -> Result<Self> {
        // Disk Arbitration uses the block device name for the corresponding raw partition.
        let name = path
            .file_name()
            .context("partition name missing")?
            .as_bytes();
        let block = name.strip_prefix(b"r").unwrap_or(name);
        let name = CString::new(block)?;
        let session = Owned::new(unsafe { DASessionCreate(null()) })
            .context("create Disk Arbitration session")?;
        let disk =
            Owned::new(unsafe { DADiskCreateFromBSDName(null(), session.get(), name.as_ptr()) })
                .context("identify partition in Disk Arbitration")?;
        let queue = unsafe { dispatch_queue_create(c"ntfs-recover.disk-claim".as_ptr(), null()) };
        ensure!(!queue.is_null(), "create Disk Arbitration callback queue");
        let claim = Self {
            disk,
            session,
            queue,
            status: Box::new(AtomicI64::new(PENDING)),
        };
        claim.ensure_unmounted()?;
        unsafe {
            DASessionSetDispatchQueue(claim.session.get(), claim.queue);
            DADiskClaim(
                claim.disk.get(),
                0,
                deny_release,
                std::ptr::null_mut(),
                complete,
                std::ptr::from_ref(claim.status.as_ref()).cast_mut().cast(),
            );
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while claim.status.load(Ordering::Acquire) == PENDING && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        match claim.status.load(Ordering::Acquire) {
            0 => {}
            PENDING => anyhow::bail!("timed out claiming partition with Disk Arbitration"),
            error => anyhow::bail!("exclusive Disk Arbitration claim failed ({error:#x})"),
        }
        claim.ensure_unmounted()?;
        Ok(claim)
    }

    pub(crate) fn ensure_unmounted(&self) -> Result<()> {
        let description = Owned::new(unsafe { DADiskCopyDescription(self.disk.get()) })
            .context("read current partition description")?;
        ensure!(
            unsafe { CFDictionaryContainsKey(description.get(), kDADiskDescriptionVolumePathKey) }
                == 0,
            "unmount the NTFS partition before repairing it"
        );
        Ok(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        unsafe {
            // Drain queued callbacks before dropping their context and releasing
            // the claim. The null queue also stops delivery after a timeout.
            DASessionSetDispatchQueue(self.session.get(), null());
            dispatch_sync_f(self.queue, std::ptr::null_mut(), drain);
            if self.status.load(Ordering::Acquire) == 0 {
                DADiskUnclaim(self.disk.get());
            }
            dispatch_release(self.queue);
        }
    }
}

extern "C" fn drain(_: *mut c_void) {}

extern "C" fn deny_release(_: Cf, _: *mut c_void) -> Cf {
    const DA_RETURN_BUSY: u32 = 0xf8da0002;
    unsafe { DADissenterCreate(null(), DA_RETURN_BUSY as c_int, null()) }
}

extern "C" fn complete(_: Cf, dissenter: Cf, context: *mut c_void) {
    unsafe {
        let result = if dissenter.is_null() {
            0
        } else {
            DADissenterGetStatus(dissenter)
        };
        (*context.cast::<AtomicI64>()).store(i64::from(result), Ordering::Release);
    }
}

pub(crate) fn sync_device(file: &File) -> Result<()> {
    // Darwin sys/disk.h DKIOCSYNCHRONIZECACHE.
    const SYNCHRONIZE_CACHE: c_ulong = 0x20006416;
    if unsafe { ioctl(file.as_raw_fd(), SYNCHRONIZE_CACHE) } == -1 {
        return Err(std::io::Error::last_os_error()).context("flush NTFS device cache");
    }
    Ok(())
}

pub(crate) fn sync_backup(file: &File) -> Result<()> {
    const FULL_FSYNC: c_int = 51;
    if unsafe { fcntl(file.as_raw_fd(), FULL_FSYNC) } == -1 {
        return Err(std::io::Error::last_os_error()).context("flush recovery backup to storage");
    }
    Ok(())
}
