#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int is_fixture(int fd) {
    const char *path = getenv("NTFS_TEST_FAULT_IMAGE");
    struct stat target, opened;
    return path && stat(path, &target) == 0 && fstat(fd, &opened) == 0 &&
           target.st_dev == opened.st_dev && target.st_ino == opened.st_ino;
}

ssize_t write(int fd, const void *buf, size_t len) {
    ssize_t (*next)(int, const void *, size_t) = dlsym(RTLD_NEXT, "write");
    const char *mode = getenv("NTFS_TEST_FAULT_MODE");
    if (mode && strcmp(mode, "crash-after-sector") == 0 && len > 512 && is_fixture(fd)) {
        // Make one sector durable and terminate before the rest of the write.
        if (next(fd, buf, 512) != 512 || fsync(fd) != 0) {
            _exit(76);
        }
        _exit(75);
    }
    return next(fd, buf, len);
}

int fsync(int fd) {
    static int injected;
    int (*next)(int) = dlsym(RTLD_NEXT, "fsync");
    const char *mode = getenv("NTFS_TEST_FAULT_MODE");
    if (!injected && mode && strcmp(mode, "fail-flush") == 0 && is_fixture(fd)) {
        injected = 1;
        errno = EIO;
        return -1;
    }
    return next(fd);
}
