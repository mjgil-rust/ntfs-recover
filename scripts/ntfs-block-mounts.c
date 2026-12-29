/* Deny Disk Arbitration mount requests for one NTFS volume while alive.
 * Usage: ntfs-block-mounts <volume-uuid> [volume-name]
 * Prints READY after registering; exits 0 on SIGTERM/SIGINT.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <DiskArbitration/DiskArbitration.h>
#include <dispatch/dispatch.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static char target_uuid[128];
static char target_name[256];
static DASessionRef session_ref = NULL;
static dispatch_queue_t queue_ref = NULL;

static int matches(DADiskRef disk) {
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    if (!desc) return 0;
    int hit = 0;
    CFStringRef bsd = CFDictionaryGetValue(desc, kDADiskDescriptionMediaBSDNameKey);
    CFStringRef name = CFDictionaryGetValue(desc, kDADiskDescriptionVolumeNameKey);
    CFUUIDRef uuid = CFDictionaryGetValue(desc, kDADiskDescriptionVolumeUUIDKey);
    CFUUIDRef media_uuid = CFDictionaryGetValue(desc, kDADiskDescriptionMediaUUIDKey);
    char buf[256];
    CFUUIDRef uuids[2] = { uuid, media_uuid };
    for (int i = 0; i < 2 && !hit; i++) {
        if (!uuids[i]) continue;
        CFStringRef s = CFUUIDCreateString(kCFAllocatorDefault, uuids[i]);
        if (s) {
            if (CFStringGetCString(s, buf, sizeof(buf), kCFStringEncodingUTF8)
                && strcasecmp(buf, target_uuid) == 0) hit = 1;
            CFRelease(s);
        }
    }
    if (!hit && name && target_name[0]) {
        if (CFStringGetCString(name, buf, sizeof(buf), kCFStringEncodingUTF8)
            && strcmp(buf, target_name) == 0) hit = 1;
    }
    (void)bsd;
    CFRelease(desc);
    return hit;
}

static DADissenterRef approve(DADiskRef disk, void *context) {
    (void)context;
    if (!matches(disk)) return NULL;
    return DADissenterCreate(kCFAllocatorDefault, kDAReturnExclusiveAccess,
                             CFSTR("ntfs-recover holds this volume"));
}

static void stop(int sig) {
    (void)sig;
    if (session_ref) DASessionSetDispatchQueue(session_ref, NULL);
    if (queue_ref) dispatch_release(queue_ref);
    if (session_ref) CFRelease(session_ref);
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <volume-uuid> [volume-name]\n", argv[0]);
        return 2;
    }
    strncpy(target_uuid, argv[1], sizeof(target_uuid) - 1);
    if (argc > 2) strncpy(target_name, argv[2], sizeof(target_name) - 1);
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) { fprintf(stderr, "DASessionCreate failed\n"); return 1; }
    dispatch_queue_t q = dispatch_queue_create("ntfs-block-mounts", NULL);
    if (!q) { fprintf(stderr, "dispatch_queue_create failed\n"); return 1; }
    session_ref = session;
    queue_ref = q;
    DASessionSetDispatchQueue(session, q);
    DARegisterDiskMountApprovalCallback(session, NULL, approve, NULL);
    printf("READY\n");
    fflush(stdout);
    dispatch_main();
    return 0;
}
