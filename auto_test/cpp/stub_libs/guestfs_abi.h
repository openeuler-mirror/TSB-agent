/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

struct GuestfsHandle {
    std::string drive;
};

// libguestfs callers release returned strings and null-terminated arrays with free().
using GuestfsString = std::string::pointer;

// Keep the by-value layout in sync with the public libguestfs ABI consumed by
// libvirtrust-shared.so. This is intentionally declared locally so the L1
// stub does not include production implementation headers.
struct GuestfsDriveOptions {
    uint64_t bitmask;
    int readonly;
    const char *format;
    const char *iface;
    const char *name;
    const char *label;
    const char *protocol;
    GuestfsString const *server;
    const char *username;
    const char *secret;
    const char *cachemode;
    const char *discard;
    int copyonread;
    int blocksize;
};

// Keep the ELF names used by dlsym independent of the C++ identifiers.
extern "C" {
GuestfsHandle *GuestfsCreate() __asm__("guestfs_create");
int GuestfsSetBackend(GuestfsHandle *, const char *) __asm__("guestfs_set_backend");
int GuestfsAddDriveOptsArgv(GuestfsHandle *, const char *, GuestfsDriveOptions) __asm__("guestfs_add_drive_opts_argv");
int GuestfsLaunch(GuestfsHandle *) __asm__("guestfs_launch");
GuestfsString *GuestfsInspectOs(GuestfsHandle *) __asm__("guestfs_inspect_os");
GuestfsString *GuestfsInspectGetMountpoints(GuestfsHandle *, const char *) __asm__("guestfs_inspect_get_mountpoints");
int GuestfsMountRo(GuestfsHandle *, const char *, const char *) __asm__("guestfs_mount_ro");
int GuestfsUmountAll(GuestfsHandle *) __asm__("guestfs_umount_all");
void GuestfsClose(GuestfsHandle *) __asm__("guestfs_close");
int GuestfsSetTrace(GuestfsHandle *, int) __asm__("guestfs_set_trace");
int GuestfsExists(GuestfsHandle *, const char *) __asm__("guestfs_exists");
int GuestfsIsFile(GuestfsHandle *, const char *) __asm__("guestfs_is_file");
GuestfsString GuestfsReadFile(GuestfsHandle *, const char *, size_t *) __asm__("guestfs_read_file");
}
