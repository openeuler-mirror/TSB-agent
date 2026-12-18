/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "guestfs_abi.h"

#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
#include <string>
#include <string_view>

namespace {
GuestfsString *StringList(std::initializer_list<const char *> entries)
{
    auto **list = static_cast<GuestfsString *>(std::calloc(entries.size() + 1, sizeof(GuestfsString)));
    if (!list) {
        return nullptr;
    }
    size_t i = 0;
    for (const char *entry : entries) {
        list[i] = ::strdup(entry);
        if (!list[i]) {
            for (size_t j = 0; j < i; ++j) {
                std::free(list[j]);
            }
            std::free(list);
            return nullptr;
        }
        ++i;
    }
    return list;
}
} // namespace

extern "C" {
GuestfsHandle *GuestfsCreate()
{
    return new (std::nothrow) GuestfsHandle;
}

int GuestfsSetBackend(GuestfsHandle *handle, const char *)
{
    return handle ? 0 : -1;
}

int GuestfsAddDriveOptsArgv(GuestfsHandle *handle, const char *path, GuestfsDriveOptions)
{
    if (!handle || !path) {
        return -1;
    }
    handle->drive = path;
    return 0;
}

int GuestfsLaunch(GuestfsHandle *handle)
{
    return handle ? 0 : -1;
}

GuestfsString *GuestfsInspectOs(GuestfsHandle *handle)
{
    return handle ? StringList({"/dev/sda1"}) : nullptr;
}

GuestfsString *GuestfsInspectGetMountpoints(GuestfsHandle *handle, const char *)
{
    return handle ? StringList({"/", "/dev/sda1"}) : nullptr;
}

int GuestfsMountRo(GuestfsHandle *handle, const char *, const char *)
{
    return handle ? 0 : -1;
}

int GuestfsUmountAll(GuestfsHandle *handle)
{
    return handle ? 0 : -1;
}

void GuestfsClose(GuestfsHandle *handle)
{
    delete handle;
}

int GuestfsSetTrace(GuestfsHandle *handle, int)
{
    return handle ? 0 : -1;
}

int GuestfsExists(GuestfsHandle *handle, const char *path)
{
    return handle && path ? 1 : -1;
}

int GuestfsIsFile(GuestfsHandle *handle, const char *path)
{
    return handle && path ? 1 : -1;
}

GuestfsString GuestfsReadFile(GuestfsHandle *handle, const char *path, size_t *size)
{
    if (!handle || !path || !size) {
        return nullptr;
    }
    const std::string_view filePath(path);
    std::string content = "stub guest file\n";
    if (filePath.find("grub.cfg") != std::string_view::npos) {
        content = "linux /boot/vmlinuz-stub\ninitrd /boot/initramfs-stub.img\n";
    } else if (filePath.find("grubaa64.efi") != std::string_view::npos ||
               filePath.find("grubx64.efi") != std::string_view::npos) {
        content = "GRUB version\n2.06\n";
    }
    auto *buffer = static_cast<char *>(std::malloc(content.size()));
    if (!buffer) {
        return nullptr;
    }
    std::memcpy(buffer, content.data(), content.size());
    *size = content.size();
    return buffer;
}
}
