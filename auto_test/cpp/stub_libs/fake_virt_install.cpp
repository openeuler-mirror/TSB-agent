/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include <csignal>
#include <fstream>

#include "control.h"

constexpr int ADMISSION_LOCK_INHERITED = 90;

int main(int argc, char **argv)
{
    std::ofstream args(control::Dir() / "argv");
    for (int i = 1; i < argc; ++i) {
        args << argv[i] << '\n';
    }
    args.close();
    for (const auto &fd : std::filesystem::directory_iterator("/proc/self/fd")) {
        std::error_code ec;
        if (std::filesystem::read_symlink(fd, ec) == "/run/virtrust/node-admission.lock") {
            return ADMISSION_LOCK_INHERITED;
        }
    }
    int rc = control::Call("virt-install");
    if (rc < 0) {
        raise(SIGTERM);
    }
    return rc;
}
