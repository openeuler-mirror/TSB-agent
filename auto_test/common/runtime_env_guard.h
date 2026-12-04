/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once
#include <sys/file.h>
#include <sys/stat.h>

#include <memory>

#include "artifact_paths.h"

inline constexpr mode_t ALL_PERMISSION_BITS = S_IRWXU | S_IRWXG | S_IRWXO;

inline const fs::path runtimeDir = "/run/virtrust", uds = runtimeDir / "rpc.sock",
                      instanceLock = runtimeDir / "libvirtrustd.lock", admission = runtimeDir / "node-admission.lock",
                      ordinary = "/tmp/virtrust-start.lock";

class Fd {
public:
    explicit Fd(int n = -1) : value(n)
    {}

    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    ~Fd();
    int value;
};

bool available(const fs::path &, int mode = LOCK_EX);
int listenTcp(int port = 0, const std::string &ip = "127.0.0.1");
int listenUnix(const fs::path &);
int UnixConnect();

class RuntimeEnvGuard {
public:
    void Prepare(bool stub);
    void Cleanup();
    ~RuntimeEnvGuard();
    Command MakeCommand(std::string name, Args args, bool nobody = false) const;
    Result Call(std::string name, Args args, bool nobody = false) const;
    fs::path WriteConfig(std::string overrides = "{}") const;
    void Start(fs::path path = {});
    Result Stop(int sig = SIGTERM);
    int port = 0;
    fs::path tmp;
    fs::path work;
    fs::path backup;
    std::unique_ptr<ArtifactPaths> paths;
    std::unique_ptr<ProcessRunner> daemon;

private:
    bool active = false;
    bool stubbed = false;
    Fd serial;
    Fd legacy;
};
