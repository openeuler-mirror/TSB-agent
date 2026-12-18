/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once
#include <sys/types.h>

#include <chrono>
#include <csignal>
#include <filesystem>
#include <map>
#include <ostream>
#include <string>
#include <vector>

using Args = std::vector<std::string>;
namespace fs = std::filesystem;
using namespace std::chrono_literals;

inline constexpr uid_t NOBODY_UID = 65534;
inline constexpr gid_t NOBODY_GID = 65534;

struct Command {
    Args args;
    fs::path cwd;
    std::map<std::string, std::string> env;
    bool nobody = false;
    bool privateDaemonLog = false;
};

struct Result {
    int code;
    std::string out;
    std::string err;
};

inline std::ostream &operator<<(std::ostream &o, const Result &r)
{
    return o << "exit " << r.code << "\nstdout: " << r.out << "\nstderr: " << r.err;
}

class ProcessRunner {
public:
    explicit ProcessRunner(const Command &);
    ProcessRunner(const ProcessRunner &) = delete;
    ProcessRunner &operator=(const ProcessRunner &) = delete;
    ~ProcessRunner();
    void Signal(int sig);
    bool Finished();
    Result Wait(std::chrono::milliseconds timeout = 40s);
    Result Stop(int sig = SIGTERM);

private:
    pid_t pid = -1;
    int output = -1;
    int error = -1;
    int status = 0;
    Result result{-1, {}, {}};
    void Drain();
};

Result run(const Command &, std::chrono::milliseconds timeout = 40s);
