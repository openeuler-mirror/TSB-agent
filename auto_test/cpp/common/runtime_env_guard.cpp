/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "runtime_env_guard.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <iostream>
#include <thread>

namespace {
constexpr int LISTEN_BACKLOG = 4;
constexpr mode_t PERMISSIONS_AND_SPECIAL_BITS = ALL_PERMISSION_BITS | S_ISUID | S_ISGID | S_ISVTX;
} // namespace

Fd::~Fd()
{
    if (value >= 0) {
        close(value);
    }
}

static int Checked(int n, const std::string &what)
{
    if (n < 0) {
        throw std::system_error(errno, std::generic_category(), what);
    }
    return n;
}

static fs::path temporary(std::string pattern)
{
    if (!mkdtemp(pattern.data())) {
        throw std::system_error(errno, std::generic_category(), "mkdtemp");
    }
    return pattern;
}

bool available(const fs::path &path, int mode)
{
    Fd f(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (f.value < 0 && errno == ENOENT) {
        return true;
    }
    Checked(f.value, path);
    if (!flock(f.value, mode | LOCK_NB)) {
        return true;
    }
    if (errno == EWOULDBLOCK) {
        return false;
    }
    Checked(-1, "flock");
    return false;
}

int listenTcp(int port, const std::string &ip)
{
    Fd f(Checked(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "socket"));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &a.sin_addr) != 1) {
        throw std::runtime_error("invalid bind IP " + ip);
    }
    Checked(bind(f.value, reinterpret_cast<sockaddr *>(&a), sizeof a), "bind " + ip + ":" + std::to_string(port));
    Checked(listen(f.value, LISTEN_BACKLOG), "listen");
    int n = f.value;
    f.value = -1;
    return n;
}

static sockaddr_un address(const fs::path &p)
{
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (p.native().size() >= sizeof a.sun_path) {
        throw std::runtime_error("long UDS path");
    }
    std::copy(p.native().begin(), p.native().end(), a.sun_path);
    return a;
}

int UnixConnect()
{
    Fd f(Checked(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), "socket"));
    auto a = address(uds);
    return connect(f.value, reinterpret_cast<sockaddr *>(&a), sizeof a) == 0 ? 0 : errno;
}

int listenUnix(const fs::path &p)
{
    Fd f(Checked(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), "socket"));
    auto a = address(p);
    Checked(bind(f.value, reinterpret_cast<sockaddr *>(&a), sizeof a), "bind UDS");
    Checked(listen(f.value, LISTEN_BACKLOG), "listen");
    int n = f.value;
    f.value = -1;
    return n;
}

static bool RuntimeInUse()
{
    return !available(instanceLock) || !available(admission) || (fs::is_socket(uds) && UnixConnect() != ECONNREFUSED);
}

void RuntimeEnvGuard::Prepare(bool stub)
{
    stubbed = stub;
    serial.value = Checked(open("/run", O_DIRECTORY | O_CLOEXEC), "/run");
    Checked(flock(serial.value, LOCK_EX | LOCK_NB), "another fixture uses /run");
    struct stat st{};
    if (!lstat(runtimeDir.c_str(), &st) &&
        (!S_ISDIR(st.st_mode) || (st.st_mode & PERMISSIONS_AND_SPECIAL_BITS) != S_IRWXU || st.st_uid || st.st_gid)) {
        throw std::runtime_error("unsafe /run/virtrust; use run_isolated.sh");
    }
    if (RuntimeInUse()) {
        throw std::runtime_error("external lock or active socket; use run_isolated.sh");
    }
    legacy.value = open(ordinary.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (legacy.value < 0 &&
        (errno != EEXIST || lstat(ordinary.c_str(), &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
         st.st_uid || (st.st_mode & ALL_PERMISSION_BITS) != (S_IRUSR | S_IWUSR))) {
        throw std::runtime_error("unsafe legacy lock");
    }
    tmp = temporary("/tmp/virtrust-case-XXXXXX");
    Checked(chmod(tmp.c_str(), S_IRWXU | S_IXGRP | S_IXOTH), "chmod");
    work = tmp / "work";
    fs::create_directory(work);
    fs::create_directory(tmp / "nobody");
    Checked(chown((tmp / "nobody").c_str(), NOBODY_UID, NOBODY_GID), "chown");
    paths = std::make_unique<ArtifactPaths>(tmp);
    Fd sock(listenTcp());
    sockaddr_in a{};
    socklen_t len = sizeof a;
    Checked(getsockname(sock.value, reinterpret_cast<sockaddr *>(&a), &len), "port");
    port = ntohs(a.sin_port);
    if (fs::exists(runtimeDir) && !fs::is_empty(runtimeDir)) {
        backup = temporary("/run/.virtrust-backup-XXXXXX");
        fs::rename(runtimeDir, backup / "original");
    }
    active = true;
}

void RuntimeEnvGuard::Cleanup()
{
    daemon.reset();
    if (active) {
        if (fs::is_symlink(runtimeDir)) {
            if (fs::read_symlink(runtimeDir) != work) {
                throw std::runtime_error("unexpected runtime symlink");
            }
            fs::remove(runtimeDir);
        }
        if (RuntimeInUse()) {
            throw std::runtime_error("external runtime conflict during cleanup");
        }
        fs::create_directory(runtimeDir);
        Checked(chmod(runtimeDir.c_str(), S_IRWXU), "chmod runtime");
        Checked(chown(runtimeDir.c_str(), 0, 0), "chown runtime");
        for (auto p : {uds, instanceLock, admission}) {
            fs::remove(p);
        }
        if (!backup.empty()) {
            fs::remove(runtimeDir);
            fs::rename(backup / "original", runtimeDir);
        }
        active = false;
    }
    if (!backup.empty()) {
        fs::remove(backup);
        backup.clear();
    }
    if (legacy.value >= 0) {
        struct stat a{};
        struct stat b{};
        if (!fstat(legacy.value, &a) && !lstat(ordinary.c_str(), &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino) {
            Checked(flock(legacy.value, LOCK_EX | LOCK_NB), "legacy lock occupied");
            fs::remove(ordinary);
        }
        close(legacy.value);
        legacy.value = -1;
    }
    if (!tmp.empty()) {
        fs::remove_all(tmp);
        tmp.clear();
    }
}

RuntimeEnvGuard::~RuntimeEnvGuard()
{
    try {
        Cleanup();
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
    }
}

Command RuntimeEnvGuard::MakeCommand(std::string name, Args args, bool nobody) const
{
    Command c{paths->command(name, args, stubbed, nobody), nobody ? tmp / "nobody" : work, {}, nobody};
    if (stubbed) {
        c.env = {{"VIRTRUST_STUB_CONTROL", work},
                 {"LD_LIBRARY_PATH", (paths->build / "stub_libs").string() + ":" + paths->loaderDir.string()}};
    }
    return c;
}

Result RuntimeEnvGuard::Call(std::string name, Args args, bool nobody) const
{
    return run(MakeCommand(name, args, nobody));
}

fs::path RuntimeEnvGuard::WriteConfig(std::string overrides) const
{
    rapidjson::Document d;
    d.Parse(overrides.c_str());
    if (!d.IsObject()) {
        throw std::runtime_error("invalid test config overrides");
    }
    auto &a = d.GetAllocator();
    if (!d.HasMember("ip")) {
        d.AddMember("ip", "127.0.0.1", a);
    }
    if (!d.HasMember("port")) {
        d.AddMember("port", port, a);
    }
    for (auto key : {"caPath", "certPath", "skPath"}) {
        if (!d.HasMember(key)) {
            d.AddMember(rapidjson::StringRef(key), "", a);
        }
    }
    rapidjson::StringBuffer buf;
    rapidjson::Writer<rapidjson::StringBuffer> w(buf);
    d.Accept(w);
    auto p = work / "config.json";
    writeFile(p, buf.GetString());
    Checked(chmod(p.c_str(), S_IRUSR | S_IWUSR), "chmod config");
    return p;
}

void RuntimeEnvGuard::Start(fs::path p)
{
    daemon = std::make_unique<ProcessRunner>(MakeCommand("libvirtrustd", {"--config", p.empty() ? WriteConfig() : p}));
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    do {
        if (daemon->Finished()) {
            auto r = daemon->Wait();
            throw std::runtime_error("startup: " + r.out + r.err);
        }
        if (UnixConnect() == 0) {
            return;
        }
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("UDS readiness timeout");
}

Result RuntimeEnvGuard::Stop(int sig)
{
    auto r = daemon->Stop(sig);
    daemon.reset();
    return r;
}
