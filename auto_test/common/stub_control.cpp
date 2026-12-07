/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "stub_control.h"

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <thread>

#include "runtime_env_guard.h"

void StubControl::Set(std::string key, std::string value)
{
    auto file = dir;
    writeFile(file.append(key), value);
}

void StubControl::Set(std::string key, int value)
{
    Set(key, std::to_string(value));
}

int StubControl::Count(std::string key) const
{
    int n = 0;
    std::ifstream(dir / (key + ".count")) >> n;
    return n;
}

void StubControl::Record(const std::string &event) const
{
    const auto lockPath = dir / "control.lock";
    Fd lock(open(lockPath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR));
    ASSERT_GE(lock.value, 0) << lockPath << ": " << std::strerror(errno);
    int rc;
    do {
        rc = flock(lock.value, LOCK_EX);
    } while (rc == -1 && errno == EINTR);
    ASSERT_EQ(rc, 0) << lockPath << ": " << std::strerror(errno);

    const auto path = dir / "events";
    std::ofstream out(path, std::ios::app);
    out << event << '\n';
    out.close();
    ASSERT_TRUE(out) << "Failed to append event to " << path;
}

Args StubControl::Events() const
{
    Args v;
    std::ifstream in(dir / "events");
    std::string line;
    while (std::getline(in, line)) {
        v.push_back(line);
    }
    return v;
}

bool StubControl::Reached(std::string key, int n) const
{
    const auto deadline = std::chrono::steady_clock::now() + 4s;
    do {
        if (Count(key) >= n) {
            return true;
        }
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    return false;
}

ReplyGate::~ReplyGate()
{
    Release();
}

bool ReplyGate::Block()
{
    std::unique_lock l(mu);
    entered = true;
    cv.notify_all();
    return cv.wait_for(l, 4s, [this] { return open; });
}

bool ReplyGate::Reached()
{
    std::unique_lock l(mu);
    return cv.wait_for(l, 4s, [this] { return entered; });
}

void ReplyGate::Release()
{
    std::lock_guard l(mu);
    open = true;
    cv.notify_all();
}
