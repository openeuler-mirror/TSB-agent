/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once
#include <condition_variable>
#include <mutex>

#include "artifact_paths.h"

class StubControl {
public:
    fs::path dir;
    void Set(std::string key, std::string value);
    void Set(std::string key, int value);
    int Count(std::string key) const;
    void Record(const std::string &event) const;
    Args Events() const;
    bool Reached(std::string key, int n = 1) const;
};

class FileGate {
    fs::path path;

public:
    FileGate(const StubControl &c, std::string name) : path(c.dir / (name + ".gate"))
    {
        writeFile(path, "");
    }

    void Release()
    {
        fs::remove(path);
    }

    ~FileGate()
    {
        Release();
    }
};

class ReplyGate {
    std::mutex mu;
    std::condition_variable cv;
    bool entered = false;
    bool open = false;

public:
    ~ReplyGate();
    bool Block();
    bool Reached();
    void Release();
};

// End the gated phase before the migration future can wait in its destructor.
class ScopedReplyGateRelease {
public:
    explicit ScopedReplyGateRelease(ReplyGate &gate) : gate_(gate)
    {}

    ScopedReplyGateRelease(const ScopedReplyGateRelease &) = delete;
    ScopedReplyGateRelease &operator=(const ScopedReplyGateRelease &) = delete;

    ~ScopedReplyGateRelease()
    {
        gate_.Release();
    }

private:
    ReplyGate &gate_;
};
