/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once
#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <fstream>
#include <future>
#include <regex>
#include <sstream>
#include <thread>

#include "grpc_peer_stub.h"
#include "runtime_env_guard.h"
#include "settings.h"
#include "stub_control.h"

inline constexpr int BUSY_EXIT_CODE = 4;

inline bool contains(const std::string &text, const std::string &part)
{
    return text.find(part) != std::string::npos;
}

inline Args lines(const std::string &s)
{
    Args v;
    std::istringstream in(s);
    std::string line;
    while (std::getline(in, line)) {
        v.push_back(line);
    }
    return v;
}

inline std::string setting(const char *key, std::string def = {})
{
    const char *v = getenv(key);
    return v && *v ? v : def;
}

class Lock {
    Fd fd;

public:
    explicit Lock(const fs::path &p) : fd(open(p.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR))
    {
        if (fd.value < 0 || flock(fd.value, LOCK_EX | LOCK_NB)) {
            throw std::runtime_error("cannot lock " + p.string());
        }
    }
};

class ArtifactFixture : public testing::Test {
protected:
    RuntimeEnvGuard env;

    virtual bool stub() const
    {
        return false;
    }

    void SetUp() override
    {
        if (geteuid()) {
            GTEST_SKIP() << "requires root";
        }
        if (stub() && setting("VIRTRUST_TEST_MODE", "stub") != "stub") {
            GTEST_SKIP() << "requires stub mode";
        }
        env.Prepare(stub());
    }

    void TearDown() override
    {
        env.Cleanup();
    }

    Result api(Args a, bool nobody = false)
    {
        return env.Call("test_api", a, nobody);
    }

    Result cli(Args a, bool nobody = false)
    {
        return env.Call("virtrust-sh", a, nobody);
    }

    Result mutate(std::string op = "destroy", std::string mode = "only", bool nobody = false)
    {
        return api({"mutation", op, UUID, "0", mode, "conn"}, nobody);
    }

    void success(const Result &r)
    {
        ASSERT_EQ(r.code, 0) << r;
        auto fields = lines(r.out);
        const Args expected{"63", "Migration succeeded.", "outcome=1", "manualCheckRequired=0"};
        ASSERT_EQ(fields.size(), expected.size() + 1) << r;
        ASSERT_TRUE(std::regex_match(fields.front(), std::regex("[0-9a-f]{32}"))) << r;
        EXPECT_EQ(Args(fields.begin() + 1, fields.end()), expected) << r;
    }

    void makeRun()
    {
        fs::create_directory(runtimeDir);
        chmod(runtimeDir.c_str(), S_IRWXU);
    }
};

class StubbedFixture : public ArtifactFixture {
protected:
    StubControl ctl;
    std::unique_ptr<GrpcPeerStubServer> peer;
    std::unique_ptr<DestinationPeerClient> dest;

    bool stub() const override
    {
        return true;
    }

    void SetUp() override
    {
        ArtifactFixture::SetUp();
        ctl.dir = env.work;
    }

    void TearDown() override
    {
        dest.reset();
        env.daemon.reset();
        peer.reset();
        ArtifactFixture::TearDown();
    }

    void source(
        std::string overrides = R"({"rpcRetryMaxAttempts":2,"rpcRetryInitialBackoffMs":20,"rpcRetryMaxBackoffMs":40})")
    {
        peer = std::make_unique<GrpcPeerStubServer>(env.port);
        env.Start(env.WriteConfig(overrides));
    }

    void destination()
    {
        env.Start();
        dest = std::make_unique<DestinationPeerClient>("127.0.0.1:" + std::to_string(env.port));
    }

    void AdvanceThrough(Stage last)
    {
        for (int i = 0; i <= static_cast<int>(last); ++i) {
            auto r = dest->Step(static_cast<Stage>(i));
            ASSERT_TRUE(r.status.ok()) << r.status.error_message();
            ASSERT_EQ(r.result, 0u) << r.diagnostic.DebugString();
        }
    }

    Result migrate()
    {
        return api({"flow", "qemu:///system", "test", DEST_URI});
    }

    void failure(const Result &r, Args fields)
    {
        ASSERT_EQ(r.code, 1) << r;
        if (std::find(fields.begin(), fields.end(), "Manual verification required.") != fields.end()) {
            EXPECT_TRUE(contains(r.out, "manualCheckRequired=1")) << r;
        }
        for (auto &f : fields) {
            EXPECT_TRUE(contains(r.out, f)) << f << " in " << r;
        }
    }
};
