/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L0（零外部桩）测试：覆盖 libvirtrustd 守护进程的配置校验、单实例锁、运行目录安全边界、
// TLS/UDS 校验与生命周期收敛（对应 PR !112 / !116 / !117 / !118）。

#include "fixture.h"

constexpr mode_t READABLE_DIRECTORY_MODE = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;

class L0DaemonLifecycleTest : public ArtifactFixture {
protected:
    Result launch(Args args)
    {
        return run(env.MakeCommand("libvirtrustd", args), 3s);
    }

    void ExpectLiveRpc()
    {
        DestinationPeerClient client("unix:" + uds.string());
        wire::DomainMigraterRequest invalid;
        invalid.set_attempt_id(ATTEMPT);
        auto reply = client.Migrate(invalid);
        EXPECT_EQ(reply.result(), 1u);
        EXPECT_EQ(reply.diagnostic().outcome(), wire::MIGRATION_OUTCOME_FAILED_BEFORE_EFFECT);
    }

    void invalid(std::string json)
    {
        auto r = launch({"--config", env.WriteConfig(json)});
        EXPECT_EQ(r.code, 1) << r;
        EXPECT_FALSE(fs::exists(uds));
    }

    void healthy(std::string json = "{}")
    {
        env.Start(env.WriteConfig(json));
        EXPECT_EQ(UnixConnect(), 0);
        auto r = env.Stop();
        EXPECT_EQ(r.code, 0) << r;
        EXPECT_FALSE(fs::exists(uds));
        EXPECT_TRUE(available(instanceLock));
    }
};

using ArtifactConfigTest = L0DaemonLifecycleTest;
using ArtifactDaemonLifecycleTest = L0DaemonLifecycleTest;

// [TC-A1-01] 验证 --help / --version 不依赖配置文件，也不创建或抢占单实例锁。
// 1. 未启动守护进程时执行 --help / --version 返回 0、输出非空，且不创建 libvirtrustd.lock；
// 2. 守护进程运行期间执行 --help / --version 仍返回 0，且不影响已有实例持有的单实例锁。
TEST_F(ArtifactConfigTest, HelpAndVersionDoNotRequireConfigOrLock)
{
    for (auto flag : {"--help", "--version"}) {
        auto r = launch({flag});
        ASSERT_EQ(r.code, 0) << r;
        EXPECT_FALSE(r.out.empty());
    }
    EXPECT_FALSE(fs::exists(instanceLock));
    env.Start();
    for (auto flag : {"--help", "--version"}) {
        auto r = launch({flag});
        EXPECT_EQ(r.code, 0) << r;
    }
    EXPECT_FALSE(available(instanceLock));
}

// [TC-A1-02] 验证缺失或非法的 JSON 配置文件会被拒绝启动且无状态残留。
// 1. 缺少 --config 参数时返回退出码 1 并提示 config 错误；
// 2. 相对路径、不存在路径、非法 JSON 语法（"{"）以及非对象 JSON（"[]"）均拒绝启动并返回 1；
// 3. 启动失败后不残留 UDS socket 与单实例锁文件。
TEST_F(ArtifactConfigTest, RejectMissingOrInvalidJsonConfig)
{
    auto missing = launch({});
    EXPECT_EQ(missing.code, 1) << missing;
    EXPECT_TRUE(contains(missing.out, "config"));
    auto path = env.WriteConfig();
    for (std::string name : {"config.json", "/missing-virtrust-config"}) {
        auto r = launch({"--config", name});
        EXPECT_EQ(r.code, 1) << r;
        EXPECT_TRUE(contains(r.out, "config")) << r;
    }
    for (auto text : {"{", "[]"}) {
        writeFile(path, text);
        auto r = launch({"--config", path});
        EXPECT_EQ(r.code, 1) << r;
        EXPECT_TRUE(contains(r.out, "config")) << r;
    }
    EXPECT_FALSE(fs::exists(uds));
    EXPECT_FALSE(fs::exists(instanceLock));
}

// [TC-A1-03] 验证 udsPath 仅允许省略或固定为 /run/virtrust/rpc.sock。
// 1. udsPath 为自定义路径、空字符串、非字符串类型（数字/数组）或含 NUL 非法字符时拒绝启动；
// 2. 省略 udsPath 或显式配置为 "/run/virtrust/rpc.sock" 时可正常启动并建立 UDS 监听。
TEST_F(ArtifactConfigTest, RejectNonFixedUdsPath)
{
    for (auto value : {R"("/tmp/grpc.sock")", R"("")", "42", "[]", R"("/run/virtrust/rpc.sock\u0000x")"}) {
        invalid("{\"udsPath\":" + std::string(value) + "}");
    }
    healthy();
    healthy(R"({"udsPath":"/run/virtrust/rpc.sock"})");
}

// [TC-A1-04] 验证 TLS 证书配置项（caPath / certPath / skPath）的组合与有效性校验。
// 1. 部分路径为空、路径指向不存在文件或非有效 PEM 文件时均拒绝启动（不静默降级明文）；
// 2. 三者全为空时允许以明文 TCP 启动，非 TLS 客户端可成功建连；
// 3. 三者均为有效 mTLS 证书时以双向 TLS 启动：无客户端证书连接失败，携带合法客户端证书连接成功。
TEST_F(ArtifactConfigTest, ValidateTlsCertPathCombinations)
{
    auto r = run({{std::string(TEST_SCRIPTS) + "/gen_test_certs.sh", env.work}, env.work});
    ASSERT_EQ(r.code, 0) << r;
    const Args files = {env.work / "ca.pem", env.work / "server.pem", env.work / "server.key"};
    auto json = [](const Args &v) {
        return "{\"caPath\":\"" + v[0] + "\",\"certPath\":\"" + v[1] + "\",\"skPath\":\"" + v[2] + "\"}";
    };
    // 部分路径为空、文件不存在、无效 PEM 均应拒绝启动
    for (size_t i = 0; i < files.size(); ++i) {
        Args single(files.size());
        single[i] = files[i];
        invalid(json(single));
        for (std::string bad : Args{"", env.work / "absent", env.WriteConfig()}) {
            auto v = files;
            v[i] = bad;
            invalid(json(v));
        }
    }
    // 三者全空时允许明文启动
    std::string addr = "127.0.0.1:" + std::to_string(env.port);
    env.Start();
    EXPECT_TRUE(grpc::CreateChannel(addr, grpc::InsecureChannelCredentials())
                    ->WaitForConnected(std::chrono::system_clock::now() + 3s));
    env.Stop();
    // 三者有效时强制 mTLS：单向 TLS 建连失败，双向 TLS 建连成功
    env.Start(env.WriteConfig(json(files)));
    grpc::SslCredentialsOptions opts;
    opts.pem_root_certs = readFile(files[0]);
    EXPECT_FALSE(
        grpc::CreateChannel(addr, grpc::SslCredentials(opts))->WaitForConnected(std::chrono::system_clock::now() + 1s));
    opts.pem_cert_chain = readFile(env.work / "client.pem");
    opts.pem_private_key = readFile(env.work / "client.key");
    EXPECT_TRUE(
        grpc::CreateChannel(addr, grpc::SslCredentials(opts))->WaitForConnected(std::chrono::system_clock::now() + 3s));
}

// [TC-A1-05] 验证 sourceCleanupMaxAttempts 源端清理重试次数的边界校验。
// 1. 越界值（0、11、-1）及非整数类型（"3"）拒绝启动，不静默回退默认值；
// 2. 合法边界值 1 和 10 均能正常启动。
TEST_F(ArtifactConfigTest, ValidateSourceCleanupMaxAttemptsBounds)
{
    for (auto v : {"0", "11", "-1", "\"3\""}) {
        invalid("{\"sourceCleanupMaxAttempts\":" + std::string(v) + "}");
    }
    healthy(R"({"sourceCleanupMaxAttempts":1})");
    healthy(R"({"sourceCleanupMaxAttempts":10})");
}

// [TC-A1-06] 验证节点间 RPC 重试配置项的取值范围与大小关系校验。
// 1. rpcRetryMaxAttempts（1~10）、rpcRetryInitialBackoffMs（1~1000）、rpcRetryMaxBackoffMs（1~5000）
//    的越界值、负数、浮点数、字符串均拒绝启动；
// 2. rpcRetryMaxBackoffMs < rpcRetryInitialBackoffMs（含省略 initial 使用默认 100 而 max=50）拒绝启动；
// 3. 最小合法组合（1/1/1）与最大合法组合（10/1000/5000）均可正常启动。
TEST_F(ArtifactConfigTest, ValidateRpcRetryConfigBoundsAndRelation)
{
    const std::map<std::string, int> upperBounds = {
        {"rpcRetryMaxAttempts", 10}, {"rpcRetryInitialBackoffMs", 1000}, {"rpcRetryMaxBackoffMs", 5000}
    };
    for (const auto &[key, high] : upperBounds) {
        for (auto v : Args{"0", "-1", "1.5", "\"1\"", std::to_string(high + 1)}) {
            invalid("{\"" + key + "\":" + v + "}");
        }
    }
    invalid(R"({"rpcRetryMaxBackoffMs":50})");
    invalid(R"({"rpcRetryInitialBackoffMs":21,"rpcRetryMaxBackoffMs":20})");
    healthy(R"({"rpcRetryMaxAttempts":1,"rpcRetryInitialBackoffMs":1,"rpcRetryMaxBackoffMs":1})");
    healthy(R"({"rpcRetryMaxAttempts":10,"rpcRetryInitialBackoffMs":1000,"rpcRetryMaxBackoffMs":5000})");
}

// [TC-A2-01] 验证单实例锁阻止第二个守护进程启动，且不影响首个运行中实例。
// 1. 实例 1 运行期间启动实例 2，实例 2 因获取 libvirtrustd.lock 失败立即退出码 1 并输出冲突提示；
// 2. 实例 1 的 /run/virtrust/rpc.sock 未被删除或替换（inode 不变），且仍可正常处理 UDS RPC 请求。
TEST_F(ArtifactDaemonLifecycleTest, SingleInstanceRejectsSecondDaemonWithoutAffectingFirst)
{
    env.Start();
    struct stat before{};
    struct stat after{};
    ASSERT_EQ(stat(uds.c_str(), &before), 0);
    auto r = launch({"--config", env.WriteConfig()});
    ASSERT_EQ(r.code, 1) << r;
    EXPECT_TRUE(contains(r.out, "Another instance holds the lock")) << r;
    ASSERT_EQ(stat(uds.c_str(), &after), 0);
    EXPECT_EQ(before.st_ino, after.st_ino);
    ExpectLiveRpc();
}

// [TC-A2-02] 验证 /run/virtrust 运行目录权限、属主不安全或为符号链接时拒绝启动。
// 1. 权限为 0755 时拒绝启动，且不自动修改目录权限；
// 2. 属主为非 root（65534）时拒绝启动，且不篡改目录属主；
// 3. 运行目录为符号链接时拒绝启动，且保持原符号链接不被覆盖或删除。
TEST_F(ArtifactDaemonLifecycleTest, RejectRuntimeDirWithUnsafeModeOrSymlink)
{
    makeRun();
    ASSERT_EQ(chmod(runtimeDir.c_str(), READABLE_DIRECTORY_MODE), 0);
    auto path = env.WriteConfig();
    auto reject = [this, &path] {
        auto r = launch({"--config", path});
        EXPECT_EQ(r.code, 1) << r;
    };
    // 场景 1：权限过宽（0755）
    reject();
    struct stat st{};
    ASSERT_EQ(stat(runtimeDir.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & ALL_PERMISSION_BITS, READABLE_DIRECTORY_MODE);
    // 场景 2：非 root 属主
    ASSERT_EQ(chmod(runtimeDir.c_str(), S_IRWXU), 0);
    ASSERT_EQ(chown(runtimeDir.c_str(), NOBODY_UID, NOBODY_GID), 0);
    reject();
    ASSERT_EQ(stat(runtimeDir.c_str(), &st), 0);
    EXPECT_EQ(st.st_uid, NOBODY_UID);
    // 场景 3：目录为符号链接
    fs::remove(runtimeDir);
    fs::create_directory_symlink(env.work, runtimeDir);
    reject();
    EXPECT_TRUE(fs::is_symlink(runtimeDir));
}

// [TC-A2-03] 验证非 root 用户启动 libvirtrustd 被直接拒绝。
// 1. 降权为非 root UID 启动守护进程返回退出码 1，且日志明确提示有效 UID 不匹配。
TEST_F(ArtifactDaemonLifecycleTest, RejectNonRootDaemonStartup)
{
    auto p = env.WriteConfig();
    ASSERT_EQ(chmod(env.work.c_str(), READABLE_DIRECTORY_MODE), 0);
    ASSERT_EQ(chmod(p.c_str(), S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH), 0);
    auto cmd = env.MakeCommand("libvirtrustd", {"--config", p}, true);
    auto r = run(cmd);
    if (contains(r.out, "InitLog failed")) {
        cmd.privateDaemonLog = true;
        r = run(cmd);
    }
    EXPECT_EQ(r.code, 1) << r;
    EXPECT_TRUE(contains(r.out, "Effective UID does not match")) << r;
}

// [TC-A2-04] 验证 UDS 路径清理与保护边界：清理遗留死 socket，保护普通文件与活动 socket。
// 1. /run/virtrust/rpc.sock 为无监听者的遗留 socket 时，守护进程能清理并成功重新监听；
// 2. /run/virtrust/rpc.sock 为普通文件时拒绝启动，且不删除或篡改该文件内容；
// 3. /run/virtrust/rpc.sock 为其他活动进程正在监听的 socket 时拒绝启动，且原 socket 不受影响（inode 不变且可连）。
TEST_F(ArtifactDaemonLifecycleTest, CleanStaleUdsAndProtectNonSocketOrActiveUds)
{
    makeRun();
    // 场景 1：遗留无监听者的 UDS socket 应被自动清理
    {
        Fd stale(listenUnix(uds));
    }
    healthy();
    // 场景 2：普通文件应受保护，拒绝覆盖或删除
    writeFile(uds, "sentinel");
    auto r = launch({"--config", env.WriteConfig()});
    EXPECT_EQ(r.code, 1) << r;
    EXPECT_EQ(readFile(uds), "sentinel");
    fs::remove(uds);
    // 场景 3：活动监听中的 UDS socket 应受保护，不被替换
    Fd live(listenUnix(uds));
    struct stat a{};
    struct stat b{};
    ASSERT_EQ(stat(uds.c_str(), &a), 0);
    r = launch({"--config", env.WriteConfig()});
    EXPECT_EQ(r.code, 1) << r;
    ASSERT_EQ(stat(uds.c_str(), &b), 0);
    EXPECT_EQ(a.st_ino, b.st_ino);
    EXPECT_EQ(UnixConnect(), 0);
}

// [TC-A2-05] 验证守护进程忽略 SIGPIPE，并在收到 SIGTERM / SIGINT 时优雅退出与回收资源。
// 1. 发送 SIGPIPE 后进程存活且 UDS RPC 仍正常可用；
// 2. 分别发送 SIGTERM 和 SIGINT 后进程返回 0，/run/virtrust/rpc.sock 已清理且单实例锁已释放；
// 3. 优雅退出后可立即重新拉起新实例。
TEST_F(ArtifactDaemonLifecycleTest, GracefulShutdownReleasesLockAndCleansUds)
{
    for (int sig : {SIGTERM, SIGINT}) {
        env.Start();
        env.daemon->Signal(SIGPIPE);
        ASSERT_NO_FATAL_FAILURE(ExpectLiveRpc());
        auto r = env.Stop(sig);
        EXPECT_EQ(r.code, 0) << r;
        EXPECT_FALSE(fs::exists(uds));
        EXPECT_TRUE(available(instanceLock));
    }
    healthy();
}

// [TC-A2-06] 验证启动阶段端口绑定失败时正确释放单实例锁且不残留 UDS。
// 1. 目标 TCP 端口已被占用时启动 libvirtrustd 返回 1，不残留 /run/virtrust/rpc.sock，且 libvirtrustd.lock 已释放；
// 2. 释放端口占用后再次启动守护进程可恢复正常。
TEST_F(ArtifactDaemonLifecycleTest, StartupFailureReleasesInstanceLock)
{
    {
        Fd busy(listenTcp(env.port));
        auto r = launch({"--config", env.WriteConfig()});
        EXPECT_EQ(r.code, 1) << r;
        EXPECT_FALSE(std::filesystem::exists("/run/virtrust/rpc.sock"));
        EXPECT_TRUE(available(instanceLock));
    }
    healthy();
}
