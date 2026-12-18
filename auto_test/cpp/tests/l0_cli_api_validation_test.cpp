/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L0（零外部桩）测试：覆盖节点准入跨进程锁 BUSY 语义、非 root 权限拦截、
// 普通变更与迁移接口入参/URI 校验、结果格式化以及只读迁移结果查询校验（对应 PR !113 / !116 / !118）。

#include <libvirt/libvirt.h>
#include <poll.h>

#include "fixture.h"

using ArtifactAdmissionLockTest = ArtifactFixture;
using ArtifactCliValidationTest = ArtifactFixture;
using ArtifactQueryValidationTest = ArtifactFixture;

// 校验迁移预检查（PREFLIGHT）失败的统一结构化诊断字段，且不误报需要人工核查。
static void preflight(const Result &r, bool cli)
{
    ASSERT_EQ(r.code, 1) << r;
    const auto &text = cli ? r.err : r.out;
    const Args fields = {"FAILED_BEFORE_EFFECT", "stage=PREFLIGHT", "side=SOURCE", "operation=VALIDATE",
                         "origin=VALIDATION"};
    for (const auto &field : fields) {
        EXPECT_TRUE(contains(text, field)) << r;
    }
    EXPECT_FALSE(contains(text, "Manual verification required.")) << r;
}

// [TC-B1-01] 验证节点准入独占锁被持有时，普通变更 API 在 2 秒内返回 BUSY。
// 1. 预先持有 /run/virtrust/node-admission.lock 独占锁；
// 2. 调用 DomainStart / DomainDestroy / DomainUndefine（含普通模式与 isOnlyTsb=true 模式），
//    均立即返回 VirtrustRc::BUSY（退出码 4）且耗时小于 2 秒。
TEST_F(ArtifactAdmissionLockTest, OrdinaryApisReturnBusyWhenExclusiveAdmissionHeld)
{
    makeRun();
    Lock lock(admission);
    for (auto op : {"start", "destroy", "undefine"}) {
        for (auto mode : {"normal", "only"}) {
            auto t = std::chrono::steady_clock::now();
            auto r = mutate(op, mode);
            EXPECT_EQ(r.code, BUSY_EXIT_CODE) << r;
            EXPECT_LT(std::chrono::steady_clock::now() - t, 2s);
        }
    }
}

// [TC-B1-02] 验证节点忙碌时 virtrust-sh 普通变更命令非零退出并输出规范忙碌提示。
// 1. 持有 node-admission.lock 独占锁期间执行 start / destroy / undefine --only-tsb；
// 2. CLI 返回退出码 1，且 stderr 包含精确提示 "Node is busy. The requested operation was not started."。
TEST_F(ArtifactAdmissionLockTest, CliPrintsBusyMessageAndExitsNonZeroWhenAdmissionBusy)
{
    makeRun();
    Lock lock(admission);
    for (auto op : {"start", "destroy", "undefine"}) {
        auto r = cli({op, "--only-tsb", UUID});
        EXPECT_EQ(r.code, 1) << r;
        EXPECT_TRUE(contains(r.err, "Node is busy. The requested operation was not started.")) << r;
    }
}

// [TC-B1-03] 验证普通变更 API 与 CLI 强制要求 root 权限（含 isOnlyTsb=true 及 create 分支），且权限检查先于准入锁。
// 1. 在 node-admission.lock 已被占用的前提下，降权为非 root 调用 start/destroy/undefine（普通与 only-tsb）
//    API 与 CLI，均返回 ERROR（1）而非 BUSY（4），且 CLI stderr 不出现忙碌提示；
// 2. 对比验证 root 调用 DomainCreate 返回 BUSY（4），非 root 调用 DomainCreate 及 CLI create 返回 ERROR（1）。
TEST_F(ArtifactAdmissionLockTest, OrdinaryApisRejectNonRootIncludingOnlyTsb)
{
    makeRun();
    Lock lock(admission);
    for (auto op : {"start", "destroy", "undefine"}) {
        for (std::string mode : {"normal", "only"}) {
            auto r = mutate(op, mode, true);
            EXPECT_EQ(r.code, 1) << r;
            Args args = {op};
            if (mode == "only") {
                args.push_back("--only-tsb");
            }
            args.push_back(UUID);
            r = cli(args, true);
            EXPECT_EQ(r.code, 1) << r;
            EXPECT_FALSE(contains(r.err, "Node is busy")) << r;
        }
    }
    // 对照确认：root 下 DomainCreate 会触达准入并返回 BUSY(4)，非 root 则在权限校验阶段直接返回 ERROR(1)
    auto root = api({"create", "/bin/false", "--name", UUID});
    ASSERT_EQ(root.code, BUSY_EXIT_CODE) << root;
    auto dropped = api({"create-dropped", "/bin/false", "--name", UUID});
    EXPECT_EQ(dropped.code, 1) << dropped;
    auto c = cli({"create", "--name", UUID}, true);
    EXPECT_EQ(c.code, 1) << c;
    EXPECT_FALSE(contains(c.err, "Node is busy.")) << c;
}

// [TC-B1-04] 验证普通变更 API 的参数校验先于节点准入锁获取。
// 1. 在 node-admission.lock 已被独占持有的状态下，传入非法参数（空连接 conn==nullptr、
//    非 36 位 UUID 的 only-tsb、非法 flags、DomainCreate 缺失 --name 或 --connect URI 不匹配）；
// 2. 全部返回 VirtrustRc::ERROR（1）而非 VirtrustRc::BUSY（4），证明参数校验在抢锁之前完成。
TEST_F(ArtifactAdmissionLockTest, ParameterValidationFailsBeforeAdmissionLock)
{
    makeRun();
    Lock lock(admission);
    for (auto op : {"start", "destroy", "undefine"}) {
        const std::vector<Args> mutations = {
            {"mutation", op, UUID, "0", "normal", "null"},
            {"mutation", op, "short", "0", "only", "conn"},
            {"mutation", op, UUID, "255", "normal", "conn"}
        };
        for (const auto &args : mutations) {
            auto r = api(args);
            EXPECT_EQ(r.code, 1) << r;
        }
    }
    const std::vector<Args> creates = {
        {"create", "/bin/false", "--debug"},
        {"create", "/bin/false", "--name", "test", "--connect", "qemu:///session"}
    };
    for (const auto &args : creates) {
        auto r = api(args);
        EXPECT_EQ(r.code, 1) << r;
    }
}

// [TC-B1-05] 验证守护进程未运行且 /run/virtrust 不存在时，普通变更 API 仍可独立完成准入获取。
// 1. 删除 /run/virtrust 且不启动 libvirtrustd，利用 legacy 锁将普通变更进程停留在准入之后；
// 2. 验证普通变更 API 自动创建权限为 0700 的 /run/virtrust 目录及 node-admission.lock，并成功持有共享准入锁。
TEST_F(ArtifactAdmissionLockTest, OrdinaryApisWorkWithoutDaemonRunning)
{
    fs::remove(runtimeDir);
    std::unique_ptr<ProcessRunner> process;
    {
        Lock lock(ordinary);
        auto cmd = env.MakeCommand("test_api", {"mutation", "destroy", UUID, "0", "normal", "conn"});
        process = std::make_unique<ProcessRunner>(cmd);
        auto deadline = std::chrono::steady_clock::now() + 3s;
        while (available(admission) && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(10ms);
        }
        EXPECT_FALSE(available(admission));
        EXPECT_TRUE(fs::exists(admission));
        struct stat st{};
        ASSERT_EQ(stat(runtimeDir.c_str(), &st), 0);
        EXPECT_EQ(st.st_mode & ALL_PERMISSION_BITS, S_IRWXU);
    }
    auto r = process->Wait();
    EXPECT_EQ(r.code, 1) << r;
}

// [TC-E1-01] 验证迁移接口在预检查阶段拒绝远端或空源 URI。
// 1. 源 URI 传入远端 qemu+tls:// 或空串时，DomainMigrate API 与 virtrust-sh migrate 均直接失败；
// 2. 返回 FAILED_BEFORE_EFFECT / PREFLIGHT / SOURCE / VALIDATE / VALIDATION 诊断且无需人工核查。
TEST_F(ArtifactCliValidationTest, MigrateRejectsNonLocalSourceUri)
{
    for (std::string src : {DEST_URI, std::string()}) {
        preflight(api({"migrate", src, DEST_URI, "16"}), false);
        preflight(cli({"-c", src, "migrate", "test", DEST_URI}), true);
    }
}

// [TC-E1-02] 验证迁移预检查拒绝非法目的 URI 与不支持的 flags，且输出/日志不泄露非法 URI 原文。
// 1. 非 qemu+tls://、非 /system 路径、含 query/fragment、前导零 IP、非 IPv4 主机名、端口 0 或 >65535
//    均在 API 与 CLI 的预检查阶段返回 FAILED_BEFORE_EFFECT；
// 2. 标准输出、标准错误与 virtrust.log 均不回显包含潜在敏感信息的原始 destUri；
// 3. 传入不支持的迁移 flags（如 1）也在预检查阶段被拦截。
TEST_F(ArtifactCliValidationTest, MigrateRejectsInvalidDestinationUriAndFlags)
{
    for (auto dest : Args{"qemu:///system", DEST_URI + "/other", DEST_URI + "?secret", DEST_URI + "#secret",
                          "qemu+tls://0127.0.0.2/system", "qemu+tls://localhost/system",
                          "qemu+tls://127.0.0.2:0/system", "qemu+tls://127.0.0.2:65536/system"}) {
        auto a = api({"migrate", "qemu:///system", dest, "16"});
        auto c = cli({"-c", "qemu:///system", "migrate", "test", dest});
        preflight(a, false);
        preflight(c, true);
        EXPECT_FALSE(contains(a.out + a.err + c.out + c.err + readFile(env.work / "virtrust.log"), dest)) << dest;
    }
    preflight(api({"migrate", "qemu:///system", DEST_URI, "1"}), false);
}

// [TC-E1-03] 验证守护进程 UDS DomainMigrate 入口独立执行入参校验，不依赖客户端前置校验。
// 1. 绕过 libvirtrust-shared.so，直连 /run/virtrust/rpc.sock 分别发送非法 destUri、localUri、flags、attempt_id；
// 2. 守护进程全部拦截并返回 result=1、outcome=FAILED_BEFORE_EFFECT；
// 3. 当请求携带合法 attempt_id 时，响应中正确回填该 attempt_id。
TEST_F(ArtifactCliValidationTest, UdsMigrateEndpointIndependentlyValidatesInputs)
{
    env.Start();
    DestinationPeerClient client("unix:" + uds.string());
    enum class InvalidField { DESTINATION, SOURCE, FLAGS, ATTEMPT_ID };
    const InvalidField cases[] = {InvalidField::DESTINATION, InvalidField::SOURCE,
                                  InvalidField::FLAGS, InvalidField::ATTEMPT_ID};
    constexpr auto offlineFlags = VIR_MIGRATE_OFFLINE | VIR_MIGRATE_PERSIST_DEST | VIR_MIGRATE_UNDEFINE_SOURCE;
    for (auto field : cases) {
        wire::DomainMigraterRequest q;
        q.set_domainname("test");
        q.set_uuid(UUID);
        q.set_desturi(field == InvalidField::DESTINATION ? "bad" : DEST_URI);
        q.set_localuri(field == InvalidField::SOURCE ? "remote" : "qemu:///system");
        q.set_flags(field == InvalidField::FLAGS ? 0 : offlineFlags);
        q.set_attempt_id(field == InvalidField::ATTEMPT_ID ? "bad" : ATTEMPT);
        auto r = client.Migrate(q);
        EXPECT_EQ(r.result(), 1u);
        EXPECT_EQ(r.diagnostic().outcome(), wire::MIGRATION_OUTCOME_FAILED_BEFORE_EFFECT);
        if (field != InvalidField::ATTEMPT_ID) {
            EXPECT_EQ(r.attempt_id(), ATTEMPT);
        }
    }
}

// [TC-E1-04] 验证公开 API FormatMigrationResult 的格式化字段完整性与敏感数据过滤。
// 1. 成功结果固定输出 "Migration succeeded."；
// 2. UNKNOWN + DESTINATION_COMMIT + NOTIFY_PEER + GRPC 包含完整结构化字段、raw_code、attempt_id、
//    compensation[0]、人工核查提示及“目的端可能已提交”专项提示；
// 3. 非法 attempt_id（如 "secret"）与 hasRawCode=false 均被过滤不输出；
// 4. PARTIAL 与 FAILED_BEFORE_EFFECT 正确展示 confirmed_steps，不误附加未知终态提示，且按需输出人工核查提示。
TEST_F(ArtifactCliValidationTest, FormatMigrationResultOmitsSensitiveDataAndFormatsFields)
{
    auto r = api({"format"});
    ASSERT_EQ(r.code, 0) << r;
    auto f = lines(r.out);
    ASSERT_EQ(f.size(), 5u) << r;
    EXPECT_EQ(f[0], "Migration succeeded.");
    const auto &unknown = f[1];
    const auto &redacted = f[2];
    const auto &partial = f[3];
    const auto &failed = f[4];
    for (auto key : Args{"outcome=UNKNOWN", "stage=DESTINATION_COMMIT", "side=SOURCE", "operation=NOTIFY_PEER",
                         "origin=GRPC", "raw_code=14", "confirmed_steps=", "attempt_id=" + ATTEMPT,
                         "compensation[0]:", "Manual verification required.",
                         "Destination may have committed despite the missing final reply."}) {
        EXPECT_TRUE(contains(unknown, key)) << r;
    }
    EXPECT_FALSE(contains(redacted, "secret"));
    EXPECT_FALSE(contains(redacted, "raw_code="));
    EXPECT_TRUE(contains(partial, "outcome=PARTIAL"));
    EXPECT_TRUE(contains(failed, "outcome=FAILED_BEFORE_EFFECT"));
    for (const auto &line : {partial, failed}) {
        for (auto key : {"stage=DESTINATION_COMMIT", "side=SOURCE", "operation=NOTIFY_PEER", "origin=GRPC"}) {
            EXPECT_TRUE(contains(line, key)) << r;
        }
        EXPECT_TRUE(contains(line, "confirmed_steps=DESTINATION_CONFIRMED"));
        EXPECT_FALSE(contains(line, "Destination may have committed"));
    }
    EXPECT_TRUE(contains(partial, "Manual verification required."));
    EXPECT_FALSE(contains(failed, "Manual verification required."));
}

// [TC-G1-01] 验证 virtrust-sh migration-result 命令的参数校验与 root 权限校验。
// 1. 缺参/多参输出用法提示并返回 1；非法 UUID、非法 destUri、非小写十六进制 attempt-id 输出参数错误并返回 1；
// 2. 合法参数在非 root 权限下执行返回 1，且 stderr 包含 "Migration result query requires root."。
TEST_F(ArtifactQueryValidationTest, CliMigrationResultRejectsInvalidArgsAndNonRoot)
{
    const std::vector<Args> invalidQueries = {
        {}, {UUID, DEST_URI, ATTEMPT, "extra"}, {"bad", DEST_URI, ATTEMPT}, {UUID, "bad", ATTEMPT},
        {UUID, DEST_URI, std::string(ATTEMPT.size(), 'A')}
    };
    for (auto args : invalidQueries) {
        bool usage = args.size() != 3;
        args.insert(args.begin(), "migration-result");
        auto r = cli(args);
        EXPECT_EQ(r.code, 1) << r;
        EXPECT_TRUE(
            contains(r.out + r.err, usage ? "migration-result <uuid>" : "Invalid migration result query arguments."))
            << r;
    }
    auto r = cli({"migration-result", UUID, DEST_URI, ATTEMPT}, true);
    EXPECT_EQ(r.code, 1) << r;
    EXPECT_TRUE(contains(r.err, "Migration result query requires root.")) << r;
}

// [TC-G1-02] 验证 DomainQueryMigrationFinalResult 在非法入参或非 root 下直接返回 Unknown 且不触达 UDS。
// 1. 分别以空 UUID、非法 destUri、非法 attemptId（root）以及合法参数（非 root）调用查询 API；
// 2. 均安全返回 MigrationFinalState::Unknown（数值 0），且本地监听的 UDS 未收到任何连接请求。
TEST_F(ArtifactQueryValidationTest, ApiQueryFinalResultReturnsUnknownOnInvalidInputOrNonRoot)
{
    makeRun();
    ASSERT_EQ(chmod(runtimeDir.c_str(), S_IRWXU | S_IXGRP | S_IXOTH), 0);
    Fd listener(listenUnix(uds));
    ASSERT_EQ(chmod(uds.c_str(), ALL_PERMISSION_BITS), 0);
    const std::pair<Args, bool> cases[] = {
        {{"query", "", DEST_URI, ATTEMPT}, false}, {{"query", UUID, "bad", ATTEMPT}, false},
        {{"query", UUID, DEST_URI, "bad"}, false}, {{"query", UUID, DEST_URI, ATTEMPT}, true}
    };
    for (const auto &[args, nonRoot] : cases) {
        auto r = api(args, nonRoot);
        EXPECT_EQ(r.code, 0) << r;
        EXPECT_EQ(r.out, "0"); // 0 对应 MigrationFinalState::Unknown
        pollfd fd{listener.value, POLLIN, 0};
        EXPECT_EQ(poll(&fd, 1, 0), 0); // 确认未向 UDS 发起任何连接
    }
}
