/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L1（外部边界桩）测试：覆盖普通变更 API/CLI 的节点共享准入锁、互斥语义、
// DomainCreate 连接 URI 校验、CLI 多候选连接按序切换及 fork/exec 子进程锁隔离（对应 PR !113）。

#include "fixture.h"

class L1OrdinaryAdmissionTest : public StubbedFixture {
protected:
    std::string installer() const
    {
        return env.paths->build / "stub_libs/fake_virt_install";
    }
};

using StubbedAdmissionTest = L1OrdinaryAdmissionTest;

// [TC-B2-01] 验证普通变更持节点共享锁（LOCK_SH），允许共享并发但互斥阻塞迁移独占锁（LOCK_EX）。
// 1. 通过桩门闩将普通变更（DomainDestroy --only-tsb）暂停在 StopVRoot 阶段；
// 2. 暂停期间 node-admission.lock 可再获 LOCK_SH（共享并发），但尝试获取 LOCK_EX 失败（互斥迁移）；
// 3. 放行门闩并等待变更成功返回后，LOCK_EX 恢复可获取。
TEST_F(StubbedAdmissionTest, OrdinaryMutationHoldsSharedLockAndBlocksMigration)
{
    FileGate gate(ctl, "StopVRoot");
    auto pending = std::async(std::launch::async, [this] { return mutate(); });
    ASSERT_TRUE(ctl.Reached("StopVRoot"));
    EXPECT_TRUE(available(admission, LOCK_SH));
    EXPECT_FALSE(available(admission));
    gate.Release();
    auto result = pending.get();
    EXPECT_EQ(result.code, 0) << result;
    EXPECT_TRUE(available(admission));
}

// [TC-B2-02] 验证 DomainCreate 拒绝与当前 ConnCtx 不匹配的显式 --connect/-c 参数，且不 fork 子进程。
// 1. ConnCtx 已连 qemu:///system 时，传入 --connect qemu:///session 或冲突的多组 -c 选项均返回 ERROR(1)；
// 2. 通过 create-no-child 探针（procfs 与 RUSAGE_CHILDREN）和桩计数确认未 fork 任何 virt-install 子进程。
TEST_F(StubbedAdmissionTest, DomainCreateRejectsMismatchedExplicitConnectUri)
{
    for (Args options : {Args{"--connect", "qemu:///session"}, Args{"-c", "qemu:///system", "-c", "qemu:///session"}}) {
        Args args = {"create-no-child", installer(), "--name", "test"};
        args.insert(args.end(), options.begin(), options.end());
        auto r = api(args);
        EXPECT_EQ(r.code, 1) << r;
    }
    EXPECT_EQ(ctl.Count("virt-install"), 0);
}

// [TC-B2-03] 验证 virtrust-sh create 多 -c 候选连接的按序切换策略与失败不回退语义。
// 1. 传入 -c qemu:///bad1 -c qemu:///system -c qemu:///session 时，先尝试 bad1 失败后再连 system 成功；
// 2. 当 system 连接成功但后续 virt-install 业务失败（rc=1）时，不再回退尝试后续候选 qemu:///session；
// 3. 传给 virt-install 的命令行参数中仅包含唯一一个 "--connect qemu:///system"。
TEST_F(StubbedAdmissionTest, CliCreateTriesCandidateConnectUrisInOrder)
{
    auto create = [this](bool bad) {
        Args args = {"-c", "qemu:///system", "-c", "qemu:///session", "create", "--name", "test"};
        if (bad) {
            args.insert(args.begin(), {"-c", "qemu:///bad1"});
        }
        auto command = env.MakeCommand("virtrust-sh", args);
        command.args.insert(command.args.begin(),
                            {std::string(TEST_SCRIPTS) + "/with_fake_virt_install.sh", installer()});
        return run(command);
    };
    // 分别覆盖 bad1->system 后业务成功(0)与业务失败(1)
    const int installerResults[] = {0, 1};
    for (int rc : installerResults) {
        ctl.Set("virt-install.rc", rc);
        auto result = create(true);
        EXPECT_EQ(result.code, rc) << result;
    }
    // 首个候选 qemu:///system 已连上但业务失败时，不应继续尝试 qemu:///session
    auto failed = create(false);
    EXPECT_EQ(failed.code, 1) << failed;
    EXPECT_EQ(ctl.Count("virt-install"), std::size(installerResults) + 1);
    Args opens;
    for (auto &e : ctl.Events()) {
        if (e.rfind("virConnectOpen", 0) == 0) {
            opens.push_back(e);
        }
    }
    EXPECT_EQ(opens,
              (Args{"virConnectOpen qemu:///bad1", "virConnectOpen qemu:///system", "virConnectOpen qemu:///bad1",
                    "virConnectOpen qemu:///system", "virConnectOpen qemu:///system"}));
    auto args = lines(readFile(env.work / "argv"));
    auto it = std::find(args.begin(), args.end(), "--connect");
    ASSERT_EQ(std::count(args.begin(), args.end(), "--connect"), 1);
    ASSERT_NE(std::next(it), args.end());
    EXPECT_EQ(*std::next(it), "qemu:///system");
}

// [TC-B2-04] 验证 DomainCreate 执行 fork/exec 期间的锁持有、子进程退出/信号处理及参数注入位置。
// 1. 子进程 virt-install 执行期间，node-admission.lock 保持共享锁（LOCK_SH 可得、LOCK_EX 互斥），结束后释放；
// 2. 子进程非零退出（rc=1）或被信号终止（rc=-1）时返回 ERROR 且不调用 CreateVRoot；仅成功退出（rc=0）后调用
// CreateVRoot；
// 3. 注入的 --connect qemu:///system、--noautoconsole、--noreboot 均只出现一次且位于 "--" 透传分隔符之前。
TEST_F(StubbedAdmissionTest, DomainCreateForkExecReleasesChildLockAndHandlesExit)
{
    int n = 0;
    for (int rc : {1, -1, 0}) { // 依次验证：非零退出、信号中止、正常退出
        ctl.Set("virt-install.rc", rc);
        FileGate gate(ctl, "virt-install");
        auto pending = std::async(std::launch::async,
                                  [this] { return api({"create", installer(), "--name", "test", "--", "tail"}); });
        ASSERT_TRUE(ctl.Reached("virt-install", ++n));
        EXPECT_FALSE(available(admission));
        EXPECT_TRUE(available(admission, LOCK_SH));
        gate.Release();
        auto r = pending.get();
        EXPECT_EQ(r.code, int(rc != 0)) << r;
        EXPECT_TRUE(available(admission));
        EXPECT_EQ(ctl.Count("CreateVRoot"), int(rc == 0));
    }
    auto args = lines(readFile(env.work / "argv"));
    auto sep = std::find(args.begin(), args.end(), "--");
    ASSERT_NE(sep, args.end());
    for (auto flag : {"--connect", "--noautoconsole", "--noreboot"}) {
        EXPECT_EQ(std::count(args.begin(), args.end(), flag), 1);
        EXPECT_NE(std::find(args.begin(), sep, flag), sep);
    }
    auto it = std::find(args.begin(), sep, "--connect");
    ASSERT_NE(it, sep);
    EXPECT_EQ(*std::next(it), "qemu:///system");
}
