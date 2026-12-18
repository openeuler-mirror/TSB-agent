/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L1（外部边界桩）测试：覆盖源端与目的端守护进程在迁移全程持有的节点独占资格、
// 跨多阶段 RPC 锁保持、并发互斥以及失败/超时自动释放（对应 PR !114）。

#include "fixture.h"

using StubbedMigrationAdmissionTest = StubbedFixture;

// [TC-C1-01] 验证源端守护进程在迁移全程持有节点独占准入，并拒绝并发迁移与普通变更。
// 1. 利用对端门闩将源端迁移暂停在 PrepareMigration 阶段；
// 2. 暂停期间：普通变更返回 BUSY(4)；并发 DomainMigrate 返回 BUSY(4) 及 FAILED_BEFORE_EFFECT /
//    ACQUIRE_ADMISSION / side=SOURCE 且 manualCheckRequired=0；virtrust-sh migrate 退出码 1 并提示忙碌；
// 3. 迁移完成后独占锁立即释放，后续普通变更恢复成功。
TEST_F(StubbedMigrationAdmissionTest, SourceDaemonHoldsExclusiveAdmissionDuringMigration)
{
    auto gate = std::make_shared<ReplyGate>();
    source();
    peer->on(Stage::PREPARE, [gate](int, const Message &, Message &) {
        if (!gate->Block()) {
            return grpc::Status(grpc::DEADLINE_EXCEEDED, "gate timed out");
        }
        return grpc::Status::OK;
    });
    auto pending = std::async(std::launch::async, [this] { return migrate(); });
    {
        ScopedReplyGateRelease release(*gate);
        ASSERT_TRUE(gate->Reached());
        // 并发普通变更被拒返回 BUSY(4)
        auto mutation = mutate();
        EXPECT_EQ(mutation.code, BUSY_EXIT_CODE) << mutation;
        // 并发迁移 API 被拒返回 BUSY(4) 及源端准入诊断
        auto rejected = migrate();
        EXPECT_EQ(rejected.code, BUSY_EXIT_CODE) << rejected;
        for (auto f : {"FAILED_BEFORE_EFFECT", "ACQUIRE_ADMISSION", "side=SOURCE"}) {
            EXPECT_TRUE(contains(rejected.out, f)) << rejected;
        }
        EXPECT_TRUE(contains(rejected.out, "manualCheckRequired=0")) << rejected;
        EXPECT_FALSE(contains(rejected.out, "Manual verification required."));
        // 并发 CLI 迁移返回非零并打印忙碌提示
        auto busy = cli({"-c", "qemu:///system", "migrate", "test", DEST_URI});
        EXPECT_EQ(busy.code, 1) << busy;
        EXPECT_TRUE(contains(busy.err, "Node is busy.")) << busy;
    }
    success(pending.get());
    peer->on(Stage::PREPARE, {});
    EXPECT_TRUE(available(admission));
    auto r = mutate();
    EXPECT_EQ(r.code, 0) << r;
}

// [TC-C1-02] 验证目的端守护进程跨多阶段 RPC 持续持有节点独占准入，直到 Finish 完成才释放。
// 1. 依次执行 Prepare / Exchange / Start / Data 四个阶段，每个阶段完成后均验证：
//    本机普通变更返回 BUSY(4)，且另一笔不同 UUID 的 PrepareMigration 返回 BUSY(4)（side=DESTINATION,
//    operation=ACQUIRE_ADMISSION）；
// 2. 完成 NotifyVRMigrateResult(Finish) 后，节点独占锁立即释放。
TEST_F(StubbedMigrationAdmissionTest, DestinationDaemonHoldsExclusiveAdmissionAcrossRpcs)
{
    destination();
    for (auto stage : {Stage::PREPARE, Stage::EXCHANGE, Stage::START, Stage::DATA}) {
        auto r = dest->Step(stage);
        ASSERT_TRUE(r.status.ok());
        ASSERT_EQ(r.result, 0u);
        auto m = mutate();
        EXPECT_EQ(m.code, BUSY_EXIT_CODE) << m;
        auto busy = dest->Step(Stage::PREPARE, OTHER_ATTEMPT, "00000000-1234-1234-1234-123456789abc");
        ASSERT_TRUE(busy.status.ok());
        EXPECT_EQ(busy.result, BUSY_EXIT_CODE);
        EXPECT_EQ(busy.diagnostic.primary_error().side(), wire::MIGRATION_SIDE_DESTINATION);
        EXPECT_EQ(busy.diagnostic.primary_error().operation(), wire::MIGRATION_OPERATION_ACQUIRE_ADMISSION);
    }
    auto finish = dest->Step(Stage::FINISH);
    ASSERT_TRUE(finish.status.ok());
    EXPECT_EQ(finish.result, 0u);
    EXPECT_TRUE(available(admission));
}

// [TC-C1-03] 验证目的端 Prepare 阶段预检失败时立即释放节点独占准入与会话。
// 1. 注入目的端 VRoot 数量达到上限 32，使 PrepareMigration 失败并返回 PREPARE 阶段诊断；
// 2. 失败后 node-admission.lock 立即释放，恢复容量后下一笔新尝试的 Prepare 可立即成功。
TEST_F(StubbedMigrationAdmissionTest, DestinationPrepareFailureReleasesAdmissionImmediately)
{
    destination();
    constexpr int vrootCapacity = 32;
    ctl.Set("roots", vrootCapacity);
    auto failed = dest->Step(Stage::PREPARE);
    ASSERT_TRUE(failed.status.ok());
    EXPECT_EQ(failed.result, 1u);
    EXPECT_EQ(failed.diagnostic.primary_error().stage(), wire::MIGRATION_STAGE_PREPARE);
    EXPECT_TRUE(available(admission));
    ctl.Set("roots", 1);
    auto next = dest->Step(Stage::PREPARE, OTHER_ATTEMPT);
    ASSERT_TRUE(next.status.ok());
    EXPECT_EQ(next.result, 0u);
}

// [TC-C1-04] 验证目的端在 Prepare 之后的中间阶段发生业务失败时立即清理会话并释放独占准入。
// 1. Prepare 成功后，在 Exchange 阶段注入 VerifyTrustReport 失败（原始码 77）；
// 2. 验证响应携带原始错误码 77，且 node-admission.lock 立即释放、新尝试可立即 Prepare 成功。
TEST_F(StubbedMigrationAdmissionTest, DestinationMidStageFailureReleasesAdmissionImmediately)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::PREPARE));
    constexpr int verifyReportError = 77;
    ctl.Set("VerifyTrustReport.rc", verifyReportError);
    auto failed = dest->Step(Stage::EXCHANGE);
    ASSERT_TRUE(failed.status.ok());
    EXPECT_EQ(failed.result, 1u);
    EXPECT_EQ(failed.diagnostic.primary_error().raw_code(), verifyReportError);
    EXPECT_TRUE(available(admission));
    auto next = dest->Step(Stage::PREPARE, OTHER_ATTEMPT);
    ASSERT_TRUE(next.status.ok());
    EXPECT_EQ(next.result, 0u);
}

// [TC-C1-05] 验证目的端在源端失联后按会话超时机制自动清理会话并释放节点独占准入。
// 1. Prepare 成功后不再发送后续 RPC，确认初始状态下 node-admission.lock 处于占用状态；
// 2. 等待目的端会话超时（约 30s，最多轮询 36s，并断言至少等待 28s）后，节点独占锁自动释放。
TEST_F(StubbedMigrationAdmissionTest, DestinationSessionTimeoutReleasesAdmission)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::PREPARE));
    ASSERT_FALSE(available(admission));
    auto start = std::chrono::steady_clock::now();
    while (!available(admission) && std::chrono::steady_clock::now() - start < 36s) {
        std::this_thread::sleep_for(200ms);
    }
    EXPECT_TRUE(available(admission));
    EXPECT_GE(std::chrono::steady_clock::now() - start, 28s);
}
