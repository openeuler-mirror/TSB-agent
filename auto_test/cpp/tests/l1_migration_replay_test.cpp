/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L1（外部边界桩）测试：覆盖目的端迁移 RPC 的 attempt_id 校验、阶段级幂等回放、
// 同尝试负载冲突拒绝、并发重复处理中通知及跨尝试会话隔离（对应 PR !115 / !117）。

#include "fixture.h"

using StubbedMigrationReplayTest = StubbedFixture;

// [TC-D1-01] 验证目的端全部 5 个迁移 RPC 拒绝缺失或格式非法的 attempt_id。
// 1. 向 Prepare / Exchange / Start / Data / Finish 发送空串、长度非 32、含大写字母、含非十六进制字符的 attempt_id；
// 2. 全部返回 gRPC INVALID_ARGUMENT，且未触发任何 TSB 底层调用。
TEST_F(StubbedMigrationReplayTest, RejectMissingOrMalformedAttemptId)
{
    destination();
    const Args invalidIds = {"", std::string(ATTEMPT_ID_LENGTH - 1, 'a'), std::string(ATTEMPT_ID_LENGTH, 'A'),
                             std::string(ATTEMPT_ID_LENGTH, 'g')};
    for (const auto &id : invalidIds) {
        for (auto stage : {Stage::PREPARE, Stage::EXCHANGE, Stage::START, Stage::DATA, Stage::FINISH}) {
            SCOPED_TRACE(id + " stage " + std::to_string(static_cast<int>(stage)));
            EXPECT_EQ(dest->Step(stage, id).status.error_code(), grpc::StatusCode::INVALID_ARGUMENT);
        }
    }
    EXPECT_TRUE(ctl.Events().empty());
}

// [TC-D1-02] 验证相同 attempt_id 与相同负载的重试请求直接回放缓存响应，不重复执行有副作用操作。
// 1. 依次在 Prepare / Exchange / Start / Data / Finish 每个阶段发送两次完全一致的请求；
// 2. 第二次请求字节级回放第一次的响应（含 Exchange 的证书/公钥/tcm2Key 及会话结束后的 Finish 回放），
//    且桩事件序列无新增；
// 3. MigrationImportVrootCipher / CreateVRoot / MigrationNotify / MigrationGetCert 调用次数均严格为 1。
TEST_F(StubbedMigrationReplayTest, IdenticalRetryReplaysCachedReplyWithoutReExecution)
{
    destination();
    for (auto stage : {Stage::PREPARE, Stage::EXCHANGE, Stage::START, Stage::DATA, Stage::FINISH}) {
        auto first = dest->Step(stage);
        ASSERT_TRUE(first.status.ok());
        ASSERT_EQ(first.result, 0u);
        if (stage == Stage::EXCHANGE) {
            wire::EXchangePkAndReportReply exchange;
            ASSERT_TRUE(exchange.ParseFromString(first.bytes));
            EXPECT_FALSE(exchange.cert().empty());
            EXPECT_FALSE(exchange.publickey().empty());
            EXPECT_FALSE(exchange.tcm2key().empty());
        }
        auto before = ctl.Events();
        auto replay = dest->Step(stage);
        ASSERT_TRUE(replay.status.ok());
        EXPECT_EQ(replay.bytes, first.bytes);
        EXPECT_EQ(ctl.Events(), before);
    }
    for (auto op : {"MigrationImportVrootCipher", "CreateVRoot", "MigrationNotify", "MigrationGetCert"}) {
        EXPECT_EQ(ctl.Count(op), 1) << op;
    }
}

// [TC-D1-03] 验证同一 attempt_id 同一阶段重发时若篡改请求负载，则作为冲突拒绝。
// 1. 正常完成前 4 阶段（含 SendVRsourceData）后，使用相同 attempt_id 但不同请求负载重发 Data；
// 2. 返回 gRPC FAILED_PRECONDITION，且 MigrationImportVrootCipher 不会被再次执行（调用次数仍为 1）。
TEST_F(StubbedMigrationReplayTest, SameAttemptDifferentPayloadRejectedAsConflict)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::DATA));
    auto conflict = dest->Step(Stage::DATA, ATTEMPT, UUID, true);
    EXPECT_EQ(conflict.status.error_code(), grpc::StatusCode::FAILED_PRECONDITION);
    EXPECT_EQ(ctl.Count("MigrationImportVrootCipher"), 1);
}

// [TC-D1-04] 验证同一阶段请求正在处理期间收到并发重复请求时返回专用“处理中”错误，完成后恢复幂等回放。
// 1. 将首个 SendVRsourceData 暂停在 MigrationImportVrootCipher 阶段；
// 2. 并发发送相同 attempt_id 和负载的第二个 Data 请求，立即返回 gRPC UNAVAILABLE 且
//    error_details == "virtrust.migration.step-in-progress"；
// 3. 放行首个请求并成功后，第三次同请求收到与首次完全一致的回放响应，TSB 仅执行 1 次。
TEST_F(StubbedMigrationReplayTest, ConcurrentDuplicateRequestReturnsInProgressDetail)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::START));
    FileGate gate(ctl, "MigrationImportVrootCipher");
    auto pending = std::async(std::launch::async, [this] { return dest->Step(Stage::DATA); });
    ASSERT_TRUE(ctl.Reached("MigrationImportVrootCipher"));
    // 处理中并发重复请求应立即返回 step-in-progress，不并发重入 TSB
    auto duplicate = dest->Step(Stage::DATA);
    EXPECT_EQ(duplicate.status.error_code(), grpc::StatusCode::UNAVAILABLE);
    EXPECT_EQ(duplicate.status.error_details(), "virtrust.migration.step-in-progress");
    gate.Release();
    auto first = pending.get();
    ASSERT_TRUE(first.status.ok());
    ASSERT_EQ(first.result, 0u);
    // 首个请求完成后，再次重发命中缓存回放
    auto replay = dest->Step(Stage::DATA);
    ASSERT_TRUE(replay.status.ok());
    EXPECT_EQ(replay.bytes, first.bytes);
    EXPECT_EQ(ctl.Count("MigrationImportVrootCipher"), 1);
}

// [TC-D1-05] 验证活跃会话存在时，同 UUID 但不同 attempt_id 的后续阶段请求被拒绝且不破坏原会话。
// 1. 以 attempt 完成 Prepare 建立活跃会话后，用 otherAttempt 依次发送 Exchange / Start / Data / Finish；
// 2. 全部返回业务失败（origin=VALIDATION, operation=CHECK_IDENTITY）；
// 3. 原活跃会话未受破坏，使用原 attempt 仍可顺利跑完剩余全部阶段。
TEST_F(StubbedMigrationReplayTest, DifferentAttemptIdRejectedAgainstActiveSession)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::PREPARE));
    for (auto stage : {Stage::EXCHANGE, Stage::START, Stage::DATA, Stage::FINISH}) {
        auto r = dest->Step(stage, OTHER_ATTEMPT);
        ASSERT_TRUE(r.status.ok());
        EXPECT_NE(r.result, 0u);
        EXPECT_EQ(r.diagnostic.primary_error().origin(), wire::MIGRATION_ERROR_ORIGIN_VALIDATION);
        EXPECT_EQ(r.diagnostic.primary_error().operation(), wire::MIGRATION_OPERATION_CHECK_IDENTITY);
    }
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::FINISH));
}

// [TC-D1-06] 验证新尝试活跃期间，旧尝试的迟到回放请求会被拦截，防止越过新会话返回历史成功。
// 1. 尝试 A（attempt）完整结束 5 阶段后，同 UUID 开启新尝试 B（otherAttempt）并处于活跃态；
// 2. 此时重发尝试 A 的 Finish 请求，目的端返回 gRPC FAILED_PRECONDITION 予以拦截。
TEST_F(StubbedMigrationReplayTest, StaleAttemptReplayBlockedWhenNewAttemptActive)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::FINISH));
    auto next = dest->Step(Stage::PREPARE, OTHER_ATTEMPT);
    ASSERT_TRUE(next.status.ok());
    ASSERT_EQ(next.result, 0u);
    EXPECT_EQ(dest->Step(Stage::FINISH).status.error_code(), grpc::StatusCode::FAILED_PRECONDITION);
}
