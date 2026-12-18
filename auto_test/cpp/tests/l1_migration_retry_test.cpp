/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L1（外部边界桩）测试：覆盖节点间迁移 RPC 的 UNAVAILABLE 有界重试、不可重试错误立即停止、
// 目的端 IN_PROGRESS 轮询不消耗网络重试配额、数据传输/最终确认未知结果保护与自动核查（对应 PR !117 / !118）。

#include "fixture.h"

using StubbedMigrationRetryTest = StubbedFixture;

static grpc::Status unavailable(int, const Message &, Message &)
{
    return {grpc::StatusCode::UNAVAILABLE, "temporary"};
}

// [TC-F1-01] 验证短暂 UNAVAILABLE 抖动时按配置自动重试，携带相同 attempt_id 与一致负载并最终成功。
// 1. 配置 rpcRetryMaxAttempts=3，分别在 Prepare 与 Data 阶段注入前 2 次 UNAVAILABLE、第 3 次成功；
// 2. 迁移均在第 3 次请求后成功，3 次请求的序列化字节完全一致，且 attempt_id 与最终迁移结果一致。
TEST_F(StubbedMigrationRetryTest, TransientUnavailableRetriesWithSameAttemptIdAndSucceeds)
{
    source(R"({"rpcRetryMaxAttempts":3,"rpcRetryInitialBackoffMs":20,"rpcRetryMaxBackoffMs":80})");
    for (auto stage : {Stage::PREPARE, Stage::DATA}) {
        constexpr unsigned MAX_ATTEMPTS = 3;
        size_t baseline = peer->requests(stage).size();
        peer->on(stage, [baseline](int n, const Message &, Message &) {
            if (static_cast<size_t>(n) < baseline + MAX_ATTEMPTS) {
                return grpc::Status(grpc::UNAVAILABLE, "temporary");
            }
            return grpc::Status::OK;
        });
        auto r = migrate();
        ASSERT_NO_FATAL_FAILURE(success(r));
        peer->on(stage, {});
        auto calls = peer->requests(stage);
        ASSERT_EQ(calls.size(), baseline + MAX_ATTEMPTS);
        EXPECT_EQ(calls[baseline], calls[baseline + 1]);
        EXPECT_EQ(calls[baseline], calls.back());
        std::string id;
        if (stage == Stage::PREPARE) {
            wire::PrepareMigRequest req;
            ASSERT_TRUE(req.ParseFromString(calls.back()));
            id = req.attempt_id();
        } else {
            wire::VRsourceInfoRequest req;
            ASSERT_TRUE(req.ParseFromString(calls.back()));
            id = req.attempt_id();
        }
        EXPECT_EQ(id, lines(r.out).front());
    }
}

// [TC-F1-02] 验证持续 UNAVAILABLE 时重试严格受限于 rpcRetryMaxAttempts 配置上限。
// 1. 默认配置 rpcRetryMaxAttempts=2，Prepare 持续返回 UNAVAILABLE；
// 2. 验证源端总请求次数严格为 2 次即收敛返回 origin=GRPC 失败诊断，不超限重试。
TEST_F(StubbedMigrationRetryTest, RetryStopsAtConfiguredMaxAttemptsOnPersistentUnavailable)
{
    source();
    peer->on(Stage::PREPARE, unavailable);
    failure(migrate(), {"origin=GRPC"});
    EXPECT_EQ(peer->requests(Stage::PREPARE).size(), 2u);
}

// [TC-F1-03] 验证非可重试的 gRPC 状态码不会触发任何重试。
// 1. Prepare 分别返回 INVALID_ARGUMENT / FAILED_PRECONDITION / ABORTED；
// 2. 每种错误均立即返回 origin=GRPC 失败，且该次迁移发往对端的请求次数严格为 1。
TEST_F(StubbedMigrationRetryTest, NonRetryableGrpcErrorDoesNotRetry)
{
    source();
    unsigned count = 0;
    for (auto code : {grpc::INVALID_ARGUMENT, grpc::FAILED_PRECONDITION, grpc::ABORTED}) {
        peer->on(Stage::PREPARE, [code](int, const Message &, Message &) { return grpc::Status(code, "injected"); });
        failure(migrate(), {"origin=GRPC"});
        EXPECT_EQ(peer->requests(Stage::PREPARE).size(), ++count);
    }
}

// [TC-F1-04] 验证目的端返回 step-in-progress 轮询不消耗网络失败重试配额（rpcRetryMaxAttempts）。
// 1. 在 rpcRetryMaxAttempts=2 下，Data 阶段连续 4 次返回 UNAVAILABLE + detail "virtrust.migration.step-in-progress"，
//    第 5 次返回成功；
// 2. 源端持续轮询直至第 5 次成功（请求总数为 5，未因超过 2 次而提前失败）。
TEST_F(StubbedMigrationRetryTest, InProgressPollingDoesNotConsumeNetworkRetryQuota)
{
    source();
    constexpr int inProgressReplies = 4;
    peer->on(Stage::DATA, [](int n, const Message &, Message &) {
        if (n <= inProgressReplies) {
            return grpc::Status(grpc::UNAVAILABLE, "processing", "virtrust.migration.step-in-progress");
        }
        return grpc::Status::OK;
    });
    success(migrate());
    EXPECT_EQ(peer->requests(Stage::DATA).size(), inProgressReplies + 1);
}

// [TC-F1-05] 验证数据传输（DATA_TRANSFER）阶段因网络错误耗尽重试导致结果未知时，绝不误回滚或误删源端。
// 1. SendVRsourceData 持续返回 UNAVAILABLE 耗尽 2 次尝试；
// 2. 返回 UNKNOWN / DATA_TRANSFER / origin=GRPC / Manual verification required.；
// 3. 不发送 Finish 撤销通知，且不调用 virDomainUndefineFlags 或 RemoveVRoot。
TEST_F(StubbedMigrationRetryTest, DataTransferUnknownReplyDoesNotUndoOrDeleteSource)
{
    source();
    peer->on(Stage::DATA, unavailable);
    failure(migrate(), {"UNKNOWN", "DATA_TRANSFER", "origin=GRPC", "Manual verification required."});
    EXPECT_EQ(peer->requests(Stage::DATA).size(), 2u);
    EXPECT_TRUE(peer->requests(Stage::FINISH).empty());
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
}

// [TC-F1-06] 验证最终通知无回复时，源端自动发起 QueryMigrationFinalResult 核查并在确认成功后继续清理源端。
// 1. NotifyVRMigrateResult(Finish) 持续 UNAVAILABLE 耗尽 2 次尝试；
// 2. 源端使用相同 uuid 与 attempt_id 自动发起 QueryMigrationFinalResult：第 1 次返回 IN_PROGRESS、
//    第 2 次返回 COMPLETED_SUCCESS；
// 3. 源端仅在查询确认 COMPLETED_SUCCESS 之后，按序执行 RemoveVRoot -> virDomainUndefineFlags 并返回 SUCCESS。
TEST_F(StubbedMigrationRetryTest, MissingFinalNotifyReplyAutoQueriesDestinationAndProceedsIfSuccess)
{
    source();
    peer->on(Stage::FINISH, unavailable);
    peer->on(Stage::QUERY, [this](int n, const Message &, Message &reply) {
        ctl.Record("query");
        static_cast<wire::QueryMigrationFinalResultReply &>(reply).set_state(
            n == 1 ? wire::FINAL_RESULT_IN_PROGRESS : wire::FINAL_RESULT_COMPLETED_SUCCESS);
        return grpc::Status::OK;
    });
    auto result = migrate();
    ASSERT_NO_FATAL_FAILURE(success(result));
    auto finish = peer->requests(Stage::FINISH);
    ASSERT_EQ(finish.size(), 2u);
    wire::MigrateResultRequest last;
    ASSERT_TRUE(last.ParseFromString(finish.back()));
    auto queries = peer->requests(Stage::QUERY);
    ASSERT_EQ(queries.size(), 2u);
    for (auto &bytes : queries) {
        wire::QueryMigrationFinalResultRequest req;
        ASSERT_TRUE(req.ParseFromString(bytes));
        EXPECT_EQ(req.attempt_id(), last.attempt_id());
        EXPECT_EQ(req.uuid(), UUID);
    }
    auto events = ctl.Events();
    Args relevant;
    for (auto &e : events) {
        auto op = e.substr(0, e.find(' '));
        if (op == "query" || op == "RemoveVRoot" || op == "virDomainUndefineFlags") {
            relevant.push_back(op);
        }
    }
    EXPECT_EQ(relevant, (Args{"query", "query", "RemoveVRoot", "virDomainUndefineFlags"}));
}

// [TC-F1-07] 验证最终通知无回复且自动核查结果仍未知时，源端严格保留源端资源并输出人工核查引导。
// 1. Finish 持续 UNAVAILABLE 耗尽重试，且默认对端 Query 返回 UNKNOWN；
// 2. API 返回 UNKNOWN / DESTINATION_COMMIT / side=SOURCE / NOTIFY_PEER / origin=GRPC / 需人工核查；
// 3. CLI 返回退出码 1，stderr 携带对应 attempt_id= 及 "Destination may have committed despite the missing final
// reply."；
// 4. 源端绝不调用 RemoveVRoot 与 virDomainUndefineFlags（计数均为 0）。
TEST_F(StubbedMigrationRetryTest, MissingFinalNotifyReplyAndUnknownQueryPreservesSource)
{
    source();
    peer->on(Stage::FINISH, unavailable);
    failure(migrate(), {"UNKNOWN", "DESTINATION_COMMIT", "side=SOURCE", "NOTIFY_PEER", "origin=GRPC",
                        "Manual verification required."});
    EXPECT_EQ(peer->requests(Stage::FINISH).size(), 2u);
    ASSERT_FALSE(peer->requests(Stage::QUERY).empty());
    auto r = cli({"-c", "qemu:///system", "migrate", "test", DEST_URI});
    EXPECT_EQ(r.code, 1) << r;
    wire::QueryMigrationFinalResultRequest query;
    wire::MigrateResultRequest last;
    ASSERT_TRUE(query.ParseFromString(peer->requests(Stage::QUERY).back()));
    ASSERT_TRUE(last.ParseFromString(peer->requests(Stage::FINISH).back()));
    EXPECT_EQ(query.attempt_id(), last.attempt_id());
    EXPECT_TRUE(contains(r.err, "attempt_id=" + query.attempt_id())) << r;
    EXPECT_TRUE(contains(r.err, "Destination may have committed despite the missing final reply.")) << r;
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
}
