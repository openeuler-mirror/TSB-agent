/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L1（外部边界桩）测试：覆盖目的端最终迁移结果记录与人工只读查询接口
// （QueryMigrationFinalResult RPC、DomainQueryMigrationFinalResult API 与 virtrust-sh migration-result CLI，对应 PR
// !118）。

#include "fixture.h"

using StubbedMigrationResultQueryTest = StubbedFixture;

// [TC-G2-01] 验证目的端正确记录成功终态，并在 UUID 或 attempt_id 不匹配时返回 UNKNOWN。
// 1. 跑完 5 阶段迁移且 Finish 成功结束后，按相同 uuid 与 attempt_id 查询返回 FINAL_RESULT_COMPLETED_SUCCESS；
// 2. 更换不同 UUID 或未知 attempt_id 查询均返回 FINAL_RESULT_UNKNOWN。
TEST_F(StubbedMigrationResultQueryTest, DestinationRecordsAndReturnsCompletedSuccessViaRpc)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::FINISH));
    EXPECT_EQ(dest->Query().state(), wire::FINAL_RESULT_COMPLETED_SUCCESS);
    EXPECT_EQ(dest->Query(ATTEMPT, "00000000-1234-1234-1234-123456789abc").state(), wire::FINAL_RESULT_UNKNOWN);
    EXPECT_EQ(dest->Query(OTHER_ATTEMPT).state(), wire::FINAL_RESULT_UNKNOWN);
}

// [TC-G2-02] 验证目的端准确记录失败终态与诊断信息，不因源端上报失败通知的 ACK=0 而误判成功。
// 1. 场景 1：Finish 阶段目的端 MigrationNotify 失败（原始码 71），查询返回 COMPLETED_FAILURE 且附带
//    side=DESTINATION, raw_code=71 诊断；
// 2. 场景 2：新尝试在 Finish 阶段收到源端上报的失败结果（finishResult=1），即使目的端 ACK result=0，
//    查询仍返回 COMPLETED_FAILURE。
TEST_F(StubbedMigrationResultQueryTest, DestinationRecordsCompletedFailureWithDiagnostic)
{
    destination();
    // 场景 1：目的端自身提交失败
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::DATA));
    constexpr int notifyError = 71;
    ctl.Set("MigrationNotify.rc.1", notifyError);
    auto finish = dest->Step(Stage::FINISH);
    ASSERT_TRUE(finish.status.ok());
    EXPECT_NE(finish.result, 0u);
    auto failed = dest->Query();
    EXPECT_EQ(failed.state(), wire::FINAL_RESULT_COMPLETED_FAILURE);
    ASSERT_TRUE(failed.has_diagnostic());
    ASSERT_TRUE(failed.diagnostic().has_primary_error());
    auto &err = failed.diagnostic().primary_error();
    EXPECT_EQ(err.side(), wire::MIGRATION_SIDE_DESTINATION);
    EXPECT_TRUE(err.has_raw_code());
    EXPECT_EQ(err.raw_code(), notifyError);
    // 场景 2：源端通知失败（finishResult=1），目的端确认收到(ACK=0)但记录终态为 COMPLETED_FAILURE
    for (auto stage : {Stage::PREPARE, Stage::EXCHANGE, Stage::START, Stage::DATA}) {
        auto r = dest->Step(stage, OTHER_ATTEMPT);
        ASSERT_TRUE(r.status.ok());
        ASSERT_EQ(r.result, 0u);
    }
    auto ack = dest->Step(Stage::FINISH, OTHER_ATTEMPT, UUID, false, 1);
    ASSERT_TRUE(ack.status.ok());
    EXPECT_EQ(ack.result, 0u);
    EXPECT_EQ(dest->Query(OTHER_ATTEMPT).state(), wire::FINAL_RESULT_COMPLETED_FAILURE);
}

// [TC-G2-03] 验证 Finish 阶段正在执行期间查询立即返回 IN_PROGRESS（不阻塞），完成后转为 COMPLETED_SUCCESS。
// 1. 通过门闩暂停目的端 Finish 阶段的 MigrationNotify；
// 2. 并发调用 QueryMigrationFinalResult 立即返回 FINAL_RESULT_IN_PROGRESS；
// 3. 放行并完成 Finish 后再次查询返回 FINAL_RESULT_COMPLETED_SUCCESS。
TEST_F(StubbedMigrationResultQueryTest, DestinationReportsInProgressWhileFinishIsRunning)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::DATA));
    FileGate gate(ctl, "MigrationNotify");
    auto pending = std::async(std::launch::async, [this] { return dest->Step(Stage::FINISH); });
    ASSERT_TRUE(ctl.Reached("MigrationNotify"));
    EXPECT_EQ(dest->Query().state(), wire::FINAL_RESULT_IN_PROGRESS);
    gate.Release();
    auto r = pending.get();
    ASSERT_TRUE(r.status.ok());
    EXPECT_EQ(r.result, 0u);
    EXPECT_EQ(dest->Query().state(), wire::FINAL_RESULT_COMPLETED_SUCCESS);
}

// [TC-G2-04] 验证人工只读查询（API 与 CLI）在节点准入锁被占用时不受 BUSY 阻塞，并正确转发全部 4 种查询状态。
// 1. 预先持有 /run/virtrust/node-admission.lock 独占锁，验证 API 与 CLI 只读查询均无需申请准入锁；
// 2. 依次模拟远端返回 UNKNOWN(0) / IN_PROGRESS(1) / COMPLETED_SUCCESS(2) / COMPLETED_FAILURE(3)：
//    - API 准确返回对应状态枚举值，且转发的 RPC 请求携带正确 uuid 与 attempt_id；
//    - CLI 仅在 COMPLETED_SUCCESS 时返回退出码 0 并在 stdout 提示单独核对源端清理；
//    - 其余 3 种状态 CLI 返回退出码 1，并在 stderr 输出对应状态名。UNKNOWN 和 IN_PROGRESS
//    校验操作提示，COMPLETED_FAILURE 校验 outcome=PARTIAL。
TEST_F(StubbedMigrationResultQueryTest, ManualQueryViaApiAndCliForwardsAllFourStatesWithoutAdmission)
{
    source();
    Lock lock(admission); // 模拟节点忙碌，验证只读查询不被准入锁阻塞
    struct QueryCase {
        wire::FinalResultState state;
        const char *name;
        const char *note;
    };
    const QueryCase cases[] = {
        {wire::FINAL_RESULT_UNKNOWN, "UNKNOWN", "Verify both nodes before retrying."},
        {wire::FINAL_RESULT_IN_PROGRESS, "IN_PROGRESS", "do not retry migration."},
        {wire::FINAL_RESULT_COMPLETED_SUCCESS, "COMPLETED_SUCCESS", "Verify source cleanup separately."},
        {wire::FINAL_RESULT_COMPLETED_FAILURE, "COMPLETED_FAILURE", "outcome=PARTIAL"}
    };
    size_t expectedCalls = 0;
    for (const auto &test : cases) {
        auto state = test.state;
        peer->on(Stage::QUERY, [state](int, const Message &, Message &reply) {
            auto &r = static_cast<wire::QueryMigrationFinalResultReply &>(reply);
            r.set_state(state);
            if (state == wire::FINAL_RESULT_COMPLETED_FAILURE) {
                auto d = r.mutable_diagnostic();
                d->set_outcome(wire::MIGRATION_OUTCOME_PARTIAL);
                d->mutable_primary_error()->set_stage(wire::MIGRATION_STAGE_DESTINATION_COMMIT);
            }
            return grpc::Status::OK;
        });
        auto a = api({"query", UUID, DEST_URI, ATTEMPT});
        EXPECT_EQ(a.code, 0) << a;
        EXPECT_EQ(a.out, std::to_string(state)) << a;
        ASSERT_EQ(peer->requests(Stage::QUERY).size(), ++expectedCalls);
        auto c = cli({"migration-result", UUID, DEST_URI, ATTEMPT});
        bool succeeded = state == wire::FINAL_RESULT_COMPLETED_SUCCESS;
        EXPECT_EQ(c.code, succeeded ? 0 : 1) << c;
        const auto &msg = succeeded ? c.out : c.err;
        EXPECT_TRUE(contains(msg, test.name)) << c;
        EXPECT_TRUE(contains(msg, test.note)) << c;
        auto calls = peer->requests(Stage::QUERY);
        ASSERT_EQ(calls.size(), ++expectedCalls);
        for (auto &bytes : calls) {
            wire::QueryMigrationFinalResultRequest req;
            ASSERT_TRUE(req.ParseFromString(bytes));
            EXPECT_EQ(req.uuid(), UUID);
            EXPECT_EQ(req.attempt_id(), ATTEMPT);
        }
    }
}

// [TC-G2-05] 验证同一 UUID 开启新尝试并处于活跃态时，查询旧尝试的最终结果返回 UNKNOWN。
// 1. 尝试 A（attempt）完整结束并确认可查到 COMPLETED_SUCCESS；
// 2. 同 UUID 开启新尝试 B（otherAttempt）的 Prepare 后，再次查询旧尝试 A 返回 FINAL_RESULT_UNKNOWN，
//    防止旧记录误导当前迁移任务。
TEST_F(StubbedMigrationResultQueryTest, QueryReturnsUnknownWhenDifferentAttemptSessionIsActive)
{
    destination();
    ASSERT_NO_FATAL_FAILURE(AdvanceThrough(Stage::FINISH));
    ASSERT_EQ(dest->Query().state(), wire::FINAL_RESULT_COMPLETED_SUCCESS);
    auto next = dest->Step(Stage::PREPARE, OTHER_ATTEMPT);
    ASSERT_TRUE(next.status.ok());
    ASSERT_EQ(next.result, 0u);
    EXPECT_EQ(dest->Query().state(), wire::FINAL_RESULT_UNKNOWN);
}
