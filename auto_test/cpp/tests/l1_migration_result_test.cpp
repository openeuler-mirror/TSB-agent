/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L1（外部边界桩）测试：覆盖离线迁移全链路成功顺序、守护进程获锁后状态复核、
// 目的端根因诊断透传、按 UUID 匹配补偿、源端清理重试上限及源端提交失败保护（对应 PR !116 / !117）。

#include "fixture.h"

using StubbedMigrationFlowTest = StubbedFixture;

// [TC-E2-01] 验证完整离线迁移成功流程、全部 6 个已确认步骤位以及“目的端确认后再按序清理源端”的顺序约束。
// 1. 门闩拦截 Finish 响应期间，确认源端尚未执行 RemoveVRoot 与 virDomainUndefineFlags；
// 2. 放行后验证迁移返回 SUCCESS、合法 32 位小写 attemptId、confirmedSteps=63（全部 6 个里程碑位）
//    且 RPC 顺序为 Prepare -> Exchange -> Start -> Data -> Finish；
// 3. 验证事件严格先后顺序：final-reply-ready（目的端已准备返回确认） < RemoveVRoot < virDomainUndefineFlags；
// 4. 同步验证 virtrust-sh migrate CLI 同样可成功跑通完整流程。
TEST_F(StubbedMigrationFlowTest, EndToEndMigrationSuccessRecordsAllConfirmedStepsAndOrder)
{
    auto gate = std::make_shared<ReplyGate>();
    source();
    peer->on(Stage::FINISH, [gate, this](int, const Message &, Message &) {
        if (!gate->Block()) {
            return grpc::Status(grpc::DEADLINE_EXCEEDED, "gate timed out");
        }
        ctl.Record("final-reply-ready");
        return grpc::Status::OK;
    });
    auto pending = std::async(std::launch::async, [this] { return migrate(); });
    {
        ScopedReplyGateRelease release(*gate);
        ASSERT_TRUE(gate->Reached());
        // 目的端尚未确认返回前，绝不能提前清理源端 VRoot 或虚机定义
        EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
        EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
        EXPECT_EQ(pending.wait_for(0ms), std::future_status::timeout);
    }
    success(pending.get());
    peer->on(Stage::FINISH, {});
    const std::vector<Stage> expected = {Stage::PREPARE, Stage::EXCHANGE, Stage::START, Stage::DATA, Stage::FINISH};
    EXPECT_EQ(peer->sequence(), expected);
    auto events = ctl.Events();
    for (auto &e : events) {
        e = e.substr(0, e.find(' '));
    }
    auto mark = std::find(events.begin(), events.end(), "final-reply-ready");
    auto remove = std::find(events.begin(), events.end(), "RemoveVRoot");
    auto undef = std::find(events.begin(), events.end(), "virDomainUndefineFlags");
    ASSERT_NE(undef, events.end());
    EXPECT_LT(mark, remove);
    EXPECT_LT(remove, undef);
    auto r = cli({"-c", "qemu:///system", "migrate", "test", DEST_URI});
    EXPECT_EQ(r.code, 0) << r;
    EXPECT_EQ(peer->requests(Stage::FINISH).size(), 2u);
}

// [TC-E2-02] 验证源端守护进程拿到节点独占锁后对源虚机存在性、身份一致性及关机状态的复核（TOCTOU 防护）。
// 1. 客户端初检时源虚机为 SHUTOFF（状态 5），守护进程持有独占锁后在复核窗口前将源虚机改为：
//    运行态（状态 1）、消失（空列表）、改名（renamed）或 UUID 变更；
// 2. 四种变更均在 PREFLIGHT 阶段拦截返回 FAILED_BEFORE_EFFECT，且不发起任何跨节点 RPC。
TEST_F(StubbedMigrationFlowTest, PreflightRecheckDetectsDomainStateChangeInDaemon)
{
    source();
    for (auto row :
         Args{"test " + UUID + " 1", "", "renamed " + UUID + " 5", "test 00000000" + UUID.substr(8) + " 5"}) {
        SCOPED_TRACE(row);
        ctl.Set("source.domains", "test " + UUID + " 5"); // 初始为 SHUTOFF(5)
        int n = ctl.Count("GetVRoots") + 2;
        FileGate gate(ctl, "GetVRoots." + std::to_string(n));
        auto pending = std::async(std::launch::async, [this] { return migrate(); });
        ASSERT_TRUE(ctl.Reached("GetVRoots", n));
        EXPECT_FALSE(available(admission));
        ctl.Set("source.domains", row); // 守护进程获锁后注入状态/身份变化
        gate.Release();
        failure(pending.get(), {"FAILED_BEFORE_EFFECT", "PREFLIGHT"});
        EXPECT_TRUE(peer->sequence().empty());
    }
}

// [TC-E2-03] 验证目的端密钥交换（KEY_EXCHANGE）失败时保留远端根因诊断，且不触发 libvirt 迁移或源端清理。
// 1. 目的端在 Exchange 阶段返回 side=DESTINATION, operation=VERIFY_REPORT, origin=TSB, raw_code=76；
// 2. 源端透传断言覆盖的远端根因诊断字段，且 virDomainMigrate3 / RemoveVRoot / virDomainUndefineFlags 调用次数均为 0。
TEST_F(StubbedMigrationFlowTest, DestinationKeyExchangeFailureStopsBeforeLibvirtTransfer)
{
    source();
    constexpr int verifyReportError = 76;
    peer->on(Stage::EXCHANGE, [](int, const Message &, Message &reply) {
        auto &r = static_cast<wire::EXchangePkAndReportReply &>(reply);
        r.set_result(1);
        auto d = r.mutable_diagnostic();
        d->set_outcome(wire::MIGRATION_OUTCOME_FAILED_BEFORE_EFFECT);
        auto e = d->mutable_primary_error();
        e->set_stage(wire::MIGRATION_STAGE_KEY_EXCHANGE);
        e->set_side(wire::MIGRATION_SIDE_DESTINATION);
        e->set_operation(wire::MIGRATION_OPERATION_VERIFY_REPORT);
        e->set_origin(wire::MIGRATION_ERROR_ORIGIN_TSB);
        e->set_has_raw_code(true);
        e->set_raw_code(verifyReportError);
        return grpc::Status::OK;
    });
    failure(migrate(), {"KEY_EXCHANGE", "DESTINATION", "VERIFY_REPORT", "origin=TSB",
                        "raw_code=" + std::to_string(verifyReportError)});
    for (auto op : {"virDomainMigrate3", "RemoveVRoot", "virDomainUndefineFlags"}) {
        EXPECT_EQ(ctl.Count(op), 0) << op;
    }
}

// [TC-E2-04] 验证数据传输阶段明确业务失败时的补偿边界：仅清理 UUID 匹配的目的端虚机定义，不误删源端。
// 1. 目的端 SendVRsourceData 返回业务失败（result=1），源端均会发送非零 result 的 Finish 通知（同 attempt_id）
//    且保留源端 VRoot（RemoveVRoot 计数为 0）；
// 2. 子场景 mismatch=0（目的端同名虚机 UUID 匹配）：执行目的端 virDomainUndefineFlags 补偿清理；
// 3. 子场景 mismatch=1（目的端同名虚机 UUID 不匹配）：拒绝删除目的端定义（undefine 总数保持 1 不再增加），
//    并记录 compensation[0] 错误、置位 Manual verification required.。
TEST_F(StubbedMigrationFlowTest, DataTransferBusinessFailureCompensatesOnlyMatchingDestUuid)
{
    source();
    peer->on(Stage::DATA, [](int, const Message &, Message &r) {
        static_cast<wire::VRsourceInfoReply &>(r).set_result(1);
        return grpc::Status::OK;
    });
    for (int mismatch : {0, 1}) {
        ctl.Set("wrong_uuid", mismatch);
        auto result = migrate();
        failure(result, {"DATA_TRANSFER"});
        auto calls = peer->requests(Stage::FINISH);
        ASSERT_EQ(calls.size(), mismatch + 1u);
        wire::MigrateResultRequest req;
        ASSERT_TRUE(req.ParseFromString(calls.back()));
        EXPECT_NE(req.result(), 0u);
        auto fields = lines(result.out);
        ASSERT_FALSE(fields.empty());
        EXPECT_EQ(req.attempt_id(), fields.front());
        if (mismatch) {
            failure(result, {"compensation[0]", "Manual verification required."});
        }
        EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 1); // 仅 mismatch=0 那次执行了目的端 undefine
        EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
        auto events = ctl.Events();
        EXPECT_NE(std::find(events.begin(), events.end(), "virDomainUndefineFlags destination"), events.end());
    }
}

// [TC-E2-05] 验证源端清理按 sourceCleanupMaxAttempts 有界重试，耗尽后准确上报 PARTIAL 及已完成位掩码。
// 配置 sourceCleanupMaxAttempts=2。
// 1. RemoveVRoot 第 1 次失败第 2 次成功时，迁移整体仍返回 SUCCESS（总调用 2 次）；
// 2. RemoveVRoot 持续失败时，共尝试 2 次即收敛返回 PARTIAL / SOURCE_CLEANUP / 需人工核查，
//    confirmedSteps=15（保留前 4 步含 DestinationConfirmed，未置位 SourceVRootRemoved）；
// 3. RemoveVRoot 成功但 virDomainUndefineFlags 持续失败时，共尝试 2 次即返回 PARTIAL / UNDEFINE_DOMAIN，
//    confirmedSteps=31（已置位 SourceVRootRemoved，未置位 SourceDefinitionUndefined）。
TEST_F(StubbedMigrationFlowTest, SourceCleanupRetriesWithinConfiguredBoundAndReportsPartial)
{
    source(R"({"sourceCleanupMaxAttempts":2})");
    // 场景 1：RemoveVRoot 首次失败、第 2 次尝试成功 -> 整体成功
    constexpr int removeVrootError = 77;
    constexpr int maxAttempts = 2;
    ctl.Set("RemoveVRoot.rc.1", removeVrootError);
    success(migrate());
    EXPECT_EQ(ctl.Count("RemoveVRoot"), maxAttempts);
    // 场景 2：RemoveVRoot 连续失败耗尽 2 次上限 -> PARTIAL，confirmedSteps=15（0b001111）
    int previousAttempts = ctl.Count("RemoveVRoot");
    ctl.Set("RemoveVRoot.rc", removeVrootError);
    auto result = migrate();
    failure(result, {"PARTIAL", "SOURCE_CLEANUP", "Manual verification required."});
    EXPECT_EQ(ctl.Count("RemoveVRoot") - previousAttempts, maxAttempts);
    auto fields = lines(result.out);
    ASSERT_GE(fields.size(), 2u);
    EXPECT_EQ(fields[1], "15") << result;
    // 场景 3：virDomainUndefineFlags 连续失败耗尽 2 次上限 -> PARTIAL，confirmedSteps=31（0b011111）
    ctl.Set("RemoveVRoot.rc", 0);
    ctl.Set("virDomainUndefineFlags.rc", -1);
    int before = ctl.Count("virDomainUndefineFlags");
    result = migrate();
    failure(result, {"PARTIAL", "SOURCE_CLEANUP", "UNDEFINE_DOMAIN", "Manual verification required."});
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), before + maxAttempts);
    fields = lines(result.out);
    ASSERT_GE(fields.size(), 2u);
    EXPECT_EQ(fields[1], "31") << result;
}

// [TC-E2-06] 验证源端 TSB 提交（SOURCE_COMMIT）失败时收紧补偿：不发反向撤销、不删除源端资源。
// 1. 注入源端 MigrationNotify 返回错误码 73；
// 2. 返回 SOURCE_COMMIT、raw_code=73 及 Manual verification required.；
// 3. 不向目的端发送 Finish 通知，且不调用 RemoveVRoot 与 virDomainUndefineFlags。
TEST_F(StubbedMigrationFlowTest, SourceCommitFailureDoesNotDeleteSourceOrSendUndo)
{
    source();
    constexpr int notifyError = 73;
    ctl.Set("MigrationNotify.rc", notifyError);
    failure(migrate(), {"SOURCE_COMMIT", "raw_code=" + std::to_string(notifyError), "Manual verification required."});
    EXPECT_TRUE(peer->requests(Stage::FINISH).empty());
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
}
