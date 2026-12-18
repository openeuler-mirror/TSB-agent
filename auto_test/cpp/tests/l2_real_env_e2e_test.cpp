/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// L2（真实环境无桩端到端）测试：在真实 libvirtd + 真实 TSB + 真实双节点 libvirtrustd 环境下，
// 验证受管虚机列表与节点准入互斥，以及完整离线迁移与人工只读结果查询闭环（对应 PR !113 ~ !118）。
// 说明：需显式配置 VIRTRUST_TEST_MODE=real 及相关真实环境参数，未满足前提时自动跳过，严禁回退到桩。

#include <arpa/inet.h>
#include <rapidjson/document.h>

#include <limits>

#include "fixture.h"

class RealEnvE2ETest : public ArtifactFixture {
protected:
    std::string name = setting("VIRTRUST_REAL_VM_NAME");
    std::string vm = setting("VIRTRUST_REAL_VM_UUID");
    std::string src = setting("VIRTRUST_REAL_SOURCE_URI", "qemu:///system");

    void SetUp() override
    {
        if (setting("VIRTRUST_TEST_MODE") != "real") {
            GTEST_SKIP() << "Set VIRTRUST_TEST_MODE=real";
        }
        if (name.empty() || vm.empty()) {
            GTEST_SKIP() << "Missing VIRTRUST_REAL_VM_NAME or VIRTRUST_REAL_VM_UUID";
        }
        if (geteuid()) {
            GTEST_SKIP() << "requires root";
        }
    }

    Args records(const Result &r) const
    {
        Args rows;
        for (const auto &row : lines(r.out)) {
            if (row.rfind(vm + " ", 0) == 0) {
                rows.push_back(row);
            }
        }
        return rows;
    }

    Result remoteList(const std::string &host)
    {
        Args ssh{"/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"};
        auto sshConfig = setting("VIRTRUST_REAL_DEST_SSH_CONFIG");
        if (!sshConfig.empty()) {
            ssh.insert(ssh.end(), {"-F", sshConfig});
        }
        ssh.insert(ssh.end(), {"--", host,
                   R"(set -eu; dir=$(mktemp -d); trap 'rm -f "$dir/virtrust.log"; rmdir "$dir"' EXIT; )"
                   R"(cd "$dir"; /usr/bin/virtrust-sh -c qemu:///system list --all)"});
        return run({std::move(ssh), env.work}, 20s);
    }

    bool hasRemoteVm(const Result &r, bool shutOff = false) const
    {
        for (auto &row : lines(r.out)) {
            std::istringstream cols(row);
            std::string id;
            std::string domain;
            if ((cols >> id >> domain) && domain == name && (!shutOff || contains(row, "shut off"))) {
                return true;
            }
        }
        return false;
    }

    void CheckPortAvailable(const std::string &config)
    {
        rapidjson::Document doc;
        doc.Parse(readFile(config).c_str());
        ASSERT_TRUE(doc.IsObject());
        ASSERT_TRUE(!doc.HasMember("port") || doc["port"].IsInt());
        ASSERT_TRUE(!doc.HasMember("ip") || doc["ip"].IsString());
        int port = doc.HasMember("port") ? doc["port"].GetInt() : 5031;
        ASSERT_GT(port, 0);
        ASSERT_LE(port, std::numeric_limits<uint16_t>::max());
        std::string ip = doc.HasMember("ip") ? doc["ip"].GetString() : "127.0.0.1";
        try {
            Fd probe(listenTcp(port, ip));
        } catch (const std::system_error &e) {
            if (e.code().value() == EADDRINUSE) {
                FAIL() << ip << ":" << port
                       << " 已被占用。run_isolated.sh 共享宿主机网络命名空间，请先停用同端口服务或调整配置。";
            }
            throw;
        }
    }

    void CheckDomainsBeforeMigration(const std::string &remote, const std::string &host)
    {
        auto managed = api({"list", src});
        ASSERT_EQ(managed.code, 0) << managed;
        ASSERT_EQ(records(managed), (Args{vm + " " + name + " 5"}));
        auto defined = api({"defined", remote, name});
        ASSERT_EQ(defined.code, 0) << defined;
        ASSERT_EQ(defined.out, "absent");
        auto before = remoteList(host);
        ASSERT_EQ(before.code, 0) << before;
        ASSERT_FALSE(hasRemoteVm(before));
        ASSERT_FALSE(contains(before.err + before.out, vm)) << before;
    }

    void CheckDomainsAfterMigration(const std::string &remote, const std::string &host)
    {
        auto after = api({"list", src});
        ASSERT_EQ(after.code, 0) << after;
        EXPECT_TRUE(records(after).empty());
        for (auto uri : {src, remote}) {
            auto r = api({"defined", uri, name});
            EXPECT_EQ(r.code, 0) << r;
            EXPECT_EQ(r.out, uri == src ? "absent" : "present");
        }
        auto listed = cli({"-c", src, "list", "--all"});
        EXPECT_EQ(listed.code, 0) << listed;
        EXPECT_FALSE(contains(listed.err, vm)) << listed;
        auto target = remoteList(host);
        ASSERT_EQ(target.code, 0) << target;
        EXPECT_TRUE(hasRemoteVm(target, true)) << target;
        EXPECT_FALSE(contains(target.err, vm)) << target;
    }
};

// [TC-H1-01] 真实环境冒烟测试：验证受管虚机列表查询与节点独占锁下的普通变更 BUSY 拦截。
// 1. 真实 libvirtd + TSB 环境下 DomainList 能准确查出目标受管虚机（UUID 与名称匹配）；
// 2. 持有本机 node-admission.lock 独占锁期间，DomainDestroy(--only-tsb) 返回 BUSY(4)，
//    virtrust-sh destroy --only-tsb 返回 1 且输出忙碌提示；
// 3. 释放锁后再次查询 DomainList，确认目标虚机状态未发生任何实际变更。
TEST_F(RealEnvE2ETest, RealEnvOrdinaryAdmissionAndListSmoke)
{
    env.Prepare(false);
    auto list = api({"list", src});
    ASSERT_EQ(list.code, 0) << list;
    auto before = records(list);
    ASSERT_EQ(before.size(), 1u);
    EXPECT_EQ(before.front().substr(0, before.front().rfind(' ')), vm + " " + name);
    {
        makeRun();
        Lock lock(admission);
        auto mutation = api({"mutation", "destroy", vm, "0", "only", "conn"});
        EXPECT_EQ(mutation.code, BUSY_EXIT_CODE) << mutation;
        auto busy = cli({"-c", src, "destroy", "--only-tsb", vm});
        EXPECT_EQ(busy.code, 1) << busy;
        EXPECT_TRUE(contains(busy.err, "Node is busy.")) << busy;
    }
    auto after = api({"list", src});
    ASSERT_EQ(after.code, 0) << after;
    EXPECT_EQ(records(after), before);
}

// [TC-H1-02] 真实双节点端到端测试：验证关机态受管虚机离线迁移全链路与迁移后人工结果查询。
// 1. 前置核查：本地监听端口未冲突、URI 合法、源端目标虚机处于关机态（状态 5）、目的端尚不存在该虚机；
// 2. 启动本机真实 libvirtrustd 执行 DomainMigrate，验证返回 rc=0、outcome=SUCCESS(1)、
//    manualCheckRequired=0、合法 32 位小写 attemptId、confirmedSteps=63（全部 6 步确认）及成功提示；
// 3. 使用返回的 attemptId 执行 virtrust-sh migration-result，验证返回退出码 0 且包含 COMPLETED_SUCCESS；
// 4. 迁移后核验两端虚机定义和受管列表：源端已无该虚机，目的端存在虚机且状态为 shut off。
TEST_F(RealEnvE2ETest, RealEnvOfflineMigrationAndManualResultQuery)
{
    auto remote = setting("VIRTRUST_REAL_DEST_URI");
    if (remote.empty()) {
        GTEST_SKIP() << "Missing VIRTRUST_REAL_DEST_URI";
    }
    auto config = setting("VIRTRUST_REAL_CONFIG", "/etc/virtrust/config.json");
    if (!fs::is_regular_file(config)) {
        GTEST_SKIP() << "Missing real configuration " << config;
    }
    env.Prepare(false);
    // 1. 校验真实配置端口未被占用，避免与宿主机已有 libvirtrustd 冲突
    ASSERT_NO_FATAL_FAILURE(CheckPortAvailable(config));
    // 2. 前置核查：源端虚机为 SHUTOFF(5)，目的端 libvirt 与 virtrust 列表均无该虚机
    ASSERT_TRUE(src == "qemu:///session" || src == "qemu:///system");
    std::smatch match;
    ASSERT_TRUE(std::regex_match(remote, match, std::regex(R"(qemu\+tls://([0-9.]+)(?::[0-9]+)?/system)")));
    in_addr address{};
    ASSERT_EQ(inet_pton(AF_INET, match[1].str().c_str(), &address), 1);
    auto host = setting("VIRTRUST_REAL_DEST_SSH", match[1].str());
    ASSERT_NO_FATAL_FAILURE(CheckDomainsBeforeMigration(remote, host));
    // 3. 启动源端 libvirtrustd 执行真实离线迁移并校验结构化结果
    env.Start(config);
    auto result = run(env.MakeCommand("test_api", {"flow", src, name, remote}), 600s);
    ASSERT_NO_FATAL_FAILURE(success(result));
    const auto attemptId = lines(result.out).front();
    // 4. 使用返回的 attemptId 调用 CLI 查询目的端最终结果
    auto query = cli({"migration-result", vm, remote, attemptId});
    ASSERT_EQ(query.code, 0) << query;
    EXPECT_TRUE(contains(query.out, "COMPLETED_SUCCESS")) << query;
    env.Stop();
    // 5. 核验两端虚机定义和受管列表：源端已无该虚机，目的端虚机处于 shut off
    CheckDomainsAfterMigration(remote, host);
}
