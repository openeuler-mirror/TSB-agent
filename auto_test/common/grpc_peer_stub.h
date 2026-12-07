/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once
#include <grpcpp/grpcpp.h>

#include <array>
#include <functional>
#include <mutex>
#include <vector>

#include "migrate.grpc.pb.h"

namespace wire = virtrust::protos;
using Message = google::protobuf::Message;
inline constexpr std::size_t ATTEMPT_ID_LENGTH = 32;
inline const std::string UUID = "12345678-1234-1234-1234-123456789abc";
inline const std::string ATTEMPT(ATTEMPT_ID_LENGTH, 'a');
inline const std::string OTHER_ATTEMPT(ATTEMPT_ID_LENGTH, 'b');
inline const std::string DEST_URI = "qemu+tls://127.0.0.2/system";

enum class Stage : std::size_t { PREPARE, EXCHANGE, START, DATA, FINISH, QUERY, COUNT };

class GrpcPeerStubServer : public wire::MigrationService::Service {
public:
    using Action = std::function<grpc::Status(int, const Message &, Message &)>;
    explicit GrpcPeerStubServer(int port,
                                std::shared_ptr<grpc::ServerCredentials> creds = grpc::InsecureServerCredentials());
    ~GrpcPeerStubServer();
    void on(Stage, Action);
    std::vector<std::string> requests(Stage) const;
    std::vector<Stage> sequence() const;

private:
    mutable std::mutex mu;
    static constexpr auto stageCount = static_cast<std::size_t>(Stage::COUNT);
    std::array<Action, stageCount> actions;
    std::array<std::vector<std::string>, stageCount> history;
    std::vector<Stage> order;
    std::unique_ptr<grpc::Server> server;
    grpc::Status handle(Stage, const Message &, Message &);
    grpc::Status PrepareMigration(grpc::ServerContext *, const wire::PrepareMigRequest *,
                                  wire::PrepareMigReply *) override;
    grpc::Status ExchangePkAndReport(grpc::ServerContext *, const wire::EXchangePkAndReportRequest *,
                                     wire::EXchangePkAndReportReply *) override;
    grpc::Status StartMigration(grpc::ServerContext *, const wire::StartMigRequest *, wire::StartMigReply *) override;
    grpc::Status SendVRsourceData(grpc::ServerContext *, const wire::VRsourceInfoRequest *,
                                  wire::VRsourceInfoReply *) override;
    grpc::Status NotifyVRMigrateResult(grpc::ServerContext *, const wire::MigrateResultRequest *,
                                       wire::MigrateResultReply *) override;
    grpc::Status QueryMigrationFinalResult(grpc::ServerContext *, const wire::QueryMigrationFinalResultRequest *,
                                           wire::QueryMigrationFinalResultReply *) override;
};

struct StepReply {
    grpc::Status status;
    unsigned result;
    wire::MigrationDiagnostic diagnostic;
    std::string bytes;
};

class DestinationPeerClient {
public:
    explicit DestinationPeerClient(
        std::string address, std::shared_ptr<grpc::ChannelCredentials> creds = grpc::InsecureChannelCredentials());
    StepReply Step(Stage stage, std::string id = ATTEMPT, std::string vm = UUID, bool conflict = false,
                   int finishResult = 0);
    wire::QueryMigrationFinalResultReply Query(std::string id = ATTEMPT, std::string vm = UUID);
    wire::DomainMigraterReply Migrate(const wire::DomainMigraterRequest &);

private:
    std::unique_ptr<wire::MigrationService::Stub> client;
};
