/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "grpc_peer_stub.h"

#include <stdexcept>

GrpcPeerStubServer::GrpcPeerStubServer(int port, std::shared_ptr<grpc::ServerCredentials> creds)
{
    grpc::ServerBuilder b;
    b.AddListeningPort("127.0.0.2:" + std::to_string(port), creds);
    b.RegisterService(this);
    server = b.BuildAndStart();
    if (!server) {
        throw std::runtime_error("peer bind failed");
    }
}

GrpcPeerStubServer::~GrpcPeerStubServer()
{
    server->Shutdown();
    server->Wait();
}

void GrpcPeerStubServer::on(Stage s, Action a)
{
    std::lock_guard l(mu);
    actions.at(static_cast<std::size_t>(s)) = std::move(a);
}

std::vector<std::string> GrpcPeerStubServer::requests(Stage s) const
{
    std::lock_guard l(mu);
    return history.at(static_cast<std::size_t>(s));
}

std::vector<Stage> GrpcPeerStubServer::sequence() const
{
    std::lock_guard l(mu);
    return order;
}

grpc::Status GrpcPeerStubServer::handle(Stage s, const Message &req, Message &reply)
{
    Action action;
    int count;
    {
        std::lock_guard l(mu);
        const auto index = static_cast<std::size_t>(s);
        auto &requests = history.at(index);
        requests.push_back(req.SerializeAsString());
        count = requests.size();
        order.push_back(s);
        action = actions[index];
    }
    return action ? action(count, req, reply) : grpc::Status::OK;
}

grpc::Status GrpcPeerStubServer::PrepareMigration(grpc::ServerContext *, const wire::PrepareMigRequest *req,
                                                  wire::PrepareMigReply *res)
{
    return handle(Stage::PREPARE, *req, *res);
}

grpc::Status GrpcPeerStubServer::ExchangePkAndReport(grpc::ServerContext *, const wire::EXchangePkAndReportRequest *req,
                                                     wire::EXchangePkAndReportReply *res)
{
    res->set_uuid(req->uuid());
    res->set_domainname(req->domainname());
    res->set_cert("cert");
    res->set_publickey("key");
    res->set_tcm2key("tcm2");
    *res->mutable_hostreport() = req->hostreport();
    return handle(Stage::EXCHANGE, *req, *res);
}

grpc::Status GrpcPeerStubServer::StartMigration(grpc::ServerContext *, const wire::StartMigRequest *req,
                                                wire::StartMigReply *res)
{
    return handle(Stage::START, *req, *res);
}

grpc::Status GrpcPeerStubServer::SendVRsourceData(grpc::ServerContext *, const wire::VRsourceInfoRequest *req,
                                                  wire::VRsourceInfoReply *res)
{
    return handle(Stage::DATA, *req, *res);
}

grpc::Status GrpcPeerStubServer::NotifyVRMigrateResult(grpc::ServerContext *, const wire::MigrateResultRequest *req,
                                                       wire::MigrateResultReply *res)
{
    return handle(Stage::FINISH, *req, *res);
}

grpc::Status GrpcPeerStubServer::QueryMigrationFinalResult(grpc::ServerContext *,
                                                           const wire::QueryMigrationFinalResultRequest *req,
                                                           wire::QueryMigrationFinalResultReply *res)
{
    return handle(Stage::QUERY, *req, *res);
}

DestinationPeerClient::DestinationPeerClient(std::string addr, std::shared_ptr<grpc::ChannelCredentials> creds)
    : client(wire::MigrationService::NewStub(grpc::CreateChannel(addr, creds)))
{}

static void deadline(grpc::ClientContext &c)
{
    constexpr auto rpcTimeout = std::chrono::seconds(5);
    c.set_deadline(std::chrono::system_clock::now() + rpcTimeout);
}

template <class Request>
static Request MakeStepRequest(const std::string &vm, const std::string &id)
{
    Request req;
    req.set_uuid(vm);
    req.set_attempt_id(id);
    return req;
}

using MigrationStub = wire::MigrationService::Stub;

template <class Request, class Reply>
static StepReply SendStep(MigrationStub &client, const Request &req,
                          grpc::Status (MigrationStub::*method)(grpc::ClientContext *, const Request &, Reply *))
{
    grpc::ClientContext context;
    deadline(context);
    Reply reply;
    auto status = (client.*method)(&context, req, &reply);
    return {status, reply.result(), reply.diagnostic(), reply.SerializeAsString()};
}

StepReply DestinationPeerClient::Step(Stage s, std::string id, std::string vm, bool conflict, int finishResult)
{
    switch (s) {
        case Stage::PREPARE: {
            auto req = MakeStepRequest<wire::PrepareMigRequest>(vm, id);
            req.set_domainname("test");
            return SendStep(*client, req, &MigrationStub::PrepareMigration);
        }
        case Stage::EXCHANGE: {
            auto req = MakeStepRequest<wire::EXchangePkAndReportRequest>(vm, id);
            req.set_domainname("test");
            req.set_cert("cert");
            req.set_publickey("key");
            return SendStep(*client, req, &MigrationStub::ExchangePkAndReport);
        }
        case Stage::START: {
            auto req = MakeStepRequest<wire::StartMigRequest>(vm, id);
            req.set_domainname("test");
            return SendStep(*client, req, &MigrationStub::StartMigration);
        }
        case Stage::DATA: {
            auto req = MakeStepRequest<wire::VRsourceInfoRequest>(vm, id);
            req.set_cipherdata(conflict ? "different" : "cipher");
            req.mutable_vtpcminfo()->set_uuid(vm);
            req.mutable_vtpcminfo()->set_name("test");
            return SendStep(*client, req, &MigrationStub::SendVRsourceData);
        }
        case Stage::FINISH: {
            auto req = MakeStepRequest<wire::MigrateResultRequest>(vm, id);
            req.set_domainname("test");
            req.set_result(finishResult);
            return SendStep(*client, req, &MigrationStub::NotifyVRMigrateResult);
        }
        default:
            throw std::logic_error("not a migration step");
    }
}

wire::QueryMigrationFinalResultReply DestinationPeerClient::Query(std::string id, std::string vm)
{
    grpc::ClientContext c;
    deadline(c);
    wire::QueryMigrationFinalResultRequest req;
    req.set_uuid(vm);
    req.set_attempt_id(id);
    wire::QueryMigrationFinalResultReply res;
    auto s = client->QueryMigrationFinalResult(&c, req, &res);
    if (!s.ok()) {
        throw std::runtime_error(s.error_message());
    }
    return res;
}

wire::DomainMigraterReply DestinationPeerClient::Migrate(const wire::DomainMigraterRequest &req)
{
    grpc::ClientContext c;
    deadline(c);
    wire::DomainMigraterReply res;
    auto s = client->DomainMigrate(&c, req, &res);
    if (!s.ok()) {
        throw std::runtime_error(s.error_message());
    }
    return res;
}
