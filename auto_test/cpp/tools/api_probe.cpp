/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

// 测试辅助可执行程序（test_api）：作为独立子进程封装 libvirtrust-shared.so 公开 C++ API，
// 供 L0/L1/L2 用例在独立进程环境中调用（支持降权执行、子进程检测及 stdout/退出码断言）。

#include <grp.h>
#include <sys/resource.h>
#include <unistd.h>
#include <virtrust/base/custom_logger.h>
#include <virtrust/api/domain.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>

using namespace virtrust;

namespace {
constexpr int PROBE_ERROR = 2;
constexpr int CHILD_ACTIVITY = 3;
constexpr int INVALID_SOURCE_URI = 3;
constexpr unsigned NOBODY_ID = 65534;
constexpr size_t ATTEMPT_ID_LENGTH = 32;
// DomainCreate takes the installer executable followed by its arguments.
constexpr size_t MIN_CREATE_ARGUMENTS = 2;
using Arguments = std::vector<std::string>;

// Bind a command's positional arguments to their names only if its arity matches.
template <typename... Fields>
bool ReadArguments(const Arguments &args, Fields &...fields)
{
    if (args.size() != sizeof...(fields)) {
        return false;
    }
    auto next = args.begin();
    ((fields = *next++), ...);
    return true;
}

int CheckChildActivity(const rusage &before)
{
    // procfs lists live children. Reaped children charge resource usage to RUSAGE_CHILDREN.
    std::ifstream children("/proc/thread-self/children");
    int pid;
    rusage after{};
    if (!children || (children >> pid) || getrusage(RUSAGE_CHILDREN, &after) != 0) {
        return PROBE_ERROR;
    }
    if (before.ru_minflt != after.ru_minflt || before.ru_nvcsw != after.ru_nvcsw ||
        before.ru_nivcsw != after.ru_nivcsw) {
        return CHILD_ACTIVITY;
    }
    return 0;
}

int RunCreate(const std::string &command, const Arguments &args)
{
    auto conn = std::make_unique<ConnCtx>();
    if (args.size() < MIN_CREATE_ARGUMENTS || !conn->SetUri("qemu:///system") || !conn->Connect()) {
        return PROBE_ERROR;
    }
    if (command == "create-dropped" &&
        (setgroups(0, nullptr) != 0 || setresgid(NOBODY_ID, NOBODY_ID, NOBODY_ID) != 0 ||
         setresuid(NOBODY_ID, NOBODY_ID, NOBODY_ID) != 0)) {
        return PROBE_ERROR;
    }
    const bool checkChildren = command == "create-no-child";
    rusage before{};
    if (checkChildren && getrusage(RUSAGE_CHILDREN, &before) != 0) {
        return PROBE_ERROR;
    }
    auto rc = DomainCreate(conn, args);
    if (checkChildren) {
        int status = CheckChildActivity(before);
        if (status != 0) {
            return status;
        }
    }
    return static_cast<int>(rc);
}

int RunFlow(const std::unique_ptr<ConnCtx> &conn, const std::string &domain, const std::string &destination,
            unsigned flags = MIGRATE_UNDEFINE_SOURCE)
{
    auto result = DomainMigrate(conn, domain, destination, flags);
    std::cout << result.attemptId << '\n'
              << result.confirmedSteps << '\n'
              << FormatMigrationResult(result) << "\noutcome=" << static_cast<unsigned>(result.outcome)
              << "\nmanualCheckRequired=" << result.manualCheckRequired;
    return static_cast<int>(result.rc);
}

int RunList(const std::unique_ptr<ConnCtx> &conn)
{
    std::unordered_map<std::string, DomainInfo> domains;
    auto rc = DomainList(conn, LIST_DOMAINS_ACTIVE | LIST_DOMAINS_INACTIVE, domains);
    for (const auto &[uuid, info] : domains) {
        std::cout << uuid << ' ' << info.domainName << ' ' << +info.state << '\n';
    }
    return static_cast<int>(rc);
}

int RunMigration(const std::string &uri, const std::string &destination, const std::string &flags)
{
    auto conn = std::make_unique<ConnCtx>();
    if (uri.empty()) {
        conn = std::make_unique<ConnCtx>(nullptr);
    } else if (!conn->SetUri(uri)) {
        return INVALID_SOURCE_URI;
    }
    auto result = DomainMigrate(conn, "test", destination, std::stoul(flags));
    std::cout << FormatMigrationResult(result);
    return static_cast<int>(result.rc);
}

void PrintFormatCases()
{
    MigrationResult result;
    result.rc = VirtrustRc::OK;
    result.outcome = MigrationOutcome::Success;
    std::cout << FormatMigrationResult(result) << '\n';
    result.rc = VirtrustRc::ERROR;
    result.outcome = MigrationOutcome::Unknown;
    result.hasPrimaryError = true;
    result.primaryError = {MigrationStage::DestinationCommit,
                           MigrationSide::Source,
                           MigrationOperation::NotifyPeer,
                           MigrationErrorOrigin::Grpc,
                           true,
                           14};
    result.compensationErrors.push_back(result.primaryError);
    result.attemptId = std::string(ATTEMPT_ID_LENGTH, 'a');
    std::cout << FormatMigrationResult(result) << '\n';
    result.primaryError.hasRawCode = false;
    result.compensationErrors.clear();
    result.attemptId = "secret";
    std::cout << FormatMigrationResult(result) << '\n';
    result.confirmedSteps = static_cast<uint32_t>(MigrationStep::DestinationConfirmed);
    result.outcome = MigrationOutcome::Partial;
    std::cout << FormatMigrationResult(result) << '\n';
    result.manualCheckRequired = false;
    result.outcome = MigrationOutcome::FailedBeforeEffect;
    std::cout << FormatMigrationResult(result);
}

int RunMutation(const Arguments &args)
{
    std::string op;
    std::string name;
    std::string flagsText;
    std::string mode;
    std::string connection;
    if (!ReadArguments(args, op, name, flagsText, mode, connection)) {
        return PROBE_ERROR;
    }
    auto conn = connection == "null" ? nullptr : std::make_unique<ConnCtx>();
    const unsigned flags = std::stoul(flagsText);
    const bool only = mode == "only";
    if (op == "destroy") {
        return static_cast<int>(DomainDestroy(conn, name, flags, only));
    }
    if (op == "start") {
        return static_cast<int>(DomainStart(conn, name, flags, only));
    }
    if (op == "undefine") {
        return static_cast<int>(DomainUndefine(conn, name, flags, only));
    }
    if (op == "create") {
        return static_cast<int>(DomainCreate(conn, {"/bin/false", name}));
    }
    return PROBE_ERROR;
}

unsigned ParseUnsigned(const std::string &value)
{
    return static_cast<unsigned>(std::stoll(value, nullptr, 0));
}

bool ConnectMode(const std::string &mode, std::unique_ptr<ConnCtx> &conn)
{
    if (mode == "null") {
        conn.reset();
        return true;
    }
    conn = std::make_unique<ConnCtx>();
    if (mode == "unconn") {
        return true;
    }
    if (mode.rfind("conn:", 0) != 0) {
        return false;
    }
    const auto uri = mode.substr(5);
    if (conn->SetUri(uri)) {
        conn->Connect();
    }
    return true;
}

bool IsOnlyTsb(const std::string &value)
{
    return value == "1" || value == "true";
}

int RunExtendedMutation(const std::string &command, const Arguments &args)
{
    std::string mode;
    std::string name;
    std::string flagsText;
    std::string onlyText;
    if (!ReadArguments(args, mode, name, flagsText, onlyText)) {
        return PROBE_ERROR;
    }
    std::unique_ptr<ConnCtx> conn;
    if (!ConnectMode(mode, conn)) {
        return PROBE_ERROR;
    }
    const auto flags = ParseUnsigned(flagsText);
    const bool only = IsOnlyTsb(onlyText);
    if (command == "undefine-ext") {
        return static_cast<int>(DomainUndefine(conn, name, flags, only));
    }
    if (command == "start-ext") {
        return static_cast<int>(DomainStart(conn, name, flags, only));
    }
    return static_cast<int>(DomainDestroy(conn, name, flags, only));
}

int RunCreateExt(const Arguments &args)
{
    if (args.empty()) {
        return PROBE_ERROR;
    }
    std::unique_ptr<ConnCtx> conn;
    if (!ConnectMode(args.front(), conn)) {
        return PROBE_ERROR;
    }
    Arguments createArgs;
    createArgs.reserve(args.size() - 1);
    for (auto it = args.begin() + 1; it != args.end(); ++it) {
        createArgs.push_back(*it == "EMPTY" ? std::string{} : *it);
    }
    return static_cast<int>(DomainCreate(conn, createArgs));
}

int RunListExt(const Arguments &args)
{
    std::string mode;
    std::string flagsText;
    std::string printErrorsText;
    if (!ReadArguments(args, mode, flagsText, printErrorsText)) {
        return PROBE_ERROR;
    }
    std::unique_ptr<ConnCtx> conn;
    if (!ConnectMode(mode, conn)) {
        return PROBE_ERROR;
    }
    std::unordered_map<std::string, DomainInfo> domains;
    const auto rc = DomainList(conn, ParseUnsigned(flagsText), domains, IsOnlyTsb(printErrorsText));
    for (const auto &[uuid, info] : domains) {
        std::cout << uuid << ' ' << info.domainName << ' ' << +info.state << '\n';
    }
    return static_cast<int>(rc);
}

int RunMigrateExt(const Arguments &args)
{
    std::string mode;
    std::string domain;
    std::string destination;
    std::string flagsText;
    if (!ReadArguments(args, mode, domain, destination, flagsText)) {
        return PROBE_ERROR;
    }
    std::unique_ptr<ConnCtx> conn;
    if (!ConnectMode(mode, conn)) {
        return PROBE_ERROR;
    }
    return RunFlow(conn, domain, destination, ParseUnsigned(flagsText));
}

int RunInitLog(const Arguments &args)
{
    constexpr size_t requiredLogArgs = 3;
    constexpr size_t maxGeneratedPathLength = 100000;
    constexpr std::string_view longPrefix = "LONG:";
    if (args.size() != requiredLogArgs && args.size() != requiredLogArgs + 1) {
        return PROBE_ERROR;
    }
    const auto &pathText = args[0];
    std::string generatedPath;
    const char *path = nullptr;
    if (pathText != "NULL") {
        if (pathText.rfind(longPrefix, 0) == 0) {
            const auto length = std::stoull(pathText.substr(longPrefix.size()));
            if (length == 0 || length > maxGeneratedPathLength) {
                return PROBE_ERROR;
            }
            const auto parent = std::filesystem::current_path().string() + "/";
            if (length <= parent.size()) {
                return PROBE_ERROR;
            }
            generatedPath = parent + std::string(length - parent.size(), 'x');
            path = generatedPath.c_str();
        } else {
            path = pathText.c_str();
        }
    }
    const auto size = static_cast<int>(std::stoll(args[1], nullptr, 0));
    const auto count = static_cast<int>(std::stoll(args[2], nullptr, 0));
    const auto level = args.size() > requiredLogArgs ? std::stoi(args.back(), nullptr, 0)
                                                     : static_cast<int>(LogLevel::INFO);
    auto *logger = Logger::Instance();
    const auto rc = logger->InitLog(level, path, size, count);
    if (rc == VirtrustRc::OK) {
        logger->Log(LogLevel::INFO, "init-log probe");
    }
    std::cout << "rc=" << static_cast<unsigned>(rc) << '\n';
    return static_cast<int>(rc);
}

int RunConnectedCommand(const std::string &command, const Arguments &args)
{
    std::string uri;
    std::string domain;
    std::string destination;
    const bool valid = (command == "flow" && ReadArguments(args, uri, domain, destination)) ||
                       (command == "defined" && ReadArguments(args, uri, domain)) ||
                       (command == "list" && ReadArguments(args, uri));
    if (!valid) {
        return PROBE_ERROR;
    }
    auto conn = std::make_unique<ConnCtx>();
    if (!conn->SetUri(uri) || !conn->Connect()) {
        return PROBE_ERROR;
    }
    if (command == "flow") {
        return RunFlow(conn, domain, destination);
    }
    if (command == "defined") {
        DomainCtx context(conn, domain);
        std::cout << (context.CheckOk() ? "present" : "absent");
        return 0;
    }
    return RunList(conn);
}
} // namespace

int main(int argc, char **argv)
{
    if (argc <= 1) {
        return PROBE_ERROR;
    }
    const std::string command = argv[1];
    const Arguments args(argv + 2, argv + argc);
    if (command == "create" || command == "create-dropped" || command == "create-no-child") {
        return RunCreate(command, args);
    }
    if (command == "format") {
        PrintFormatCases();
        return 0;
    }
    if (command == "init-log") {
        return RunInitLog(args);
    }
    if (command == "create-ext") {
        return RunCreateExt(args);
    }
    if (command == "undefine-ext" || command == "start-ext" || command == "destroy-ext") {
        return RunExtendedMutation(command, args);
    }
    if (command == "list-ext") {
        return RunListExt(args);
    }
    if (command == "migrate-ext") {
        return RunMigrateExt(args);
    }
    if (command == "mutation") {
        return RunMutation(args);
    }
    if (command == "query") {
        std::string domain;
        std::string destination;
        std::string attempt;
        if (!ReadArguments(args, domain, destination, attempt)) {
            return PROBE_ERROR;
        }
        std::cout << static_cast<int>(DomainQueryMigrationFinalResult(domain, destination, attempt).state);
        return 0;
    }
    if (command == "migrate") {
        std::string uri;
        std::string destination;
        std::string flags;
        if (!ReadArguments(args, uri, destination, flags)) {
            return PROBE_ERROR;
        }
        return RunMigration(uri, destination, flags);
    }
    return RunConnectedCommand(command, args);
}
