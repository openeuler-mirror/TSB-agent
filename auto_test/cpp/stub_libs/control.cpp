/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "control.h"

#include <fcntl.h>
#include <libvirt/libvirt.h>
#include <sys/file.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <thread>

#include "interfac_abi.h"

namespace control {
constexpr auto GATE_TIMEOUT = std::chrono::seconds(8);
constexpr auto GATE_POLL_INTERVAL = std::chrono::milliseconds(10);
static_assert(sizeof(Description::uuid) == VIR_UUID_STRING_BUFLEN);

std::filesystem::path Dir()
{
    const char *path = getenv("VIRTRUST_STUB_CONTROL");
    if (!path || !*path) {
        std::abort();
    }
    return path;
}

Domain DefaultDomain()
{
    return {"test", "12345678-1234-1234-1234-123456789abc", VIR_DOMAIN_SHUTOFF};
}

// An absent file supplies the usual managed VM. An empty file represents an
// empty node. Each line in a populated file is "name uuid libvirt-state".
std::vector<Domain> Domains(bool remote)
{
    std::ifstream input(Dir() / (remote ? "destination.domains" : "source.domains"));
    if (!input.is_open()) {
        return {DefaultDomain()};
    }
    std::vector<Domain> rows;
    Domain next;
    while (input >> next.name >> next.id >> next.state) {
        if (next.id.size() != VIR_UUID_STRING_BUFLEN - 1 || next.name.size() >= sizeof(Description::name)) {
            std::abort();
        }
        rows.push_back(next);
    }
    return rows;
}

std::vector<Domain> TsbDomains()
{
    std::ifstream input(Dir() / "tsb.domains");
    if (!input.is_open()) {
        return Domains(false);
    }
    std::vector<Domain> rows;
    Domain next;
    while (input >> next.name >> next.id >> next.state) {
        if (next.id.size() != VIR_UUID_STRING_BUFLEN - 1 || next.name.size() >= sizeof(Description::name)) {
            std::abort();
        }
        rows.push_back(next);
    }
    return rows;
}

void RemoveDomain(bool remote, const std::string &name)
{
    const auto path = Dir() / (remote ? "destination.domains" : "source.domains");
    auto rows = Domains(remote);
    std::ofstream output(path, std::ios::trunc);
    if (!output) {
        std::abort();
    }
    for (const auto &row : rows) {
        if (row.name != name) {
            output << row.name << ' ' << row.id << ' ' << row.state << '\n';
        }
    }
}

int Number(const std::string &key, int fallback)
{
    std::ifstream file(Dir().append(key));
    int value;
    return file >> value ? value : fallback;
}

int Call(const std::string &name, const std::string &detail)
{
    int lock = open((Dir() / "control.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX) != 0) {
        std::abort();
    }
    const auto count = Number(name + ".count") + 1;
    std::ofstream(Dir() / (name + ".count")) << count;
    std::ofstream(Dir() / "events", std::ios::app) << name << ' ' << detail << '\n';
    int rc = Number(name + ".rc." + std::to_string(count), Number(name + ".rc"));
    close(lock);
    auto deadline = std::chrono::steady_clock::now() + GATE_TIMEOUT;
    while (std::filesystem::exists(Dir() / (name + ".gate")) ||
           std::filesystem::exists(Dir() / (name + "." + std::to_string(count) + ".gate"))) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return -1;
        }
        std::this_thread::sleep_for(GATE_POLL_INTERVAL);
    }
    return rc;
}
} // namespace control
