/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace control {
struct Domain {
    std::string name;
    std::string id;
    int state;
};

std::filesystem::path Dir();
Domain DefaultDomain();
std::vector<Domain> Domains(bool remote);
std::vector<Domain> TsbDomains();
void RemoveDomain(bool remote, const std::string &name);
int Number(const std::string &key, int fallback = 0);
int Call(const std::string &name, const std::string &detail = {});
} // namespace control
