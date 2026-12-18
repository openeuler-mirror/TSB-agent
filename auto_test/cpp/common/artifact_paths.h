/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#pragma once
#include "process_runner.h"

struct ArtifactPaths {
    fs::path prefix, build, loaderDir;
    explicit ArtifactPaths(const fs::path &temp);
    Args command(const std::string &name, Args args, bool stub, bool nobody) const;
};

std::string readFile(const fs::path &);
void writeFile(const fs::path &, const std::string &);
