/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "artifact_paths.h"

#include <elf.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <climits>
#include <cstring>
#include <fstream>

#include "settings.h"

std::string readFile(const fs::path &p)
{
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + p.string());
    }
    return {std::istreambuf_iterator<char>(in), {}};
}

void writeFile(const fs::path &p, const std::string &s)
{
    std::ofstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.open(p);
    out << s;
}

constexpr mode_t READ_EXECUTE_ALL = S_IRUSR | S_IXUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;

static std::string ConfiguredPath(const char *key, const char *fallback)
{
    const char *value = getenv(key);
    return value && *value ? value : fallback;
}

template <class Header>
static bool ReadElfHeader(std::istream &input, Header &header)
{
    std::array<char, sizeof(Header)> bytes{};
    if (!input.read(bytes.data(), bytes.size())) {
        return false;
    }
    std::memcpy(&header, bytes.data(), bytes.size());
    return true;
}

static std::string interpreter(const fs::path &path)
{
    std::ifstream f(path, std::ios::binary);
    Elf64_Ehdr h{};
    if (!ReadElfHeader(f, h) || h.e_ident[EI_CLASS] != ELFCLASS64) {
        throw std::runtime_error("expected ELF64: " + path.string());
    }
    for (unsigned i = 0; i < h.e_phnum; ++i) {
        Elf64_Phdr p{};
        f.seekg(h.e_phoff + i * h.e_phentsize);
        if (!ReadElfHeader(f, p)) {
            break;
        }
        if (p.p_type != PT_INTERP || p.p_filesz <= 1 || p.p_filesz > PATH_MAX) {
            continue;
        }
        std::string value(p.p_filesz, '\0');
        f.seekg(p.p_offset);
        f.read(value.data(), value.size());
        if (f && value.back() == 0) {
            value.pop_back();
            return value;
        }
    }
    throw std::runtime_error("no ELF interpreter: " + path.string());
}

ArtifactPaths::ArtifactPaths(const fs::path &temp)
    : prefix(fs::canonical(ConfiguredPath("VIRTRUST_ARTIFACT_DIR", DEFAULT_PREFIX))),
      build(fs::canonical(ConfiguredPath("VIRTRUST_TEST_BUILD_DIR", TEST_BUILD))),
      loaderDir(temp / "loader")
{
    fs::create_directory(loaderDir);
    auto lib = loaderDir / "libvirtrust-shared.so";
    fs::copy_file(prefix / "lib64" / lib.filename(), lib);
    chmod(lib.c_str(), READ_EXECUTE_ALL);
}

Args ArtifactPaths::command(const std::string &name, Args args, bool stub, bool nobody) const
{
    fs::path exe = name.rfind("test_", 0) == 0 ? build : prefix / "bin";
    exe.append(name);
    if (nobody) {
        auto bin = loaderDir.parent_path() / "bin";
        fs::create_directory(bin);
        auto copy = bin.append(name);
        fs::copy_file(exe, copy, fs::copy_options::overwrite_existing);
        chmod(copy.c_str(), READ_EXECUTE_ALL);
        exe = copy;
    }
    Args cmd;
    if (!stub) {
        cmd = {interpreter(exe), "--library-path", loaderDir};
    }
    cmd.push_back(exe);
    cmd.insert(cmd.end(), args.begin(), args.end());
    return cmd;
}
