/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "process_runner.h"

#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <iterator>
#include <system_error>

namespace {
constexpr int CHILD_SETUP_FAILURE = 126;
constexpr int CHILD_EXEC_FAILURE = 127;
constexpr int SIGNAL_EXIT_BASE = 128;
constexpr int POLL_INTERVAL_MS = 10;

struct Pipe {
    int fd[2];

    Pipe()
    {
        if (pipe2(fd, O_CLOEXEC)) {
            throw std::system_error(errno, std::generic_category(), "pipe");
        }
    }

    ~Pipe()
    {
        for (int n : fd) {
            if (n >= 0) {
                close(n);
            }
        }
    }

    int Reader()
    {
        int n = fd[0];
        fd[0] = -1;
        fcntl(n, F_SETFL, O_NONBLOCK);
        return n;
    }
};

// execve requires null-terminated arrays of pointers into the writable argument strings.
auto ExecPointers(Args &words)
{
    std::vector<std::string::pointer> pointers(words.size() + 1, nullptr);
    std::transform(words.begin(), words.end(), pointers.begin(), [](std::string &word) { return word.data(); });
    return pointers;
}

void ReadAvailable(int fd, std::string &s)
{
    char buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        s.append(buf, n);
    }
}

Args ChildEnvironment(const Command &command)
{
    Args env;
    for (auto entry = environ; *entry; ++entry) {
        std::string variable(*entry);
        const auto key = variable.substr(0, variable.find('='));
        if (!command.env.count(key) && key != "LD_LIBRARY_PATH" && key != "LD_PRELOAD" && key != "LD_AUDIT" &&
            key != "VIRTRUST_STUB_CONTROL") {
            env.push_back(variable);
        }
    }
    for (const auto &[key, value] : command.env) {
        env.push_back(key + "=" + value);
    }
    return env;
}
} // namespace

ProcessRunner::ProcessRunner(const Command &c)
{
    Pipe out;
    Pipe err;
    Args args = c.args;
    Args env = ChildEnvironment(c);
    auto argv = ExecPointers(args);
    auto envp = ExecPointers(env);
    pid = fork();
    if (pid < 0) {
        throw std::system_error(errno, std::generic_category(), "fork");
    }
    if (!pid) {
        if (dup2(out.fd[1], STDOUT_FILENO) < 0 || dup2(err.fd[1], STDERR_FILENO) < 0 || chdir(c.cwd.c_str())) {
            _exit(CHILD_SETUP_FAILURE);
        }
        if (c.privateDaemonLog) {
            if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) ||
                mount("tmpfs", "/var/log", "tmpfs", 0, "mode=0700,uid=65534,gid=65534")) {
                _exit(CHILD_SETUP_FAILURE);
            }
            int log = open("/var/log/virtrustd.log", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR);
            if (log < 0 || fchown(log, NOBODY_UID, NOBODY_GID) || close(log)) {
                _exit(CHILD_SETUP_FAILURE);
            }
        }
        if (c.nobody && (setgroups(0, nullptr) || setresgid(NOBODY_GID, NOBODY_GID, NOBODY_GID) ||
                         setresuid(NOBODY_UID, NOBODY_UID, NOBODY_UID))) {
            _exit(CHILD_SETUP_FAILURE);
        }
        execve(argv[0], argv.data(), envp.data());
        static constexpr char msg[] = "execve failed\n";
        write(STDERR_FILENO, msg, sizeof(msg) - 1);
        _exit(CHILD_EXEC_FAILURE);
    }
    output = out.Reader();
    error = err.Reader();
}

void ProcessRunner::Drain()
{
    ReadAvailable(output, result.out);
    ReadAvailable(error, result.err);
}

bool ProcessRunner::Finished()
{
    if (pid < 0) {
        return true;
    }
    Drain();
    auto n = waitpid(pid, &status, WNOHANG);
    if (n < 0 && errno != EINTR) {
        throw std::system_error(errno, std::generic_category(), "waitpid");
    }
    if (n <= 0) {
        return false;
    }
    pid = -1;
    Drain();
    result.code = WIFEXITED(status) ? WEXITSTATUS(status) : SIGNAL_EXIT_BASE + WTERMSIG(status);
    return true;
}

void ProcessRunner::Signal(int sig)
{
    if (pid > 0 && kill(pid, sig) < 0 && errno != ESRCH) {
        throw std::system_error(errno, std::generic_category(), "kill");
    }
}

Result ProcessRunner::Wait(std::chrono::milliseconds timeout)
{
    auto end = std::chrono::steady_clock::now() + timeout;
    while (!Finished()) {
        if (std::chrono::steady_clock::now() >= end) {
            throw std::runtime_error("child timeout: " + result.out + " " + result.err);
        }
        pollfd fds[] = {{output, POLLIN, 0}, {error, POLLIN, 0}};
        poll(fds, std::size(fds), POLL_INTERVAL_MS);
    }
    return result;
}

Result ProcessRunner::Stop(int sig)
{
    Signal(sig);
    try {
        return Wait(5s);
    } catch (...) {
        Signal(SIGKILL);
        Wait(5s);
        throw;
    }
}

ProcessRunner::~ProcessRunner()
{
    try {
        if (pid > 0) {
            Stop();
        }
    } catch (...) {
        // Destruction still closes both pipes when stopping the child fails.
    }
    close(output);
    close(error);
}

Result run(const Command &c, std::chrono::milliseconds timeout)
{
    return ProcessRunner(c).Wait(timeout);
}
