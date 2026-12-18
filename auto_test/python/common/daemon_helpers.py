"""Daemon lifecycle, service-script, and log redaction utilities."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from typing import Sequence

from .command_runner import artifact_dir, run_binary
from .vm_config import VMTestConfig

RUNTIME_DIR = Path("/run/virtrust")
LOCK_PATH = RUNTIME_DIR / "libvirtrustd.lock"
UDS_PATH = RUNTIME_DIR / "rpc.sock"
PEM_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN CERTIFICATE-----",
)


def service_script_path(config: VMTestConfig) -> Path:
    if config.service_script:
        return config.service_script.expanduser().resolve(strict=True)
    repo_script = Path(__file__).resolve().parents[3] / "virtrust" / "src" / "libvirtrustd" / "virtrustd-service.sh"
    candidates = (repo_script, Path("/usr/bin/virtrustd-service.sh"),
                 Path("/usr/sbin/virtrustd-service.sh"))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve(strict=True)
    raise FileNotFoundError("VIRTRUST_SERVICE_SCRIPT is unset and virtrustd-service.sh was not found")


def write_daemon_config(path: Path, *, port: int = 0, **overrides) -> Path:
    """Create a valid local-only daemon config with TLS disabled."""
    payload = {
        "caPath": "", "certPath": "", "skPath": "", "ip": "127.0.0.1",
        "udsPath": str(UDS_PATH), "port": port,
        "sourceCleanupMaxAttempts": 3, "rpcRetryMaxAttempts": 3,
        "rpcRetryInitialBackoffMs": 100, "rpcRetryMaxBackoffMs": 1000,
    }
    payload.update(overrides)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class ManagedDaemon:
    def __init__(self, config: VMTestConfig):
        self.config = config
        self.process: subprocess.Popen[str] | None = None
        self.tempdir: tempfile.TemporaryDirectory | None = None
        self.config_path: Path | None = None

    @property
    def is_managed(self) -> bool:
        return self.process is not None

    def start(self, *, timeout: float = 10) -> None:
        if self.process and self.process.poll() is None:
            return
        self.tempdir = tempfile.TemporaryDirectory(prefix="virtrustd-test-")
        root = Path(self.tempdir.name)
        self.config_path = write_daemon_config(root / "config.json", port=_free_tcp_port())
        prefix = self.config.artifact_dir or artifact_dir()
        binary = prefix / "bin" / "libvirtrustd"
        env = os.environ.copy()
        for key in ("LD_PRELOAD", "LD_AUDIT"):
            env.pop(key, None)
        library = next((path for path in (prefix / "lib64" / "libvirtrust-shared.so",
                                          prefix / "lib" / "libvirtrust-shared.so") if path.is_file()), None)
        if library:
            loader = root / "loader"
            loader.mkdir(mode=0o755)
            for source_dir in (prefix / "lib64", prefix / "lib"):
                if not source_dir.is_dir():
                    continue
                for source in source_dir.glob("*.so*"):
                    if source.name.startswith("libinterfac.so") and os.environ.get(
                            "VIRTRUST_INCLUDE_LOCAL_INTERFAC") != "1":
                        continue
                    target = loader / source.name
                    if not target.exists():
                        shutil.copy2(source, target)
                        target.chmod(0o644)
            env["LD_LIBRARY_PATH"] = str(loader)
        with ((root / "stdout.log").open("w", encoding="utf-8") as stdout,
              (root / "stderr.log").open("w", encoding="utf-8") as stderr):
            self.process = subprocess.Popen([str(binary), "--config", str(self.config_path)],
                                            cwd=root, env=env, stdout=stdout, stderr=stderr,
                                            text=True, start_new_session=True)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                detail = (root / "stdout.log").read_text(errors="replace") + (root / "stderr.log").read_text(errors="replace")
                raise RuntimeError(f"managed libvirtrustd exited during startup:\n{detail}")
            if uds_accepting():
                return
            time.sleep(0.1)
        self.stop()
        raise TimeoutError(f"libvirtrustd did not create {UDS_PATH}")

    def stop(self, *, timeout: float = 10) -> None:
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=timeout)
        self.process = None
        if self.tempdir:
            self.tempdir.cleanup()
            self.tempdir = None

    def wait_ready(self, *, timeout: float = 10) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if uds_accepting():
                return
            if self.process and self.process.poll() is not None:
                raise RuntimeError("managed libvirtrustd stopped before UDS became ready")
            time.sleep(0.1)
        raise TimeoutError(f"libvirtrustd UDS did not become ready: {UDS_PATH}")


def systemd_pid1() -> bool:
    try:
        return Path("/proc/1/comm").read_text().strip() == "systemd" and shutil.which("systemctl") is not None
    except OSError:
        return False


def systemctl(*args: str, timeout: float = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout, check=False)


def verify_no_pem_secrets(*texts: str) -> None:
    for marker in PEM_MARKERS:
        if any(marker in text for text in texts):
            raise AssertionError(f"sensitive PEM material appeared in a log: {marker}")


def daemon_running() -> bool:
    if uds_accepting():
        return True
    if systemd_pid1():
        return systemctl("is-active", "--quiet", "libvirtrustd").returncode == 0
    return False


def run_service(config: VMTestConfig, args: Sequence[str], *, env: dict[str, str] | None = None,
                timeout: float = 20, user: str | None = None):
    script = service_script_path(config)
    return subprocess.run(["bash", str(script), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout, check=False, env=env,
                          preexec_fn=(lambda: _drop_user(user)) if user and os.geteuid() == 0 else None)


def _drop_user(user: str) -> None:
    import grp
    import pwd

    info = pwd.getpwnam(user)
    os.setgroups([entry.gr_gid for entry in grp.getgrall() if user in entry.gr_mem] + [info.pw_gid])
    os.setgid(info.pw_gid)
    os.setuid(info.pw_uid)


def wait_for_uds(timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if uds_accepting():
            return
        time.sleep(0.1)
    raise TimeoutError(f"daemon UDS did not accept a connection: {UDS_PATH}")


def uds_accepting() -> bool:
    if not UDS_PATH.is_socket():
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.5)
            client.connect(str(UDS_PATH))
        return True
    except OSError:
        return False

