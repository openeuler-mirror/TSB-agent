"""Shared configuration, prerequisite checks, and teardown for VM tests."""

from __future__ import annotations

import os
from pathlib import Path
import pwd
import shlex
import shutil
import subprocess
import sys

import pytest

PYTHON_ROOT = Path(__file__).resolve().parents[1]
if str(PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(PYTHON_ROOT))

from common.case_logger import LOGGER, format_fields, reset_active_recorder
from common.command_runner import artifact_dir, run_binary
from common.daemon_helpers import (
    ManagedDaemon,
    daemon_running,
    systemctl,
    systemd_pid1,
    service_script_path,
    wait_for_uds,
)
from common.vm_config import VMTestConfig, load_vm_config
from common.vm_helpers import RemoteHost, VMManager


def pytest_addoption(parser):
    parser.addoption("--vm-config", action="store", default=None,
                     help="JSON environment config for the VM management suite")


@pytest.fixture(scope="session")
def vm_config(pytestconfig) -> VMTestConfig:
    try:
        return load_vm_config(pytestconfig.getoption("--vm-config"))
    except ValueError as error:
        pytest.skip(f"VM test configuration unavailable: {error}")


def _skip(message: str) -> None:
    pytest.skip(message)


@pytest.fixture(autouse=True)
def _case_log_lifecycle(request):
    reset_active_recorder()
    doc = (getattr(request.node.obj, "__doc__", None) or "").strip()
    LOGGER.info("========== 开始执行 %s ==========", request.node.name)
    if doc:
        LOGGER.info("[%s] [目标] %s", request.node.name, doc)
    try:
        yield
    finally:
        LOGGER.info("========== 结束执行 %s ==========", request.node.name)
        reset_active_recorder()


@pytest.fixture
def env(request, vm_config: VMTestConfig) -> VMTestConfig:
    """Check only the environment needed by the current case's markers."""
    marker_names = {marker.name for marker in request.node.iter_markers()}
    needs_lifecycle = bool({"single_node", "dual_node"} & marker_names)
    needs_daemon = "daemon_controller" in request.fixturenames
    required_binaries = []
    if needs_lifecycle:
        required_binaries.append("virtrust-sh")
    if needs_daemon:
        required_binaries.append("libvirtrustd")
    prefix = None
    if required_binaries:
        try:
            prefix = artifact_dir(vm_config.artifact_dir)
        except (OSError, RuntimeError) as error:
            _skip(f"Virtrust artifacts missing: {error}. Build virtrust or set VIRTRUST_ARTIFACT_DIR.")
    for name in required_binaries:
        candidate = prefix / "bin" / name
        if not candidate.is_file():
            _skip(f"Missing {candidate}; set VIRTRUST_ARTIFACT_DIR to a built or installed Virtrust prefix.")
    if needs_daemon and not os.access("/var/log", os.W_OK):
        _skip("libvirtrustd initializes /var/log/virtrustd.log before parsing arguments; run as root or grant /var/log write access.")
    if needs_lifecycle:
        cli_probe = run_binary("virtrust-sh", ["--version"], prefix=prefix, timeout=5)
        if cli_probe.returncode == 127 or "error while loading shared libraries" in cli_probe.stderr.lower():
            _skip(f"virtrust-sh cannot load its shared-library dependencies: {cli_probe.stderr.strip()}. "
                  "Install the Virtrust runtime libraries or select a complete VIRTRUST_ARTIFACT_DIR.")
    if needs_daemon:
        daemon_probe = run_binary("libvirtrustd", ["--version"], prefix=prefix, timeout=5)
        if daemon_probe.returncode == 127 or "error while loading shared libraries" in daemon_probe.stderr.lower():
            _skip(f"libvirtrustd cannot load its shared-library dependencies: {daemon_probe.stderr.strip()}. "
                  "Install the Virtrust runtime libraries or select a complete VIRTRUST_ARTIFACT_DIR.")
    if needs_lifecycle:
        if os.geteuid() != 0:
            _skip("VM lifecycle cases require root for qemu:///system and TSB access; run pytest as root.")
        for command, variable in (("virsh", "libvirt client"), ("qemu-img", "qemu-img")):
            if not shutil.which(command):
                _skip(f"Missing prerequisite {command} ({variable}); install libvirt-client and qemu-img.")
        virt_install = Path("/usr/bin/virt-install")
        if not virt_install.is_file() or not os.access(virt_install, os.X_OK):
            _skip("Missing executable /usr/bin/virt-install; install virt-install for Virtrust create cases.")
        if vm_config.base_image is None:
            _skip("Missing VIRTRUST_VM_BASE_IMAGE; set it to a bootable/measurable guest qcow2 image.")
        if not vm_config.base_image.is_file():
            _skip(f"VIRTRUST_VM_BASE_IMAGE does not exist: {vm_config.base_image}")
        image_parent = vm_config.local_image_dir
        while not image_parent.exists() and image_parent != image_parent.parent:
            image_parent = image_parent.parent
        if not os.access(image_parent, os.W_OK):
            _skip(f"VIRTRUST_VM_LOCAL_IMAGE_DIR is not writable: {vm_config.local_image_dir}")
        if vm_config.local_image_dir.exists() and not vm_config.local_image_dir.is_dir():
            _skip(f"VIRTRUST_VM_LOCAL_IMAGE_DIR is not a directory: {vm_config.local_image_dir}")
        source = subprocess.run(["virsh", "-c", vm_config.source_uri, "list", "--all"],
                                capture_output=True, text=True, timeout=15, check=False)
        if source.returncode:
            _skip(f"Source libvirt URI {vm_config.source_uri!r} is unavailable: {source.stderr.strip()}")
        source_tsb = run_binary("virtrust-sh", ["-c", vm_config.source_uri, "list", "-a"],
                                prefix=prefix, timeout=10)
        if source_tsb.returncode:
            _skip("Source TSB access is unavailable for virtrust-sh list -a: "
                  f"{source_tsb.stderr.strip() or source_tsb.virtrust_log}. Check libinterfac and TSB device access.")
    if "dual_node" in marker_names:
        if not vm_config.dest_host and not vm_config.dest_ssh:
            _skip("Missing VIRTRUST_DEST_HOST (or VIRTRUST_DEST_SSH); configure destination SSH access.")
        if not vm_config.resolved_dest_uri():
            _skip("Missing destination URI; set VIRTRUST_DEST_URI or VIRTRUST_DEST_HOST.")
        if not shutil.which("ssh"):
            _skip("Missing ssh client; install OpenSSH client and configure non-interactive root access.")
        remote = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                                 *(["-F", str(vm_config.dest_ssh_config)] if vm_config.dest_ssh_config else []),
                                 *(["-i", str(vm_config.dest_ssh_key)] if vm_config.dest_ssh_key else []),
                                 vm_config.resolved_dest_ssh(), "true"],
                                capture_output=True, text=True, timeout=10, check=False)
        if remote.returncode:
            _skip(f"Destination SSH unavailable for {vm_config.resolved_dest_ssh()!r}: {remote.stderr.strip()}")
        remote_host = RemoteHost(vm_config)
        destination_libvirt = remote_host.run_virsh(vm_config.dest_local_uri, ["list", "--all"], check=False)
        if destination_libvirt.returncode:
            _skip(f"Destination local libvirt URI {vm_config.dest_local_uri!r} is unavailable over SSH: "
                  f"{destination_libvirt.stderr.strip()}")
        executable = vm_config.dest_virtrust_sh
        remote_check = (f"test -x {shlex.quote(executable)}" if "/" in executable else
                        f"command -v {shlex.quote(executable)} >/dev/null")
        destination_cli = remote_host.command(["sh", "-c", remote_check], check=False)
        if destination_cli.returncode:
            _skip(f"Destination virtrust-sh is unavailable ({vm_config.dest_virtrust_sh}); "
                  "set VIRTRUST_DEST_VIRTRUST_SH or install the CLI on the destination.")
        try:
            destination_tsb = remote_host.run_cli(["-c", vm_config.dest_local_uri, "list", "-a"],
                                                  check=False)
            if destination_tsb.returncode:
                _skip("Destination TSB access is unavailable for virtrust-sh list -a: "
                      f"{destination_tsb.stderr.strip() or destination_tsb.virtrust_log}. "
                      "Check destination libinterfac and TSB device access.")
        finally:
            remote_host.cleanup()
    if "shared_storage" in marker_names:
        if vm_config.shared_dir is None:
            _skip("Missing VIRTRUST_VM_SHARED_DIR; case 54 requires the same storage path on both nodes.")
        if not vm_config.shared_dir.is_dir() or not os.access(vm_config.shared_dir, os.W_OK):
            _skip(f"VIRTRUST_VM_SHARED_DIR must be an existing writable shared path: {vm_config.shared_dir}")
        if "dual_node" in marker_names:
            remote_shared = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                                             *(["-F", str(vm_config.dest_ssh_config)] if vm_config.dest_ssh_config else []),
                                             *(["-i", str(vm_config.dest_ssh_key)] if vm_config.dest_ssh_key else []),
                                             vm_config.resolved_dest_ssh(),
                                             f"test -d {shlex.quote(str(vm_config.shared_dir))}"],
                                            capture_output=True, text=True, timeout=10, check=False)
            if remote_shared.returncode:
                _skip(f"VIRTRUST_VM_SHARED_DIR is not mounted at the same path on destination: {vm_config.shared_dir}")
    if "non_root" in marker_names:
        try:
            pwd.getpwnam(vm_config.non_root_user)
        except KeyError:
            _skip(f"Non-root account {vm_config.non_root_user!r} is unavailable; set VIRTRUST_NON_ROOT_USER.")
        if os.geteuid() != 0 and pwd.getpwuid(os.geteuid()).pw_name != vm_config.non_root_user:
            _skip("Non-root privilege-drop checks require root to launch the configured account.")
    if "service_script" in marker_names:
        try:
            service_script_path(vm_config)
        except (OSError, RuntimeError) as error:
            _skip(f"Service helper script missing: {error}. Set VIRTRUST_SERVICE_SCRIPT.")
    env_summary = {
        "source_uri": vm_config.source_uri,
        "vm_prefix": vm_config.vm_prefix,
    }
    if needs_lifecycle:
        env_summary["base_image"] = vm_config.base_image
        env_summary["local_image_dir"] = vm_config.local_image_dir
    if "dual_node" in marker_names:
        env_summary["dest_uri"] = vm_config.resolved_dest_uri()
        env_summary["dest_local_uri"] = vm_config.dest_local_uri
    if "shared_storage" in marker_names:
        env_summary["shared_dir"] = vm_config.shared_dir
    if "non_root" in marker_names:
        env_summary["non_root_user"] = vm_config.non_root_user
    LOGGER.info("[%s] [环境] %s", request.node.name, format_fields(**env_summary))
    return vm_config


@pytest.fixture
def vm_manager(env: VMTestConfig):
    manager = VMManager(env, conflict_handler=pytest.skip)
    try:
        yield manager
    finally:
        manager.cleanup()
        try:
            manager.remote.cleanup()
        except (OSError, subprocess.SubprocessError, RuntimeError):
            pass


class DaemonController:
    """Manage a temporary daemon or safely restore a systemd service state."""

    def __init__(self, config: VMTestConfig):
        self.config = config
        self.managed = ManagedDaemon(config)
        self.initially_running = daemon_running()
        self.started_by_test = False
        self.stopped_by_test = False
        self.systemd_service = systemd_pid1() and systemctl("is-active", "--quiet", "libvirtrustd").returncode == 0

    def ensure_running(self) -> None:
        if daemon_running():
            return
        if os.geteuid() != 0:
            pytest.skip("No libvirtrustd is running and a managed daemon requires root.")
        try:
            self.managed.start()
            self.started_by_test = True
        except (OSError, RuntimeError, TimeoutError) as error:
            pytest.skip(f"Could not start an isolated libvirtrustd: {error}")

    def stop(self) -> None:
        self.ensure_running()
        if self.managed.is_managed:
            self.managed.stop()
            self.stopped_by_test = True
            return
        if self.systemd_service:
            if not self.config.allow_systemd_mutation:
                pytest.skip("Stopping the host libvirtrustd requires VIRTRUST_ALLOW_SYSTEMD_MUTATION=1.")
            result = systemctl("stop", "libvirtrustd")
            if result.returncode:
                raise AssertionError(f"systemctl stop libvirtrustd failed: {result.stderr}")
            self.stopped_by_test = True
            return
        pytest.skip("Cannot safely stop the existing non-systemd libvirtrustd process.")

    def start(self) -> None:
        if self.managed.is_managed:
            self.managed.start()
            return
        if self.stopped_by_test and self.systemd_service:
            result = systemctl("start", "libvirtrustd")
            if result.returncode:
                raise AssertionError(f"systemctl start libvirtrustd failed: {result.stderr}")
            _wait_socket()
            return
        if self.stopped_by_test and self.started_by_test:
            self.managed.start()
            return
        if daemon_running():
            return
        self.managed.start()
        self.started_by_test = True

    def restore(self) -> None:
        if self.managed.is_managed:
            self.managed.stop()
        elif self.stopped_by_test and self.systemd_service and not daemon_running():
            systemctl("start", "libvirtrustd")
            _wait_socket()


def _wait_socket(timeout: float = 10) -> None:
    wait_for_uds(timeout)


@pytest.fixture
def daemon_controller(env: VMTestConfig):
    controller = DaemonController(env)
    try:
        yield controller
    finally:
        controller.restore()

