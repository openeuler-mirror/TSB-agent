"""用例 34（优先级 L2）：验证 libvirtd 停止及恢复对可信虚机创建的影响。"""

from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import time

import pytest

from common.daemon_helpers import systemctl, systemd_pid1
from common.vm_helpers import virsh
from .case_helpers import CaseRecorder, assert_state, create_attempt, failure, success, vm_name


@contextmanager
def _libvirtd_stopped(env):
    if env.source_uri != "qemu:///system":
        pytest.skip("用例 34 需要本地 qemu:///system")
    if systemd_pid1():
        if not env.allow_systemd_mutation:
            pytest.skip("停止宿主机 libvirtd 需要 VIRTRUST_ALLOW_SYSTEMD_MUTATION=1")
        if systemctl("is-active", "--quiet", "libvirtd.service").returncode:
            pytest.skip("当前未运行 libvirtd.service")
        # 同时停止已激活的套接字，避免创建请求自动唤醒服务。
        sockets = ("libvirtd.socket", "libvirtd-ro.socket", "libvirtd-admin.socket",
                   "libvirtd-tcp.socket", "libvirtd-tls.socket")
        units = [unit for unit in sockets if systemctl("is-active", "--quiet", unit).returncode == 0]
        units.append("libvirtd.service")
        try:
            systemctl("stop", *units).check_returncode()
            yield
        finally:
            systemctl("start", *units).check_returncode()
        return

    # 单节点回归脚本在独立 PID 命名空间中直接启动 libvirtd。
    config = os.environ.get("VIRTRUST_TEST_LIBVIRTD_CONFIG")
    if not config:
        pytest.skip("无法确认当前 libvirtd 由单节点回归脚本启动")
    pidfile = Path("/run/libvirtd.pid")
    pid = int(pidfile.read_text())
    args = ["libvirtd", "-d", "-f", config]
    if pid <= 1 or Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:-1] != list(map(os.fsencode, args)):
        pytest.skip("libvirtd 启动参数与回归节点配置不一致")
    os.kill(pid, signal.SIGTERM)
    try:
        deadline = time.monotonic() + 15
        while pidfile.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("等待 libvirtd 停止超时")
            time.sleep(0.1)
        yield
    finally:
        if not pidfile.exists():
            subprocess.run(args, check=True, timeout=30)


@pytest.mark.l2
@pytest.mark.single_node
@pytest.mark.destructive_service
def test_case_34(env, vm_manager):
    """验证 libvirtd 停止时创建失败，恢复后同名创建成功。"""
    rec = CaseRecorder("用例 34")
    name = vm_name(env, "daemon-off-a")
    rec.step("停止 libvirtd，确认本地 libvirt 连接不可用")
    with _libvirtd_stopped(env):
        failure(virsh(env, ["list", "--all"], check=False), "停止后连接 libvirt")
        rec.step("使用 virtrust-sh 创建可信虚机，预期失败", name=name)
        result = create_attempt(env, vm_manager, name, label="libvirtd-off")
        failure(result, "libvirtd 停止期间创建虚机")
        failure(virsh(env, ["list", "--all"], check=False), "确认 libvirtd 未被自动唤醒")

    rec.step("确认 libvirtd 已恢复，重新创建同名可信虚机", name=name)
    success(virsh(env, ["list", "--all"], check=False), "恢复后连接 libvirt")
    vm_manager.create(name)
    assert_state(env, name, "shut off")
