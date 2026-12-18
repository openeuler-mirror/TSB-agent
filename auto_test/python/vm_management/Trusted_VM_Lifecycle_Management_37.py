"""用例 37（优先级 L2）：校验非 root 用户访问 qemu:///system 执行创建与列表查询时的权限拦截。"""

import pytest

from .case_helpers import CaseRecorder, failure, run_as_non_root_cli, vm_name


@pytest.mark.l2
@pytest.mark.single_node
@pytest.mark.non_root
def test_case_37(env, vm_manager):
    """验证非 root 账号发起的系统级 libvirt 创建及列表查询请求均被访问控制拒绝。"""
    rec = CaseRecorder("用例 37")
    target_vm = vm_name(env, "a")
    args = [
        "-c", "qemu:///system", "create", "--name", target_vm,
        "--memory", str(env.memory_mb), "--vcpus", str(env.vcpus),
        "--disk", f"path={env.base_image},format=qcow2", "--import", "--noautoconsole",
    ]
    rec.data(
        "非 root 权限校验测试数据",
        non_root_user=env.non_root_user,
        uri="qemu:///system",
        target_vm=target_vm,
        memory_mb=env.memory_mb,
        vcpus=env.vcpus,
    )

    rec.step("使用非 root 用户尝试在 qemu:///system 创建可信虚机，验证被拒绝", user=env.non_root_user)
    failure(run_as_non_root_cli(env, args), f"非 root ({env.non_root_user}) 执行 create")

    rec.step("使用非 root 用户尝试在 qemu:///system 执行 list -a，验证被拒绝", user=env.non_root_user)
    listing = run_as_non_root_cli(env, ["-c", "qemu:///system", "list", "-a"])
    failure(listing, f"非 root ({env.non_root_user}) 执行 qemu:///system list -a")
