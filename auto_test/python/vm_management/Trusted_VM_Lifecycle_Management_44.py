"""用例 44（优先级 L2）：校验迁移不存在的虚机时不会影响源端既有虚机及目的端状态。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    absent,
    assert_state,
    failure,
    migration,
    native_virsh,
    prepare_stopped,
    unassigned_name,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_44(env, vm_manager):
    """验证迁移不存在的虚机请求被拒绝，源端原有虚机仍处于关机状态，目的端无新增定义。"""
    rec = CaseRecorder("用例 44")
    name = vm_name(env, "a")
    missing = unassigned_name(env, "nonexistent-b")
    dest_uri = env.resolved_dest_uri()
    rec.data(
        "不存在虚机迁移测试数据",
        existing_source_vm=name,
        nonexistent_vm=missing,
        source_uri=env.source_uri,
        dest_uri=dest_uri,
    )

    rec.step("在源端准备基线关机虚机，并确认随机生成的不存在虚机名在双端均未被占用", existing_vm=name, missing_vm=missing)
    prepare_stopped(vm_manager, name)
    if native_virsh(env, ["domuuid", missing], check=False).returncode == 0:
        pytest.skip(f"Generated source domain name is already in use: {missing}")
    dest_probe = vm_manager.remote.run_virsh(env.dest_local_uri, ["domuuid", missing], check=False)
    rec.command(f"[远端] virsh -c {env.dest_local_uri} domuuid {missing}", returncode=dest_probe.returncode)
    if dest_probe.returncode == 0:
        pytest.skip(f"Generated destination domain name is already in use: {missing}")

    rec.step("尝试迁移不存在的虚机名，验证请求被拒绝", nonexistent_vm=missing, dest_uri=dest_uri)
    result = migration(env, missing, dest_uri)
    failure(result, f"迁移不存在的虚机 {missing!r}")

    rec.step("核对源端既有虚机保持关机状态，目的端无既有虚机和目标虚机定义")
    assert_state(env, name, "shut off")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)
    absent(env, missing, uri=env.dest_local_uri, remote=vm_manager.remote)
