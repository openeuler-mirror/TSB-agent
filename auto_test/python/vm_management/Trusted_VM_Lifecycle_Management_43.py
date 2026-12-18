"""用例 43（优先级 L0）：双节点离线迁移已关机的可信虚机（当前实现接受 --allow-store-measurements，但强制关闭度量基线采集）。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    absent,
    assert_state,
    migration_success,
    prepare_stopped,
    vm_name,
)


@pytest.mark.l0
@pytest.mark.dual_node
def test_case_43(env, vm_manager):
    """验证迁移成功后源端虚机定义被清理，目的端虚机存在且处于关机状态。"""
    rec = CaseRecorder("用例 43")
    name = vm_name(env, "a")
    sync_disk = env.sync_disk_to_dest or bool(env.shared_dir) or bool(env.disk_sync_cmd)
    rec.data(
        "双节点离线迁移测试参数",
        vm_name=name,
        source_uri=env.source_uri,
        dest_uri=env.resolved_dest_uri(),
        allow_store_measurements=True,
        sync_disk=sync_disk,
    )

    rec.step("在源端创建带 UEFI 与 --allow-store-measurements 参数的可信虚机并完成启停", name=name)
    record = prepare_stopped(vm_manager, name, allow_store_measurements=True)

    rec.step("执行双节点离线迁移至目的端", dest_uri=env.resolved_dest_uri(), sync_disk=sync_disk)
    migration_success(vm_manager, record, name, sync_disk=sync_disk, debug=True)

    rec.step("核对源端虚机已被移除，目的端虚机存在且处于 shut off 状态")
    absent(env, name)
    assert_state(env, name, "shut off", uri=env.dest_local_uri, remote=vm_manager.remote)
