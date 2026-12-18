"""用例 40（优先级 L2）：使用不可达的目的 URI 模拟迁移通信故障（不改动既有 SSH 连接配置）。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    absent,
    assert_state,
    failure,
    migration,
    prepare_stopped,
    require_remote_name_available,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_40(env, vm_manager):
    """验证迁移因通信故障失败后，源端虚机仍保持关机状态，目的端未新增虚机定义。"""
    rec = CaseRecorder("用例 40")
    name = vm_name(env, "a")
    if env.comm_fault_mode == "unused_port" and env.dest_host:
        port = int(env.dest_port or 5031) + 1
        fault_uri = f"qemu+tls://{env.dest_host}:{port}/system"
    else:
        fault_uri = env.unreachable_dest_uri
    rec.data(
        "迁移通信故障注入参数",
        vm_name=name,
        source_uri=env.source_uri,
        comm_fault_mode=env.comm_fault_mode,
        fault_uri=fault_uri,
        dest_local_uri=env.dest_local_uri,
    )

    rec.step("确认目的端无同名虚机，并在源端准备处于关机状态的 UEFI 可信虚机", name=name)
    require_remote_name_available(vm_manager, name)
    record = prepare_stopped(vm_manager, name, allow_store_measurements=True)

    rec.step("向不可达目的 URI 发起迁移，验证迁移因通信故障失败", fault_uri=fault_uri)
    destination_record = vm_manager.register_remote(name, record.vm_uuid, disk=record.disk)
    result = migration(env, name, fault_uri, debug=True)
    if result.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        vm_manager.track_uuid(record.vm_uuid, uri=env.dest_local_uri, remote=True)
    failure(result, f"向不可达地址 {fault_uri} 发起迁移")

    rec.step("核对源端虚机保持关机状态，且目的端未新增虚机定义")
    assert_state(env, name, "shut off")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)
