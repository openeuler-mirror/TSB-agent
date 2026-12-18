"""用例 39（优先级 L2）：通过原生 virsh 执行持久化离线迁移，校验源端保留与目的端无 TSB VRoot 的状态差异。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import (
    CaseRecorder,
    assert_state,
    get_uuid,
    native_virsh,
    require_remote_name_available,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_39(env, vm_manager):
    """验证原生离线迁移后源端可信列表中虚机仍为关机状态，目的端可信列表中无该虚机，且目的端日志记录 [tsb, libvirt]=[false, true]。"""
    rec = CaseRecorder("用例 39")
    name = vm_name(env, "a")
    dest_uri = env.resolved_dest_uri()
    rec.data(
        "原生离线迁移测试数据",
        vm_name=name,
        source_uri=env.source_uri,
        dest_uri=dest_uri,
        dest_local_uri=env.dest_local_uri,
    )

    rec.step("确认目的端不存在同名虚机并在源端创建可信虚机", name=name)
    require_remote_name_available(vm_manager, name)
    vm_manager.create(name, allow_store_measurements=True)
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("源端可信虚机 UUID", vm_name=name, vm_uuid=vm_uuid)

    rec.step("执行原生 virsh migrate --persistent --offline（不带 --undefinesource）", dest_uri=dest_uri)
    destination_record = vm_manager.register_remote(
        name, vm_uuid, uri=env.dest_local_uri, native=True,
    )
    result = native_virsh(
        env,
        ["migrate", "--persistent", "--offline", name, dest_uri],
        timeout=180,
        check=False,
    )
    if result.returncode == 0:
        destination_record.owned = True
    success(result, f"原生离线持久化迁移 {name!r} 至 {dest_uri}")

    rec.step("核对源端可信列表中仍存在该虚机，状态为 shut off", name=name)
    assert_state(env, name, "shut off")

    rec.step("核对目的端可信列表中不存在该虚机，并检查对应 UUID 的日志", vm_uuid=vm_uuid)
    hidden = vm_manager.remote.run_cli(["-c", env.dest_local_uri, "list", "-a"])
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} list -a", returncode=hidden.returncode)
    hidden_text = output_text(hidden)
    hidden_table = parse_domain_table(hidden.stdout + hidden.stderr)
    rec.check(
        name not in hidden_table,
        what=f"目的端可信列表中不包含无 TSB VRoot 的虚机 {name!r}",
        expected=f"{name!r} 不在目的端可信列表中",
        actual=f"目的端可信列表={list(hidden_table)}",
        detail=hidden_text,
    )
    marker = "[tsb, libvirt]=[false, true]"
    rec.check(
        any(marker in line and vm_uuid in line for line in hidden.virtrust_log.splitlines()),
        what="目的端日志确认该虚机仅有 libvirt 定义，缺少 TSB VRoot",
        expected=f"同一条日志包含 {marker} 和 {vm_uuid}",
        actual=hidden.virtrust_log,
        detail=hidden_text,
    )
