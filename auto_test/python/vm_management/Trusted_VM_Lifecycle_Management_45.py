"""用例 45（优先级 L2）：校验目的端已存在同名虚机时的迁移重名拦截。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    assert_state,
    failure,
    migration,
    migration_success,
    prepare_stopped,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_45(env, vm_manager):
    """验证目的端已有同名虚机时再次迁移被拒绝，且源端与目的端的原有虚机均保持关机状态。"""
    rec = CaseRecorder("用例 45")
    name = vm_name(env, "a")
    sync_disk = env.sync_disk_to_dest or bool(env.shared_dir) or bool(env.disk_sync_cmd)
    dest_uri = env.resolved_dest_uri()
    rec.data("重名迁移拦截测试数据", vm_name=name, source_uri=env.source_uri, dest_uri=dest_uri, sync_disk=sync_disk)

    rec.step("第一轮：在源端准备关机虚机并正常迁移到目的端，使目的端拥有该名称", name=name)
    first = prepare_stopped(vm_manager, name)
    migration_success(vm_manager, first, name, sync_disk=sync_disk)

    rec.step("第二轮：在源端再次创建同名虚机并尝试迁移至同一目的端，验证因重名被拒绝", name=name)
    prepare_stopped(vm_manager, name)
    failure(migration(env, name, dest_uri), f"目的端已有同名虚机 {name!r} 时再次迁移")

    rec.step("核对源端与目的端原有的同名虚机均保留且处于 shut off 状态")
    assert_state(env, name, "shut off")
    assert_state(env, name, "shut off", uri=env.dest_local_uri, remote=vm_manager.remote)
