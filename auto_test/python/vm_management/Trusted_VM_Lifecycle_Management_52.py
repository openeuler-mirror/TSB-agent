"""用例 52（优先级 L1）：校验对运行中虚机发起离线迁移时的前置拦截与 FAILED_BEFORE_EFFECT 诊断。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    absent,
    assert_state,
    cli,
    contains,
    failure,
    get_uuid,
    migration,
    require_remote_name_available,
    success,
    vm_name,
)


@pytest.mark.l1
@pytest.mark.dual_node
def test_case_52(env, vm_manager):
    """验证运行中的源端虚机在目的端产生任何副作用前即被拒绝，源端继续运行且目的端无变更。"""
    rec = CaseRecorder("用例 52")
    name = vm_name(env, "a")
    dest_uri = env.resolved_dest_uri()
    rec.data("运行中虚机迁移拦截测试数据", vm_name=name, source_uri=env.source_uri, dest_uri=dest_uri)

    rec.step("确认目的端无同名虚机，在源端创建并启动 UEFI 可信虚机", name=name)
    require_remote_name_available(vm_manager, name)
    vm_manager.create(name, uefi=True)
    success(cli(env, "-c", env.source_uri, "start", name), f"启动源端虚机 {name!r}")
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("运行中源端虚机 UUID", vm_name=name, vm_uuid=vm_uuid)

    rec.step("对运行中的源端虚机发起离线迁移，验证被前置拒绝并输出 FAILED_BEFORE_EFFECT", dest_uri=dest_uri)
    destination_record = vm_manager.register_remote(name, vm_uuid)
    result = migration(env, name, dest_uri)
    if result.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        vm_manager.track_uuid(vm_uuid, uri=env.dest_local_uri, remote=True)
    failure(result, f"迁移运行中的源端虚机 {name!r}")
    contains(result, "FAILED_BEFORE_EFFECT", "运行中虚机迁移前置拦截诊断")

    rec.step("核对源端虚机继续保持 running 状态且目的端无新增定义")
    assert_state(env, name, "running")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)
