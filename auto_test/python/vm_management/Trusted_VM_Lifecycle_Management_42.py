"""用例 42（优先级 L2）：校验源端 libvirtrustd 停止期间发起迁移的失败保护及服务恢复。"""

import pytest

from common.daemon_helpers import daemon_running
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
@pytest.mark.destructive_service
def test_case_42(env, vm_manager, daemon_controller):
    """验证源端守护进程停止时迁移失败，源端虚机仍处于关机状态且目的端无残留定义。"""
    rec = CaseRecorder("用例 42")
    name = vm_name(env, "a")
    dest_uri = env.resolved_dest_uri()
    rec.data("测试参数", vm_name=name, source_uri=env.source_uri, dest_uri=dest_uri)

    rec.step("确认目的端无同名虚机，并在源端准备处于关机状态的 UEFI 可信虚机", name=name)
    require_remote_name_available(vm_manager, name)
    record = prepare_stopped(vm_manager, name)

    rec.step("停止源端 libvirtrustd 守护进程并确认其 UDS 已不可达")
    daemon_controller.ensure_running()
    daemon_controller.stop()
    running = daemon_running()
    rec.check(
        not running,
        what="停止后源端 libvirtrustd 守护进程 UDS 不再可达",
        expected=False,
        actual=running,
    )

    rec.step("在源端守护进程停止期间发起迁移，验证迁移失败", dest_uri=dest_uri)
    destination_record = vm_manager.register_remote(name, record.vm_uuid, disk=record.disk)
    result = migration(env, name, dest_uri, debug=True)
    if result.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        vm_manager.track_uuid(record.vm_uuid, uri=env.dest_local_uri, remote=True)
    failure(result, "源端 libvirtrustd 停止期间执行迁移")

    rec.step("核对源端虚机保持关机状态且目的端无残留定义（服务状态由夹具自动恢复）")
    assert_state(env, name, "shut off")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)
