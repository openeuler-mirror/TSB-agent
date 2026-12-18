"""用例 54（优先级 L2）：校验双节点共享存储（VIRTRUST_VM_SHARED_DIR 同路径挂载）场景下的离线迁移。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    absent,
    assert_state,
    migration_success,
    prepare_stopped,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
@pytest.mark.shared_storage
def test_case_54(env, vm_manager):
    """验证使用双端同路径共享磁盘时，无需拷贝磁盘文件即可成功完成迁移。"""
    rec = CaseRecorder("用例 54")
    name = vm_name(env, "a")
    rec.data(
        "共享存储迁移测试参数",
        vm_name=name,
        shared_dir=env.shared_dir,
        source_uri=env.source_uri,
        dest_uri=env.resolved_dest_uri(),
        sync_disk=False,
    )

    rec.step("在共享存储目录下创建 UEFI 可信虚机并完成一次启停", name=name, shared_dir=env.shared_dir)
    record = prepare_stopped(vm_manager, name, shared=True)

    rec.step("跳过磁盘拷贝（sync_disk=False）直接发起双节点离线迁移", disk=record.disk)
    migration_success(vm_manager, record, name, sync_disk=False)

    rec.step("核对源端虚机已清理，目的端虚机存在且处于 shut off 状态")
    absent(env, name)
    assert_state(env, name, "shut off", uri=env.dest_local_uri, remote=vm_manager.remote)
