"""用例 58（优先级 L2）：校验迁移完成后的目的端虚机全生命周期操作（本地存储场景需先同步磁盘）。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    migration_success,
    prepare_stopped,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_58(env, vm_manager):
    """验证磁盘就绪后，迁移至目的端的虚机可正常执行启动、停止与取消定义。"""
    rec = CaseRecorder("用例 58")
    if not env.sync_disk_to_dest and not env.shared_dir and not env.disk_sync_cmd:
        pytest.skip("Case 58 needs VIRTRUST_SYNC_DISK_TO_DEST=1 or VIRTRUST_VM_SHARED_DIR.")
    name = vm_name(env, "a")
    rec.data(
        "迁移后目的端全生命周期测试参数",
        vm_name=name,
        source_uri=env.source_uri,
        dest_uri=env.resolved_dest_uri(),
        dest_local_uri=env.dest_local_uri,
        sync_disk=True,
    )

    rec.step("在源端创建并准备关机状态的 UEFI 可信虚机", name=name)
    record = prepare_stopped(vm_manager, name)

    rec.step("同步磁盘并完成离线迁移至目的端", name=name)
    migration_success(vm_manager, record, name, sync_disk=True)

    rec.step("在目的端依次执行 start、destroy 与 undefine --nvram，验证全生命周期操作成功", name=name)
    dest_start = vm_manager.remote.run_cli(["-c", env.dest_local_uri, "start", name], timeout=120)
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} start {name}", returncode=dest_start.returncode)
    success(dest_start, f"目的端启动已迁移虚机 {name!r}")

    dest_destroy = vm_manager.remote.run_cli(["-c", env.dest_local_uri, "destroy", name])
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} destroy {name}", returncode=dest_destroy.returncode)
    success(dest_destroy, f"目的端强制停止虚机 {name!r}")

    dest_undefine = vm_manager.remote.run_cli(["-c", env.dest_local_uri, "undefine", "--nvram", name])
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} undefine --nvram {name}", returncode=dest_undefine.returncode)
    success(dest_undefine, f"目的端取消定义虚机 {name!r} (--nvram)")
