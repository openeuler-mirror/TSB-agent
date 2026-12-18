"""用例 60（优先级 L2）：迁移后目的端缺少磁盘文件时，校验启动失败与后续取消定义清理能力。"""

import pytest

from common.vm_helpers import ensure_remote_disk
from .case_helpers import (
    CaseRecorder,
    failure,
    get_uuid,
    migration,
    prepare_stopped,
    require_remote_name_available,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_60(env, vm_manager):
    """验证目的端无对应磁盘时迁移仍可完成，但启动因缺盘失败，且失败后仍可正常取消定义。"""
    rec = CaseRecorder("用例 60")
    name = vm_name(env, "a")
    dest_uri = env.resolved_dest_uri()
    rec.data(
        "目的端缺盘启动失败测试参数",
        vm_name=name,
        source_uri=env.source_uri,
        dest_uri=dest_uri,
        dest_local_uri=env.dest_local_uri,
        sync_disk=False,
    )

    rec.step("确认目的端无同名虚机，在源端准备关机状态的 UEFI 可信虚机", name=name)
    require_remote_name_available(vm_manager, name)
    record = prepare_stopped(vm_manager, name)

    rec.step("不向目的端同步磁盘（移除目的端可能存在的同路径磁盘），执行离线迁移", disk=record.disk)
    ensure_remote_disk(vm_manager, record, sync=False)
    vm_uuid = record.vm_uuid or get_uuid(vm_manager, name)
    destination_record = vm_manager.register_remote(name, vm_uuid, disk=record.disk)
    result = migration(env, name, dest_uri)
    if result.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        vm_manager.track_uuid(vm_uuid, uri=env.dest_local_uri, remote=True)
    success(result, f"不提供目的端磁盘完成虚机 {name!r} 迁移")

    rec.step("在目的端尝试启动缺盘虚机，验证启动按预期失败", name=name)
    dest_start = vm_manager.remote.run_cli(
        ["-c", env.dest_local_uri, "start", name], check=False,
    )
    rec.check(
        dest_start.returncode != 255,
        what="远端启动命令未发生 SSH 连接错误",
        expected="退出码不为 255",
        actual=repr(dest_start.returncode),
        detail=dest_start.stderr,
    )
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} start {name}", returncode=dest_start.returncode)
    failure(dest_start, f"目的端启动缺少磁盘的虚机 {name!r}")

    rec.step("启动失败后在目的端执行 undefine --nvram，验证清理成功", name=name)
    dest_undefine = vm_manager.remote.run_cli(["-c", env.dest_local_uri, "undefine", "--nvram", name])
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} undefine --nvram {name}", returncode=dest_undefine.returncode)
    success(dest_undefine, f"缺盘启动失败后目的端取消定义虚机 {name!r}")
