"""用例 65（优先级 L2）：目的端独立存在同名虚机时尝试迁移，校验重名拒绝及双端 UUID 保护。"""

import pytest

from common.vm_helpers import create_disk, sync_disk_to_remote, vm_create_args
from .case_helpers import (
    CaseRecorder,
    failure,
    get_uuid,
    migration,
    start_and_stop,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_65(env, vm_manager):
    """验证迁移因目的端重名失败后，源端与目的端原有同名虚机的 UUID 均保持不变。"""
    rec = CaseRecorder("用例 65")
    name = vm_name(env, "user1")
    dest_uri = env.resolved_dest_uri()
    rec.data(
        "双端独立同名虚机 UUID 保护测试参数",
        vm_name=name,
        source_uri=env.source_uri,
        dest_uri=dest_uri,
        dest_local_uri=env.dest_local_uri,
    )

    rec.step("在源端创建 UEFI 可信虚机并记录其原始 UUID", name=name)
    vm_manager.create(name, uefi=True)
    source_uuid = get_uuid(vm_manager, name)
    rec.data("源端原始 UUID", vm_name=name, source_uuid=source_uuid)

    rec.step("在目的端独立创建同名可信虚机并记录目的端原始 UUID", name=name)
    destination = vm_manager.remote
    before = destination.run_virsh(env.dest_local_uri, ["domuuid", name], check=False)
    rec.command(f"[远端] virsh -c {env.dest_local_uri} domuuid {name}", returncode=before.returncode)
    if before.returncode == 0:
        pytest.skip(f"Destination already defines {name}; set VIRTRUST_VM_PREFIX or clean it first")
    dest_disk = create_disk(env, f"{name}-dest")
    destination_record = vm_manager.register_remote(
        name, disk=dest_disk, uri=env.dest_local_uri, owned=False, disk_owned=True,
    )
    sync_disk_to_remote(env, destination, dest_disk)
    dest_create = destination.run_cli([
        "-c", env.dest_local_uri, "create", *vm_create_args(env, name, dest_disk),
    ])
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} create --name {name} ...", returncode=dest_create.returncode)
    dest_uuid_result = destination.run_virsh(env.dest_local_uri, ["domuuid", name], check=False)
    if dest_uuid_result.returncode == 0:
        destination_record.owned = True
        destination_record.vm_uuid = dest_uuid_result.stdout.strip()
        destination_record.tsb_owned = True
    success(dest_create, f"目的端创建独立同名虚机 {name!r}")
    dest_uuid = dest_uuid_result.stdout.strip()
    rec.data("双端迁移前原始 UUID 对照", vm_name=name, source_uuid=source_uuid, dest_uuid=dest_uuid)

    rec.step("源端虚机启停一次后尝试迁移到目的端，验证因重名冲突被拒绝", dest_uri=dest_uri)
    start_and_stop(env, name)
    result = migration(env, name, dest_uri)
    if result.returncode == 0:
        vm_manager.track_uuid(source_uuid, uri=env.dest_local_uri, remote=True)
    failure(result, f"向已有同名虚机 {name!r} 的目的端发起迁移")

    rec.step("核对迁移失败后源端与目的端原有虚机的 UUID 均未被篡改")
    actual_source_uuid = get_uuid(vm_manager, name)
    rec.check(
        actual_source_uuid == source_uuid,
        what=f"源端虚机 {name!r} 的 UUID 保持不变",
        expected=source_uuid,
        actual=actual_source_uuid,
    )
    actual_dest_uuid = destination.run_virsh(env.dest_local_uri, ["domuuid", name]).stdout.strip()
    rec.check(
        actual_dest_uuid == dest_uuid,
        what=f"目的端虚机 {name!r} 的 UUID 保持不变",
        expected=dest_uuid,
        actual=actual_dest_uuid,
    )
