"""用例 63（优先级 L2）：校验原生创建及 --only-tsb 移除 VRoot 后两类缺少 TSB 资源的源端虚机均禁止迁移。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import (
    CaseRecorder,
    absent,
    cli,
    contains,
    failure,
    get_uuid,
    migration,
    native_undefine,
    native_virsh,
    require_remote_name_available,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_63(env, vm_manager):
    """验证原生仅 libvirt 虚机，以及经 --only-tsb 移除 VRoot 后仅留 libvirt 定义的虚机均无法迁移，且目的端无残留。"""
    rec = CaseRecorder("用例 63")
    name = vm_name(env, "a")
    dest_uri = env.resolved_dest_uri()
    rec.data("缺少 TSB 资源迁移拦截测试参数", vm_name=name, source_uri=env.source_uri, dest_uri=dest_uri)

    rec.step("场景 1：确认目的端无同名虚机，在源端使用 virt-install 创建普通虚机", name=name)
    require_remote_name_available(vm_manager, name)
    native = vm_manager.native_create(name, use_virt_install=True)
    rec.data("原生虚机记录", vm_name=name, uuid=native.vm_uuid, disk=native.disk)
    virsh_list = native_virsh(env, ["list", "--all"])
    rec.check(
        name in virsh_list.stdout,
        what=f"源端原生 virsh 列表包含虚机 {name!r}",
        expected=f"输出包含 {name!r}",
        actual=virsh_list.stdout,
    )

    rec.step("核对源端 list -a 隐藏原生虚机并输出 [tsb, libvirt]=[false, true]")
    native_listing = cli(env, "-c", env.source_uri, "list", "-a")
    success(native_listing, "迁移前查询含原生虚机的源端列表")
    native_table = parse_domain_table(native_listing.stdout + native_listing.stderr)
    rec.check(
        name not in native_table,
        what=f"原生虚机 {name!r} 不出现在源端可信列表中",
        expected=f"{name!r} 不在列表中",
        actual=f"可信列表={list(native_table)}",
        detail=output_text(native_listing),
    )
    contains(native_listing, "[tsb, libvirt]=[false, true]", "原生虚机状态不一致诊断")

    rec.step("尝试迁移原生仅 libvirt 虚机，验证迁移被拒绝且目的端无残留", dest_uri=dest_uri)
    native_destination = vm_manager.register_remote(
        name, native.vm_uuid, uri=env.dest_local_uri, native=True,
    )
    first = migration(env, name, dest_uri)
    if first.returncode == 0:
        native_destination.owned = True
        vm_manager.track_uuid(native.vm_uuid, uri=env.dest_local_uri, remote=True)
    failure(first, f"迁移原生仅 libvirt 虚机 {name!r}")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)

    rec.step("场景 2：移除原生虚机后创建可信虚机，再执行 undefine --only-tsb 移除 TSB VRoot", name=name)
    success(native_undefine(env, name), f"清理原生虚机 {name!r}")
    vm_manager.create(name)
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("第二轮可信虚机 UUID", vm_name=name, vm_uuid=vm_uuid)
    destination_record = vm_manager.register_remote(name, vm_uuid)
    success(
        cli(env, "-c", env.source_uri, "undefine", "--only-tsb", vm_uuid),
        f"仅移除 TSB VRoot ({vm_uuid})",
    )

    rec.step("尝试迁移已移除 TSB VRoot 的源端虚机，验证迁移被拒绝且目的端无残留", dest_uri=dest_uri)
    second = migration(env, name, dest_uri)
    if second.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        vm_manager.track_uuid(vm_uuid, uri=env.dest_local_uri, remote=True)
    failure(second, f"迁移移除 TSB VRoot 后的虚机 {name!r}")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)
