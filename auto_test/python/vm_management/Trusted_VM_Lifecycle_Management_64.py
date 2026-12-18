"""用例 64（优先级 L2）：原生取消定义仅留 TSB VRoot 后，校验 [tsb, libvirt]=[true, false] 状态与迁移拦截。"""

import pytest

from common.vm_helpers import output_text
from .case_helpers import (
    CaseRecorder,
    absent,
    cli,
    failure,
    get_uuid,
    migration,
    native_undefine,
    native_virsh,
    require_remote_name_available,
    start_and_stop,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_64(env, vm_manager):
    """验证缺少 libvirt 定义、仅存 TSB VRoot 的源端残留资源无法发起迁移，且目的端无变更。"""
    rec = CaseRecorder("用例 64")
    name = vm_name(env, "a")
    dest_uri = env.resolved_dest_uri()
    rec.data("仅 TSB 残留资源迁移拦截测试参数", vm_name=name, source_uri=env.source_uri, dest_uri=dest_uri)

    rec.step("确认目的端无同名虚机，在源端创建 UEFI 可信虚机并完成一次启停", name=name)
    require_remote_name_available(vm_manager, name)
    vm_manager.create(name, uefi=True)
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("源端虚机 UUID", vm_name=name, vm_uuid=vm_uuid)
    start_and_stop(env, name)

    rec.step("执行原生 virsh undefine --nvram 删除 libvirt 定义，仅保留 TSB VRoot", name=name)
    success(native_undefine(env, name, nvram=True), f"原生 virsh undefine --nvram {name!r}")

    rec.step("核对源端 list -a 报告 [tsb, libvirt]=[true, false] 且原生 virsh 已无该虚机")
    result = cli(env, "-c", env.source_uri, "list", "-a")
    success(result, "原生取消定义后查询源端 list -a")
    result_text = output_text(result)
    rec.check(
        "[tsb, libvirt]=[true, false]" in result_text,
        what="源端 list -a 输出仅存 TSB VRoot 的状态不一致告警",
        expected="包含 '[tsb, libvirt]=[true, false]'",
        actual=result_text,
        detail=result_text,
    )
    virsh_list = native_virsh(env, ["list", "--all"])
    rec.check(
        name not in virsh_list.stdout,
        what=f"源端原生 virsh 列表不再包含虚机 {name!r}",
        expected=f"输出不包含 {name!r}",
        actual=virsh_list.stdout,
    )

    rec.step("尝试迁移仅有 TSB VRoot 的残留资源，验证迁移被拒绝且目的端无残留", dest_uri=dest_uri)
    destination_record = vm_manager.register_remote(name, vm_uuid)
    mig_result = migration(env, name, dest_uri)
    if mig_result.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        vm_manager.track_uuid(vm_uuid, uri=env.dest_local_uri, remote=True)
    failure(mig_result, f"迁移仅存 TSB VRoot 的残留资源 {name!r}")
    absent(env, name, uri=env.dest_local_uri, remote=vm_manager.remote)
