"""用例 21（优先级 L2）：原生 virsh 取消定义产生残留 VRoot 后，校验状态不一致告警及 --only-tsb 清理能力。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import (
    CaseRecorder,
    cli,
    get_uuid,
    native_undefine,
    only_tsb,
    start_and_stop,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.single_node
def test_case_21(env, vm_manager):
    """验证原生取消定义后列表输出 [tsb, libvirt]=[true, false]，执行 --only-tsb 取消定义可清除该状态不一致。"""
    rec = CaseRecorder("用例 21")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name, uefi=True)

    rec.step("创建 UEFI 可信虚机、完成一次启停并记录 UUID", name=name)
    vm_manager.create(name, uefi=True)
    start_and_stop(env, name)
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("已获取虚机 UUID", vm_name=name, vm_uuid=vm_uuid)

    rec.step("通过原生 virsh undefine --nvram 移除 libvirt 定义，制造残留 TSB VRoot", name=name)
    success(native_undefine(env, name, nvram=True), f"原生 virsh undefine --nvram {name!r}")

    rec.step("执行 virtrust-sh list -a，验证输出状态不一致告警 [tsb, libvirt]=[true, false]")
    result = cli(env, "-c", env.source_uri, "list", "-a")
    result_text = output_text(result)
    rec.check(
        "[tsb, libvirt]=[true, false]" in result_text,
        what="原生取消定义后 list -a 输出残留 VRoot 状态不一致告警",
        expected="包含 '[tsb, libvirt]=[true, false]'",
        actual=result_text,
        detail=result_text,
    )

    rec.step("执行 undefine --nvram --only-tsb 清理残留 VRoot，并核对告警已消除", vm_uuid=vm_uuid)
    only_tsb(env, vm_uuid)
    cleaned = cli(env, "-c", env.source_uri, "list", "-a")
    cleaned_text = output_text(cleaned)
    cleaned_table = parse_domain_table(cleaned.stdout)
    rec.check(
        "[tsb, libvirt]=[true, false]" not in cleaned_text,
        what="清理后 list -a 不再出现 [tsb, libvirt]=[true, false] 告警",
        expected="不包含 '[tsb, libvirt]=[true, false]'",
        actual=cleaned_text,
        detail=cleaned_text,
    )
    rec.check(
        name not in cleaned_table,
        what=f"清理后可信列表中不存在虚机 {name!r}",
        expected=f"{name!r} 不在列表中",
        actual=f"可信列表={list(cleaned_table)}",
        detail=cleaned_text,
    )
