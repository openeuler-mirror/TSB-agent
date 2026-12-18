"""用例 12（优先级 L2）：对仅存在于原生 libvirt、无 TSB VRoot 的虚机执行取消定义。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import CaseRecorder, cli, contains, failure, native_virsh, success, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_12(env, vm_manager):
    """验证该虚机不出现在可信列表中，执行 undefine 时先删除 libvirt 定义，再因缺少 TSB VRoot 报错。"""
    rec = CaseRecorder("用例 12")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name)

    rec.step("通过原生 libvirt 创建无 TSB VRoot 的虚机", name=name)
    record = vm_manager.native_create(name)
    rec.data("已创建原生虚机记录", name=record.name, uuid=record.vm_uuid, disk=record.disk)
    virsh_before = native_virsh(env, ["list", "--all"])
    rec.check(
        name in virsh_before.stdout,
        what=f"原生 virsh list --all 包含虚机 {name!r}",
        expected=f"输出包含 {name!r}",
        actual=virsh_before.stdout,
    )

    rec.step("执行 virtrust-sh list -a，验证该虚机被隐藏且日志记录 [tsb, libvirt]=[false, true]")
    before = cli(env, "-c", env.source_uri, "list", "-a")
    success(before, "查询包含原生虚机时的可信列表")
    before_table = parse_domain_table(before.stdout)
    rec.check(
        name not in before_table,
        what=f"原生虚机 {name!r} 不出现在可信虚机列表中",
        expected=f"{name!r} 不在列表中",
        actual=f"可信列表={list(before_table)}",
        detail=output_text(before),
    )
    virtrust_log = getattr(before, "virtrust_log", "")
    rec.check(
        "[tsb, libvirt]=[false, true]" in virtrust_log,
        what="virtrust.log 记录缺少 TSB VRoot 的状态不一致标记",
        expected="包含 '[tsb, libvirt]=[false, true]'",
        actual=virtrust_log,
        detail=output_text(before),
    )

    rec.step("对原生虚机执行 virtrust-sh undefine，验证先删除 libvirt 定义再报告 TSB 资源删除失败", name=name)
    result = cli(env, "-c", env.source_uri, "undefine", name)
    failure(result, f"取消定义无 TSB VRoot 的原生虚机 {name!r}")
    contains(result, "tsb resource remove failed", "原生虚机取消定义失败诊断")

    rec.step("核对原生 virsh 与 virtrust-sh 列表中均已不存在该虚机")
    virsh_after = native_virsh(env, ["list", "--all"])
    rec.check(
        name not in virsh_after.stdout,
        what=f"原生 libvirt 定义 {name!r} 已被移除",
        expected=f"virsh list --all 不包含 {name!r}",
        actual=virsh_after.stdout,
    )
    after_list = cli(env, "-c", env.source_uri, "list", "-a")
    after_table = parse_domain_table(after_list.stdout)
    rec.check(
        name not in after_table,
        what=f"可信列表中仍不存在虚机 {name!r}",
        expected=f"{name!r} 不在列表中",
        actual=f"可信列表={list(after_table)}",
        detail=output_text(after_list),
    )
