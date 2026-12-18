"""用例 05（优先级 L0）：校验源端 TSB 的 32 台可信虚机容量上限（需在干净的源端环境中执行）。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import (
    CaseRecorder,
    create_attempt,
    failure,
    list_domains,
    require_clean_node,
    success,
    vm_name,
)


@pytest.mark.l0
@pytest.mark.single_node
def test_case_05(env, vm_manager):
    """依次创建 32 台可信虚机并校验关机状态，再验证创建第 33 台时因超出容量上限被拒绝。"""
    rec = CaseRecorder("用例 05")
    names = [vm_name(env, f"cap-{index:02d}") for index in range(32)]
    overflow_name = vm_name(env, "cap-33")
    rec.data(
        "容量上限测试数据",
        source_uri=env.source_uri,
        capacity_limit=32,
        first_vm=names[0],
        last_vm=names[-1],
        overflow_vm=overflow_name,
    )

    rec.step("检查源端环境干净无残留虚机或孤立 VRoot")
    require_clean_node(env, vm_manager)

    rec.step("依次创建 32 台可信虚机以占满 TSB 容量上限", count=len(names))
    for index, name in enumerate(names, start=1):
        rec.info(f"创建容量测试虚机 {index}/32", name=name)
        vm_manager.create(name)

    rec.step("查询源端全部可信虚机列表，验证 32 台虚机均存在且处于关机状态")
    result = list_domains(env)
    success(result, "查询满配 32 台可信虚机列表")
    states = parse_domain_table(result.stdout)
    rec.data("满配后的虚机数量与状态汇总", total=len(states), unique_states=sorted(set(states.values())))
    rec.check(
        set(names).issubset(states),
        what="32 台新建虚机均出现在可信列表中",
        expected="32 台虚机名称全部存在",
        actual=f"缺失={sorted(set(names) - set(states))}",
        detail=output_text(result),
    )
    rec.check(
        len(states) == 32,
        what="源端可信虚机总数",
        expected=32,
        actual=len(states),
        detail=output_text(result),
    )
    non_shutoff = {name: states.get(name) for name in names if states.get(name) != "shut off"}
    rec.check(
        not non_shutoff,
        what="32 台新建虚机均处于 shut off 状态",
        expected="全部为 'shut off'",
        actual="全部为 'shut off'" if not non_shutoff else f"异常状态={non_shutoff}",
        detail=output_text(result),
    )

    rec.step("尝试创建第 33 台可信虚机，验证超限被拒绝且总数保持为 32", overflow_vm=overflow_name)
    overflow_result = create_attempt(env, vm_manager, overflow_name, label="cap-33")
    failure(overflow_result, f"超限创建第 33 台虚机 {overflow_name!r}")
    after_result = list_domains(env)
    after_states = parse_domain_table(after_result.stdout)
    rec.check(
        len(after_states) == 32,
        what="拒绝第 33 台虚机后列表中的虚机总数",
        expected=32,
        actual=len(after_states),
        detail=output_text(after_result),
    )
