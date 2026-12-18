"""用例 02（优先级 L2）：校验空名称、超长名称及重复名称的创建拦截（通过 --name 指定虚机名）。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import CaseRecorder, create_attempt, failure, list_domains, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_02(env, vm_manager):
    """验证空名称、201 字节超长名称及重名创建均被拒绝，且列表中仍只保留原有同名虚机。"""
    rec = CaseRecorder("用例 02")
    existing = vm_name(env, "duplicate")
    invalid_cases = [
        ("空名称", ""),
        ("201 字节超长名称", "x" * 201),
        ("与已有虚机重名", existing),
    ]
    rec.data(
        "非法与重复虚机名称测试数据",
        source_uri=env.source_uri,
        existing_vm=existing,
        invalid_cases=[(desc, f"len={len(name)}") for desc, name in invalid_cases],
    )

    rec.step("先创建基线可信虚机用于后续重名冲突测试", name=existing)
    vm_manager.create(existing)

    for desc, invalid in invalid_cases:
        rec.step(f"尝试使用非法名称创建虚机（{desc}）", name=invalid, length=len(invalid))
        result = create_attempt(env, vm_manager, invalid, label="invalid-name")
        failure(result, f"使用{desc}创建虚机")
        diagnostic = getattr(result, "virtrust_log", "") or result.stderr or result.stdout
        rec.check(
            bool(diagnostic),
            what=f"{desc}创建失败时返回了诊断日志或错误输出",
            expected="virtrust_log / stderr / stdout 至少有一项非空",
            actual=diagnostic or "<空输出>",
            detail=output_text(result),
        )

    rec.step("查询源端全部可信虚机列表，验证仅保留原有同名虚机且未写入非法名称")
    list_result = list_domains(env)
    table = parse_domain_table(list_result.stdout)
    rec.data("非法创建拦截后的可信虚机状态表", domain_table=table)
    rec.check(
        list(table).count(existing) == 1,
        what=f"已有虚机 {existing!r} 在列表中的记录数量",
        expected=1,
        actual=list(table).count(existing),
        detail=output_text(list_result),
    )
    rec.check(
        "" not in table and "x" * 201 not in table,
        what="空名称与 201 字节超长名称均未出现在可信列表中",
        expected="列表中不包含 '' 且不包含 201 字节名称",
        actual=f"含空名称={'' in table}, 含超长名称={'x' * 201 in table}",
        detail=output_text(list_result),
    )
