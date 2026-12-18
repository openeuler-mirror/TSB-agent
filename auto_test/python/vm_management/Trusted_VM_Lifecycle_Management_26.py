"""用例 26（优先级 L2）：校验 start 命令在虚机名不存在、为空或缺失时的参数拦截。"""

import pytest

from common.vm_helpers import output_text
from .case_helpers import CaseRecorder, cli, failure, unassigned_name, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_26(env, vm_manager):
    """验证传入不存在的虚机名、空字符串或省略名称参数时，启动请求均被拒绝并输出报错信息。"""
    rec = CaseRecorder("用例 26")
    existing = vm_name(env, "a")
    missing_name = unassigned_name(env, "nonexistent-b")
    invalid_invocations = [
        ("不存在的虚机名", ("start", missing_name)),
        ("空字符串虚机名", ("start", "")),
        ("缺失虚机名参数", ("start",)),
    ]
    rec.data(
        "无效 start 参数测试数据",
        source_uri=env.source_uri,
        existing_vm=existing,
        missing_vm=missing_name,
        cases=[desc for desc, _ in invalid_invocations],
    )

    rec.step("先创建一台正常虚机作为背景环境", name=existing)
    vm_manager.create(existing)

    for desc, args in invalid_invocations:
        rec.step(f"执行非法启动命令（{desc}）", args=list(args))
        result = cli(env, "-c", env.source_uri, *args)
        failure(result, f"启动命令参数校验 ({desc})")
        text = output_text(result).strip()
        rec.check(
            bool(text),
            what=f"{desc}启动失败时输出了非空错误诊断",
            expected="stdout / stderr / virtrust_log 合计非空",
            actual=text or "<空输出>",
        )
