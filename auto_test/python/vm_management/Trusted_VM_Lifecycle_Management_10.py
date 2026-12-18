"""用例 10（优先级 L2）：对比虚机启动前后 list 与 list -a 的展示差异。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import CaseRecorder, assert_state, cli, success, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_10(env, vm_manager):
    """验证 list 仅列出运行中的虚机，而 list -a 同时列出关机与运行中的虚机。"""
    rec = CaseRecorder("用例 10")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name)

    rec.step("创建可信虚机（初始为关机状态）", name=name)
    vm_manager.create(name)

    rec.step("启动前执行不带 -a 的 list，验证关机虚机不显示")
    active = cli(env, "-c", env.source_uri, "list")
    success(active, "启动前执行 list")
    active_table = parse_domain_table(active.stdout)
    rec.check(
        name not in active_table,
        what=f"关机虚机 {name!r} 不出现在默认 list 结果中",
        expected=f"{name!r} 不在活动列表中",
        actual=f"活动列表={list(active_table)}",
        detail=output_text(active),
    )

    rec.step("启动前执行 list -a，验证关机虚机显示为 shut off")
    all_domains = cli(env, "-c", env.source_uri, "list", "-a")
    success(all_domains, "启动前执行 list -a")
    all_table = parse_domain_table(all_domains.stdout)
    rec.check(
        all_table.get(name) == "shut off",
        what=f"启动前虚机 {name!r} 在 list -a 中的状态",
        expected="'shut off'",
        actual=repr(all_table.get(name)),
        detail=output_text(all_domains),
    )

    rec.step("启动虚机并确认其进入运行状态", name=name)
    success(cli(env, "-c", env.source_uri, "start", name), f"启动虚机 {name!r}")
    assert_state(env, name, "running")

    rec.step("启动后分别执行 list 与 list -a，验证虚机均出现且状态为 running")
    active_after = cli(env, "-c", env.source_uri, "list")
    success(active_after, "启动后执行 list")
    active_after_table = parse_domain_table(active_after.stdout)
    rec.check(
        name in active_after_table,
        what=f"运行中虚机 {name!r} 出现在默认 list 结果中",
        expected=f"{name!r} 在活动列表中",
        actual=f"活动列表={list(active_after_table)}",
        detail=output_text(active_after),
    )
    all_after = cli(env, "-c", env.source_uri, "list", "-a")
    success(all_after, "启动后执行 list -a")
    all_after_table = parse_domain_table(all_after.stdout)
    rec.check(
        all_after_table.get(name) == "running",
        what=f"启动后虚机 {name!r} 在 list -a 中的状态",
        expected="'running'",
        actual=repr(all_after_table.get(name)),
        detail=output_text(all_after),
    )
