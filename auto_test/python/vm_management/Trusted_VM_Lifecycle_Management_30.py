"""用例 30（优先级 L1）：校验虚机正常启停循环，以及执行 destroy --only-tsb 后的状态不一致表现。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import (
    CaseRecorder,
    assert_state,
    cli,
    get_uuid,
    start_and_stop,
    success,
    vm_name,
)


@pytest.mark.l1
@pytest.mark.single_node
def test_case_30(env, vm_manager):
    """验证正常启停后状态保持一致；仅停止 TSB 侧状态后，仍在 libvirt 运行的虚机将从可信列表中隐藏并提示状态不一致。"""
    rec = CaseRecorder("用例 30")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name)

    rec.step("创建可信虚机并获取 UUID", name=name)
    vm_manager.create(name)
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("源端虚机 UUID", vm_name=name, vm_uuid=vm_uuid)

    rec.step("执行第一轮正常启动与停止，验证状态恢复为 shut off", name=name)
    start_and_stop(env, name)
    assert_state(env, name, "shut off")

    rec.step("再次启动虚机并仅停止 TSB 侧运行状态 (destroy --only-tsb)", name=name, vm_uuid=vm_uuid)
    success(cli(env, "-c", env.source_uri, "start", name), f"第二次启动虚机 {name!r}")
    success(
        cli(env, "-c", env.source_uri, "destroy", "--only-tsb", vm_uuid),
        f"仅停止 TSB 侧状态 ({vm_uuid})",
    )

    rec.step("查询 list -a，验证仍在 libvirt 运行的虚机不出现在可信列表中且日志提示状态不一致")
    result = cli(env, "-c", env.source_uri, "list", "-a")
    success(result, "destroy --only-tsb 后查询 list -a")
    table = parse_domain_table(result.stdout)
    text = output_text(result)
    rec.check(
        name not in table,
        what=f"仅停止 TSB 侧状态后虚机 {name!r} 已从可信列表中隐藏",
        expected=f"{name!r} 不在可信列表中",
        actual=f"可信列表={list(table)}",
        detail=text,
    )
    rec.check(
        "its state in the TSB is" in text,
        what="list -a 输出包含 TSB 状态不一致诊断",
        expected="包含 'its state in the TSB is'",
        actual=text,
        detail=text,
    )
