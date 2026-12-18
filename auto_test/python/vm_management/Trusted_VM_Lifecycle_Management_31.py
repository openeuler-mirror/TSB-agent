"""用例 31（优先级 L2）：校验停止不存在的虚机时不会影响现有运行中的虚机。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    assert_state,
    cli,
    failure,
    success,
    unassigned_name,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.single_node
def test_case_31(env, vm_manager):
    """验证对不存在的虚机执行 destroy 会返回失败，且原有运行中的虚机保持运行状态。"""
    rec = CaseRecorder("用例 31")
    name = vm_name(env, "a")
    missing = unassigned_name(env, "nonexistent-b")
    rec.data("测试数据", source_uri=env.source_uri, running_vm=name, nonexistent_vm=missing)

    rec.step("创建并启动目标虚机", name=name)
    vm_manager.create(name)
    success(cli(env, "-c", env.source_uri, "start", name), f"启动虚机 {name!r}")

    rec.step("尝试强制停止不存在的虚机，验证请求被拒绝", nonexistent_vm=missing)
    failure(cli(env, "-c", env.source_uri, "destroy", missing), f"停止不存在的虚机 {missing!r}")

    rec.step("确认原有虚机未受影响，仍处于 running 状态", name=name)
    assert_state(env, name, "running")
