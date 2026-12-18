"""用例 18（优先级 L2）：校验运行中虚机禁止取消定义，停止后可正常取消定义。"""

import pytest

from .case_helpers import CaseRecorder, absent, cli, failure, success, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_18(env, vm_manager):
    """验证对运行中的虚机执行 undefine 会被拒绝，执行 destroy 停止后即可成功取消定义。"""
    rec = CaseRecorder("用例 18")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name)

    rec.step("创建并启动可信虚机", name=name)
    vm_manager.create(name)
    success(cli(env, "-c", env.source_uri, "start", name), f"启动虚机 {name!r}")

    rec.step("对运行中的虚机执行 undefine，验证请求被拒绝", name=name)
    failure(cli(env, "-c", env.source_uri, "undefine", name), f"取消定义运行中的虚机 {name!r}")

    rec.step("强制停止虚机后执行 undefine --nvram，验证成功移除", name=name)
    success(cli(env, "-c", env.source_uri, "destroy", name), f"强制停止虚机 {name!r}")
    success(cli(env, "-c", env.source_uri, "undefine", "--nvram", name), f"取消定义已停止的虚机 {name!r}")
    absent(env, name)
