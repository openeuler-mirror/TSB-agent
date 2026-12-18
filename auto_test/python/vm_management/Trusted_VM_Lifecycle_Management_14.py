"""用例 14（优先级 L2）：传入无效 UUID 执行 --only-tsb 取消定义，校验既有虚机不受影响。"""

import pytest

from .case_helpers import CaseRecorder, assert_state, cli, failure, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_14(env, vm_manager):
    """验证删除不存在的 TSB UUID 会失败，且原有处于关机状态的虚机保持完好。"""
    rec = CaseRecorder("用例 14")
    name = vm_name(env, "a")
    invalid_uuid = "00000000-0000-0000-0000-000000000036"
    rec.data("测试数据", source_uri=env.source_uri, existing_vm=name, invalid_uuid=invalid_uuid)

    rec.step("创建基线可信虚机（关机状态）", name=name)
    vm_manager.create(name)

    rec.step("使用不存在的 UUID 执行 undefine --keep-nvram --only-tsb，验证请求失败", invalid_uuid=invalid_uuid)
    failure(
        cli(env, "-c", env.source_uri, "undefine", "--keep-nvram", "--only-tsb", invalid_uuid),
        f"使用无效 UUID ({invalid_uuid}) 执行 --only-tsb 取消定义",
    )

    rec.step("检查原有可信虚机状态未受影响，仍为 shut off", name=name)
    assert_state(env, name, "shut off")
