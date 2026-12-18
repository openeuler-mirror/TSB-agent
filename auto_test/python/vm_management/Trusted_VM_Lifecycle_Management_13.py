"""用例 13（优先级 L1）：执行 --only-tsb 取消定义以仅移除 TSB VRoot 并保留 libvirt 定义。"""

import pytest

from .case_helpers import (
    CaseRecorder,
    absent,
    cli,
    create_attempt,
    failure,
    get_uuid,
    success,
    vm_name,
)


@pytest.mark.l1
@pytest.mark.single_node
def test_case_13(env, vm_manager):
    """验证仅删除 TSB VRoot 后，残留的 libvirt 定义会阻止重新创建同名可信虚机。"""
    rec = CaseRecorder("用例 13")
    name = vm_name(env, "a", exact=True)
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name)

    rec.step("创建可信虚机并获取其 UUID", name=name)
    record = vm_manager.create(name)
    success(record.create_result, f"创建可信虚机 {name!r}")
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("已获取源端虚机 UUID", vm_name=name, vm_uuid=vm_uuid)

    rec.step("执行 undefine --keep-nvram --only-tsb，仅删除 TSB VRoot 并保留 libvirt 定义", vm_uuid=vm_uuid)
    success(
        cli(env, "-c", env.source_uri, "undefine", "--keep-nvram", "--only-tsb", vm_uuid),
        f"仅删除 TSB VRoot ({vm_uuid})",
    )

    rec.step("执行 virtrust-sh list -a，确认删除后可信列表中不存在该虚机", name=name)
    absent(env, name)

    rec.step("尝试重新创建同名可信虚机，验证因残留 libvirt 定义而被拒绝", name=name)
    result = create_attempt(env, vm_manager, name, label="duplicate-name")
    failure(result, f"残留 libvirt 定义时同名重建虚机 {name!r}")

    rec.step("重建失败后再次查询可信虚机列表，确认该虚机仍不存在", name=name)
    absent(env, name)
