"""用例 23（优先级 L2）：原生 virsh 取消定义后重建同名可信虚机，校验旧 VRoot 阻止同名重建。"""

import pytest

from common.vm_helpers import domain_uuid, nvram_path
from .case_helpers import (
    CaseRecorder,
    create_attempt,
    failure,
    get_uuid,
    native_undefine,
    start_and_stop,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.single_node
def test_case_23(env, vm_manager):
    """验证原生取消定义后，同名重建失败并回滚。"""
    rec = CaseRecorder("用例 23")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name, uefi=True)

    rec.step("使用 --allow-store-measurements 创建初始 UEFI 可信虚机、启停一次并记录旧 UUID 与 NVRAM 路径", name=name)
    old = vm_manager.create(name, uefi=True, allow_store_measurements=True)
    start_and_stop(env, name)
    old_uuid = get_uuid(vm_manager, name)
    old_nvram = nvram_path(env, name)
    rec.data("初始虚机信息", vm_name=name, old_uuid=old_uuid, old_nvram=old_nvram)

    rec.step("执行原生 virsh undefine --nvram 移除旧 libvirt 定义及 NVRAM 文件", name=name)
    success(native_undefine(env, name, nvram=True), f"原生 virsh undefine --nvram {name!r}")
    if old_nvram:
        rec.check(
            not old_nvram.exists(),
            what="原生 undefine --nvram 已删除旧 NVRAM 文件",
            expected=f"文件 {old_nvram} 不存在",
            actual=f"exists={old_nvram.exists()}",
        )
        old.nvram = old_nvram

    rec.step("保留旧 VRoot，验证同名创建失败并回滚新定义", name=name)
    result = create_attempt(env, vm_manager, name, label="duplicate-vroot")
    failure(result, f"旧 VRoot 占用名称时重新创建虚机 {name!r}")
    current_uuid = domain_uuid(env, name)
    rec.check(
        not current_uuid,
        what="同名创建失败后 libvirt 中没有残留定义",
        expected="无虚机 UUID",
        actual=repr(current_uuid),
    )
