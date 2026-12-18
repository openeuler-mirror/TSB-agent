"""用例 38（优先级 L2）：原生取消定义并重建同名虚机以制造 UUID 冲突，校验启动拦截与双向不一致告警。"""

import pytest

from common.vm_helpers import output_text
from .case_helpers import (
    CaseRecorder,
    cli,
    failure,
    get_uuid,
    native_undefine,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.single_node
def test_case_38(env, vm_manager):
    """验证 libvirt 新定义与旧 TSB VRoot 的 UUID 不一致时启动被拒绝，列表同时报告双向状态不一致，并在清理时移除原生定义与旧 VRoot。"""
    rec = CaseRecorder("用例 38")
    name = vm_name(env, "a")
    rec.data("UUID 冲突测试参数", source_uri=env.source_uri, vm_name=name, uefi=True)

    rec.step("创建初始 UEFI 可信虚机并记录其原始 UUID", name=name)
    vm_manager.create(name, uefi=True)
    old_uuid = get_uuid(vm_manager, name)
    rec.data("初始可信虚机 UUID", vm_name=name, old_uuid=old_uuid)

    rec.step("原生取消定义后以相同名称重建原生 libvirt 虚机，制造新旧 UUID 冲突", name=name)
    success(native_undefine(env, name, nvram=True), f"原生 virsh undefine --nvram {name!r}")
    rebuilt = vm_manager.native_create(name)
    rec.data("原生重建后的虚机 UUID", vm_name=name, old_uuid=old_uuid, rebuilt_uuid=rebuilt.vm_uuid)
    rec.check(
        bool(rebuilt.vm_uuid) and rebuilt.vm_uuid != old_uuid,
        what="原生重建后的虚机生成了与旧 TSB VRoot 不同的新 UUID",
        expected=f"非空且不等于 {old_uuid!r}",
        actual=repr(rebuilt.vm_uuid),
    )

    rec.step("尝试通过 virtrust-sh 启动冲突虚机，验证启动被拒绝", name=name)
    failure(cli(env, "-c", env.source_uri, "start", name), f"启动 UUID 冲突的虚机 {name!r}")

    rec.step("查询 list -a，验证同时输出 [true, false] 与 [false, true] 双向状态不一致告警")
    listing = cli(env, "-c", env.source_uri, "list", "-a")
    listing_text = output_text(listing)
    rec.check(
        "[tsb, libvirt]=[true, false]" in listing_text,
        what="list -a 报告旧 TSB VRoot 缺少对应 libvirt 定义",
        expected="包含 '[tsb, libvirt]=[true, false]'",
        actual=listing_text,
        detail=listing_text,
    )
    rec.check(
        "[tsb, libvirt]=[false, true]" in listing_text,
        what="list -a 报告新 libvirt 定义缺少对应 TSB VRoot",
        expected="包含 '[tsb, libvirt]=[false, true]'",
        actual=listing_text,
        detail=listing_text,
    )
    vm_manager.track_uuid(old_uuid)
