"""用例 24（优先级 L2）：校验原生取消定义残留的孤立 VRoot 仍占用 TSB 的 32 台容量配额。"""

import pytest

from common.vm_helpers import output_text
from .case_helpers import (
    CaseRecorder,
    cli,
    create_attempt,
    failure,
    get_uuid,
    native_undefine,
    require_clean_node,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.single_node
def test_case_24(env, vm_manager):
    """验证 32 台虚机之一被原生取消定义后，残留 VRoot 仍计入 MAX_DOMAIN_COUNT 并阻止新建第 33 台虚机，清理时移除 31 台虚机及孤立 VRoot。"""
    rec = CaseRecorder("用例 24")
    names = [vm_name(env, f"orphan-cap-{index:02d}") for index in range(32)]
    overflow_name = vm_name(env, "orphan-cap-33")
    rec.data(
        "孤立 VRoot 容量占用测试数据",
        source_uri=env.source_uri,
        capacity_limit=32,
        first_vm=names[0],
        orphan_target_vm=names[-1],
        overflow_vm=overflow_name,
    )

    rec.step("检查源端环境干净无残留虚机或孤立 VRoot")
    require_clean_node(env, vm_manager)

    rec.step("依次创建 32 台可信虚机以占满 TSB 容量配额", count=len(names))
    for index, name in enumerate(names, start=1):
        rec.info(f"创建容量测试虚机 {index}/32", name=name)
        vm_manager.create(name)

    orphan_name = names[-1]
    rec.step("对第 32 台虚机执行原生 virsh undefine，保留孤立 TSB VRoot", orphan_name=orphan_name)
    orphan_uuid = get_uuid(vm_manager, orphan_name)
    rec.data("目标孤立 VRoot 信息", orphan_name=orphan_name, orphan_uuid=orphan_uuid)
    success(native_undefine(env, orphan_name), f"原生 virsh undefine {orphan_name!r}")

    rec.step("尝试新建第 33 台虚机，验证孤立 VRoot 仍占用配额导致创建被拒", overflow_vm=overflow_name)
    failed = create_attempt(env, vm_manager, overflow_name, label="orphan-cap-33")
    failure(failed, f"存在 31 台虚机 + 1 个孤立 VRoot 时创建 {overflow_name!r}")

    rec.step("查询 list -a，核对存在 [tsb, libvirt]=[true, false] 告警且指向该孤立 VRoot")
    listing = cli(env, "-c", env.source_uri, "list", "-a")
    listing_text = output_text(listing)
    rec.check(
        "[tsb, libvirt]=[true, false]" in listing_text,
        what="list -a 输出孤立 VRoot 状态不一致标记",
        expected="包含 '[tsb, libvirt]=[true, false]'",
        actual=listing_text,
        detail=listing_text,
    )
    rec.check(
        orphan_uuid in listing_text or "orphan-cap-31" in listing_text,
        what="list -a 不一致告警中包含孤立 VRoot 的 UUID 或名称",
        expected=f"包含 {orphan_uuid!r} 或 'orphan-cap-31'",
        actual=listing_text,
        detail=listing_text,
    )
    vm_manager.track_uuid(orphan_uuid)
