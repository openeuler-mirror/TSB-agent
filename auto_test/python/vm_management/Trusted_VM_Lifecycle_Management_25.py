"""用例 25（优先级 L2）：通过原生 virsh destroy 制造状态不一致，再以 UUID 执行 destroy --only-tsb 修复。"""

import pytest

from common.vm_helpers import output_text
from .case_helpers import (
    CaseRecorder,
    assert_state,
    cli,
    get_uuid,
    native_virsh,
    success,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.single_node
def test_case_25(env, vm_manager):
    """验证原生强制停止导致 libvirt 与 TSB 状态不一致后，可通过 destroy --only-tsb 恢复为关机状态。"""
    rec = CaseRecorder("用例 25")
    name = vm_name(env, "a")
    rec.data("测试虚机参数", source_uri=env.source_uri, vm_name=name)

    rec.step("创建并启动可信虚机", name=name)
    vm_manager.create(name)
    success(cli(env, "-c", env.source_uri, "start", name), f"启动虚机 {name!r}")

    rec.step("通过原生 virsh destroy 停止虚机，制造 libvirt 关机但 TSB 仍为运行的状态不一致", name=name)
    success(native_virsh(env, ["destroy", name], check=False), f"原生 virsh destroy {name!r}")
    virsh_list = native_virsh(env, ["list", "--all"])
    rec.check(
        "shut off" in virsh_list.stdout,
        what="原生 virsh list --all 显示虚机已关机",
        expected="输出包含 'shut off'",
        actual=virsh_list.stdout,
    )

    rec.step("执行 virtrust-sh list -a，验证检测到 TSB 与 libvirt 状态不一致")
    mismatch = cli(env, "-c", env.source_uri, "list", "-a")
    mismatch_text = output_text(mismatch)
    rec.check(
        "its state in the TSB is" in mismatch_text,
        what="list -a 输出 TSB 运行状态不一致提示",
        expected="包含 'its state in the TSB is'",
        actual=mismatch_text,
        detail=mismatch_text,
    )

    rec.step("获取虚机 UUID 并执行 destroy --only-tsb，验证状态恢复为 shut off")
    vm_uuid = get_uuid(vm_manager, name)
    rec.data("用于 --only-tsb 修复的虚机 UUID", vm_name=name, vm_uuid=vm_uuid)
    success(
        cli(env, "-c", env.source_uri, "destroy", "--only-tsb", vm_uuid),
        f"仅停止 TSB 侧状态 (destroy --only-tsb {vm_uuid})",
    )
    assert_state(env, name, "shut off")
