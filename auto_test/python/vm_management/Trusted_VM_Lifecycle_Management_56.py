"""用例 56（优先级 L2）：满配 32 台关机虚机的批量顺序迁移（需干净源端环境并配置目的端磁盘同步）。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import (
    CaseRecorder,
    list_domains,
    migration_success,
    prepare_stopped,
    require_clean_node,
    require_remote_name_available,
    vm_name,
)


@pytest.mark.l2
@pytest.mark.dual_node
def test_case_56(env, vm_manager):
    """验证 32 台可信虚机依次迁移后源端全部清空，且均在目的端保持关机状态。"""
    rec = CaseRecorder("用例 56")
    names = [vm_name(env, f"batch-{index:02d}") for index in range(32)]
    sync_disk = env.sync_disk_to_dest or bool(env.shared_dir) or bool(env.disk_sync_cmd)
    rec.data(
        "32 台批量顺序迁移测试数据",
        count=len(names),
        first_vm=names[0],
        last_vm=names[-1],
        source_uri=env.source_uri,
        dest_uri=env.resolved_dest_uri(),
        sync_disk=sync_disk,
    )

    rec.step("检查源端环境干净且目的端无同名虚机冲突")
    require_clean_node(env, vm_manager)
    for name in names:
        require_remote_name_available(vm_manager, name)

    rec.step("在源端依次创建并准备 32 台关机状态的 UEFI 可信虚机", count=len(names))
    records = []
    for index, name in enumerate(names, start=1):
        rec.info(f"准备源端虚机 {index}/32", name=name)
        records.append(prepare_stopped(vm_manager, name))

    rec.step("将 32 台可信虚机逐台顺序迁移至目的端", count=len(names), sync_disk=sync_disk)
    for index, (name, record) in enumerate(zip(names, records), start=1):
        rec.info(f"执行批量迁移 {index}/32", name=name, uuid=record.vm_uuid)
        migration_success(vm_manager, record, name, sync_disk=sync_disk)

    rec.step("核对源端列表已全部清空，且目的端 32 台虚机均处于 shut off 状态")
    source = list_domains(env)
    source_table = parse_domain_table(source.stdout)
    rec.check(
        not source_table,
        what="32 台虚机全部迁移后源端可信列表为空",
        expected="空列表 {}",
        actual=repr(source_table),
        detail=output_text(source),
    )
    destination = vm_manager.remote.run_cli(["-c", env.dest_local_uri, "list", "-a"])
    rec.command(f"[远端] virtrust-sh -c {env.dest_local_uri} list -a", returncode=destination.returncode)
    states = parse_domain_table(destination.stdout + destination.stderr)
    rec.data("目的端迁移后虚机统计", total=len(states), unique_states=sorted(set(states.values())))
    rec.check(
        set(names).issubset(states),
        what="32 台迁移虚机全部出现在目的端可信列表中",
        expected="32 台虚机名称全部存在",
        actual=f"缺失={sorted(set(names) - set(states))}",
        detail=output_text(destination),
    )
    non_shutoff = {name: states.get(name) for name in names if states.get(name) != "shut off"}
    rec.check(
        not non_shutoff,
        what="目的端 32 台已迁移虚机均处于 shut off 状态",
        expected="全部为 'shut off'",
        actual="全部为 'shut off'" if not non_shutoff else f"异常状态={non_shutoff}",
        detail=output_text(destination),
    )
