"""用例 19（优先级 L2）：校验 undefine 的 --nvram 与 --keep-nvram 选项对 UEFI NVRAM 文件的处理行为。"""

import pytest

from common.vm_helpers import nvram_path
from .case_helpers import CaseRecorder, cli, start_and_stop, success, vm_name


@pytest.mark.l2
@pytest.mark.single_node
def test_case_19(env, vm_manager):
    """通过 dumpxml 获取实际生成的 NVRAM 路径，验证 --nvram 会将其删除，--keep-nvram 则保留至清理阶段。"""
    rec = CaseRecorder("用例 19")
    name = vm_name(env, "a")
    rec.data("UEFI NVRAM 测试参数", source_uri=env.source_uri, vm_name=name, uefi=True)

    rec.step("第一轮：创建 UEFI 可信虚机并启停一次以生成 NVRAM 文件", name=name)
    vm_manager.create(name, uefi=True)
    start_and_stop(env, name)
    path = nvram_path(env, name)
    rec.data("第一轮解析到的 NVRAM 文件路径", nvram_path=path)
    rec.check(
        path is not None and path.is_file(),
        what=f"虚机 {name!r} 已生成有效的 UEFI NVRAM 文件",
        expected="NVRAM 路径非空且文件存在",
        actual=f"path={path!r}, exists={path.is_file() if path else False}",
    )

    rec.step("执行 undefine --nvram，验证 NVRAM 文件随虚机一同删除", nvram_path=path)
    success(cli(env, "-c", env.source_uri, "undefine", "--nvram", name), f"执行 undefine --nvram {name!r}")
    rec.check(
        not path.exists(),
        what="执行 --nvram 后 UEFI NVRAM 文件已被删除",
        expected=f"文件 {path} 不存在",
        actual=f"exists={path.exists()}",
    )
    vm_manager.records[-1].nvram = path

    rec.step("第二轮：重新创建 UEFI 可信虚机并启停一次以生成新的 NVRAM 文件", name=name)
    vm_manager.create(name, uefi=True)
    start_and_stop(env, name)
    kept = nvram_path(env, name)
    rec.data("第二轮解析到的 NVRAM 文件路径", nvram_path=kept)
    rec.check(
        kept is not None and kept.is_file(),
        what=f"重建虚机 {name!r} 后已生成新的 UEFI NVRAM 文件",
        expected="NVRAM 路径非空且文件存在",
        actual=f"path={kept!r}, exists={kept.is_file() if kept else False}",
    )

    rec.step("执行 undefine --keep-nvram，验证 NVRAM 文件被保留并登记至清理阶段", nvram_path=kept)
    success(cli(env, "-c", env.source_uri, "undefine", "--keep-nvram", name), f"执行 undefine --keep-nvram {name!r}")
    rec.check(
        kept.is_file(),
        what="执行 --keep-nvram 后 UEFI NVRAM 文件仍保留在磁盘上",
        expected=f"文件 {kept} 存在",
        actual=f"exists={kept.is_file()}",
    )
    vm_manager.records[-1].nvram = kept
