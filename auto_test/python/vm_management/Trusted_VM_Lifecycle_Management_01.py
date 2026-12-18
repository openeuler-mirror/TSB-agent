"""用例 01（优先级 L0）：校验边界长度及含中文、特殊字符名称的可信虚机创建（当前实现接受 --allow-store-measurements，但强制关闭度量基线采集）。"""

import pytest

from common.vm_helpers import output_text, parse_domain_table
from .case_helpers import CaseRecorder, cli, create_and_register, format_preview


@pytest.mark.l0
@pytest.mark.single_node
def test_case_01(env, vm_manager):
    """验证单字符、200 字节上限及含中文和特殊字符的名称均可正常创建，且创建后均处于关机状态。"""
    rec = CaseRecorder("用例 01")
    names = ["a", "x" * 200, "测试虚机_@#01"]
    rec.data(
        "边界测试虚机名称与创建参数",
        source_uri=env.source_uri,
        allow_store_measurements=True,
        names=[f"{format_preview(name, max_len=32)} ({len(name.encode('utf-8'))} 字节)" for name in names],
    )

    rec.step("校验中文及特殊字符测试名称的 UTF-8 字节长度满足 200 字节上限")
    utf8_len = len(names[2].encode("utf-8"))
    rec.check(
        utf8_len <= 200,
        what="中文及特殊字符虚机名称的 UTF-8 字节长度",
        expected="<= 200 字节",
        actual=f"{utf8_len} 字节 ({names[2]!r})",
    )

    for index, name in enumerate(names, start=1):
        label = format_preview(name, max_len=32)
        rec.step(
            f"创建第 {index}/{len(names)} 台可信虚机（传入 --allow-store-measurements）",
            name=name,
            utf8_bytes=len(name.encode("utf-8")),
            allow_store_measurements=True,
        )
        record = create_and_register(vm_manager, env, name, allow_store_measurements=True)
        create_output = output_text(record.create_result)
        # 当前 domain.cpp 接受 --allow-store-measurements 参数，但内部固定将 allowStoreMeasurements 设为 false。
        rec.check(
            "Command execution succeed" in create_output or "|DomainCreate|END|returnS|" in create_output,
            what=f"虚机 {label} 创建输出包含成功标记",
            expected="输出包含 'Command execution succeed' 或 '|DomainCreate|END|returnS|'",
            actual=create_output,
            detail=create_output,
        )

    rec.step("查询源端全部可信虚机列表，验证 3 台虚机均存在且处于关机状态", source_uri=env.source_uri)
    text = output_text(cli(env, "-c", env.source_uri, "list", "-a"))
    table = parse_domain_table(text)
    rec.data(
        "查询到的源端可信虚机状态表",
        domain_table={format_preview(k, max_len=32, quote_str=False): v for k, v in table.items()},
    )
    for name in names:
        label = format_preview(name, max_len=32)
        rec.check(
            table.get(name) == "shut off",
            what=f"虚机 {label} 在 list -a 中的状态",
            expected="'shut off'",
            actual=repr(table.get(name)),
            detail=text,
        )
