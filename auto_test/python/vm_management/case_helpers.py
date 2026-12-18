"""Shared VM lifecycle, command execution, logging, and assertion helpers."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import time
from typing import Sequence
import uuid

import pytest

from common.case_logger import (
    CaseRecorder,
    active_recorder,
    format_preview,
    get_recorder,
    reset_active_recorder,
)
from common.command_runner import run_as_user
from common.vm_config import VMTestConfig
from common.vm_helpers import (
    RemoteHost,
    VMManager,
    VMRecord,
    create_disk,
    domain_uuid,
    ensure_remote_disk,
    output_text,
    parse_domain_table,
    virsh,
    virtrust_cli,
    virtrustd_cli,
    vm_create_args,
)


VALID_UUID = "12345678-1234-1234-1234-123456789abc"
VALID_ATTEMPT = "0123456789abcdef0123456789abcdef"


def _format_argv(argv: Sequence[str]) -> str:
    return " ".join(shlex.quote(str(part)) for part in argv)


def cli(config: VMTestConfig, *args: str, timeout: float | None = None, user: str | None = None):
    rec = get_recorder()
    # 无 KVM 时，首次启动需要构建并用 TCG 引导 libguestfs 辅助虚机。
    if timeout is None:
        timeout = 120 if len(args) >= 2 and args[-2] == "start" else 30
    command = f"virtrust-sh {_format_argv(args)}"
    if "start" in args or "migrate" in args:
        rec.info(f"开始执行 {command}", timeout_s=timeout)
    started = time.monotonic()
    try:
        result = virtrust_cli(config, list(args), timeout=timeout, user=user)
    except subprocess.TimeoutExpired:
        rec.info(f"命令超时 {command}", elapsed_s=round(time.monotonic() - started, 3))
        raise
    extra = {"user": user} if user else {}
    rec.command(command, returncode=result.returncode, elapsed_s=round(time.monotonic() - started, 3), **extra)
    return result


def daemon_cli(
    config: VMTestConfig,
    args: Sequence[str],
    *,
    timeout: float = 15,
    log_dir: str | Path | None = None,
):
    rec = get_recorder()
    result = virtrustd_cli(config, list(args), timeout=timeout, log_dir=log_dir)
    extra = {"log_dir": log_dir} if log_dir is not None else {}
    rec.command(f"libvirtrustd {_format_argv(args)}", returncode=result.returncode, **extra)
    return result


def native_virsh(
    config: VMTestConfig,
    args: Sequence[str],
    *,
    timeout: float = 60,
    uri: str | None = None,
    check: bool = True,
):
    rec = get_recorder()
    result = virsh(config, list(args), timeout=timeout, uri=uri, check=check)
    selected_uri = uri or config.source_uri
    rec.command(f"virsh -c {selected_uri} {_format_argv(args)}", returncode=result.returncode)
    return result


def success(result, label: str, *, expected: str = "命令返回码为 0") -> None:
    get_recorder().check(
        result.returncode == 0,
        what=f"{label} 执行成功",
        expected=expected,
        actual=f"returncode={result.returncode}",
        detail=output_text(result),
    )


def failure(result, label: str, *, expected: str = "命令返回非 0 退出码") -> None:
    get_recorder().check(
        result.returncode != 0,
        what=f"{label} 按预期失败",
        expected=expected,
        actual=f"returncode={result.returncode}",
        detail=output_text(result),
    )


def contains(result, phrase: str, label: str) -> None:
    text = output_text(result)
    get_recorder().check(
        phrase in text,
        what=f"{label} 输出包含关键字 {phrase!r}",
        expected=f"输出包含 {phrase!r}",
        actual=format_preview(text, max_len=180),
        detail=text,
    )


def vm_name(config: VMTestConfig, name: str, *, exact: bool = False) -> str:
    return config.vm_name(name, exact=exact)


def unassigned_name(config: VMTestConfig, base: str) -> str:
    return config.vm_name(f"{base}-{uuid.uuid4().hex[:12]}")


def list_domains(config: VMTestConfig, *, uri: str | None = None, all_domains: bool = True):
    args = ["-c", uri or config.source_uri, "list"]
    if all_domains:
        args.append("-a")
    return cli(config, *args)


def assert_state(
    config: VMTestConfig,
    name: str,
    state: str,
    *,
    uri: str | None = None,
    remote: RemoteHost | None = None,
) -> None:
    rec = get_recorder()
    side = "目的端" if remote else "源端"
    selected_uri = uri or (config.dest_local_uri if remote else config.source_uri)
    if remote:
        result = remote.run_cli(["-c", selected_uri, "list", "-a"])
        rec.command(
            f"[远端] virtrust-sh -c {selected_uri} list -a",
            returncode=result.returncode,
        )
    else:
        result = list_domains(config, uri=selected_uri)
    success(result, f"{side}查询可信虚机列表 (list -a)")
    table = parse_domain_table(result.stdout + result.stderr)
    rec.check(
        table.get(name) == state,
        what=f"{side}虚机 {name!r} 的可信列表状态",
        expected=repr(state),
        actual=repr(table.get(name)),
        detail=f"domain_table={table!r}\n{output_text(result)}",
    )


def absent(
    config: VMTestConfig,
    name: str,
    *,
    uri: str | None = None,
    remote: RemoteHost | None = None,
) -> None:
    rec = get_recorder()
    side = "目的端" if remote else "源端"
    selected_uri = uri or (config.dest_local_uri if remote else config.source_uri)
    if remote:
        result = remote.run_cli(["-c", selected_uri, "list", "-a"])
        rec.command(
            f"[远端] virtrust-sh -c {selected_uri} list -a",
            returncode=result.returncode,
        )
    else:
        result = list_domains(config, uri=selected_uri)
    success(result, f"{side}查询可信虚机列表 (list -a)")
    table = parse_domain_table(result.stdout + result.stderr)
    rec.check(
        name not in table,
        what=f"{side}可信列表中不存在虚机 {name!r}",
        expected=f"{name!r} 不在可信列表中",
        actual=f"列表中存在={name in table}, 列表={list(table)}",
        detail=f"domain_table={table!r}\n{output_text(result)}",
    )


def only_tsb(config: VMTestConfig, vm_uuid: str, *, uri: str | None = None) -> None:
    result = cli(config, "-c", uri or config.source_uri, "undefine", "--nvram", "--only-tsb", vm_uuid)
    success(result, f"仅清理 TSB 资源 (undefine --nvram --only-tsb {vm_uuid})")


def create_and_register(
    manager: VMManager,
    config: VMTestConfig,
    name: str,
    *,
    allow_store_measurements: bool = False,
    uefi: bool = False,
    shared: bool = False,
):
    rec = get_recorder()
    rec.info(
        "创建可信虚机并纳入清理追踪",
        name=name,
        uefi=uefi,
        shared=shared,
        allow_store_measurements=allow_store_measurements,
    )
    record = manager.create(
        name,
        allow_store_measurements=allow_store_measurements,
        uefi=uefi,
        shared=shared,
    )
    rec.data(
        "已创建可信虚机记录",
        name=record.name,
        uuid=record.vm_uuid,
        disk=record.disk,
    )
    return record


def start_and_stop(config: VMTestConfig, name: str, *, uri: str | None = None):
    selected = uri or config.source_uri
    success(cli(config, "-c", selected, "start", name), f"启动虚机 {name!r}")
    success(cli(config, "-c", selected, "destroy", name), f"强制停止虚机 {name!r}")


def prepare_stopped(
    manager: VMManager,
    name: str,
    *,
    allow_store_measurements: bool = False,
    shared: bool = False,
):
    """创建带 UEFI 配置的可信虚机并完成一次启停，使其处于可迁移的关机状态。"""
    record = create_and_register(
        manager,
        manager.config,
        name,
        allow_store_measurements=allow_store_measurements,
        uefi=True,
        shared=shared,
    )
    start_and_stop(manager.config, name)
    return record


def require_remote_name_available(manager: VMManager, name: str) -> None:
    """确认目的端尚未存在同名虚机定义，避免环境污染导致误判。"""
    rec = get_recorder()
    result = manager.remote.run_virsh(manager.config.dest_local_uri, ["domuuid", name], check=False)
    rec.command(
        f"[远端] virsh -c {manager.config.dest_local_uri} domuuid {shlex.quote(name)}",
        returncode=result.returncode,
    )
    if result.returncode == 0:
        pytest.skip(f"Destination already defines {name!r}; set VIRTRUST_VM_PREFIX or clean it first")


def migration(config: VMTestConfig, name: str, dest_uri: str, *, debug: bool = False):
    args = ["-c", config.source_uri]
    if debug:
        args.append("-d")
    args.extend(["migrate", name, dest_uri])
    return cli(config, *args, timeout=180)


def migration_success(
    manager: VMManager,
    record: VMRecord,
    name: str,
    *,
    sync_disk: bool = True,
    debug: bool = False,
):
    """按需同步磁盘并执行双节点离线迁移，断言迁移成功并登记目的端清理记录。"""
    rec = get_recorder()
    config = manager.config
    require_remote_name_available(manager, name)
    vm_uuid = record.vm_uuid or get_uuid(manager, name)
    disk_is_shared = bool(config.shared_dir and record.disk and config.shared_dir in record.disk.parents)
    destination_record = manager.register_remote(
        name,
        vm_uuid,
        disk=record.disk,
        disk_owned=(sync_disk or disk_is_shared),
    )
    rec.data(
        "离线迁移参数",
        name=name,
        uuid=vm_uuid,
        source_uri=config.source_uri,
        dest_uri=config.resolved_dest_uri(),
        disk=record.disk,
        sync_disk=sync_disk,
        disk_is_shared=disk_is_shared,
        debug=debug,
    )
    ensure_remote_disk(manager, record, sync=sync_disk)
    result = migration(config, name, config.resolved_dest_uri(), debug=debug)
    if result.returncode == 0:
        destination_record.owned = True
        destination_record.tsb_owned = True
        manager.track_uuid(vm_uuid, uri=config.dest_local_uri, remote=True)
    success(result, f"迁移虚机 {name!r} 至 {config.resolved_dest_uri()}")
    return result


def native_undefine(config: VMTestConfig, name: str, *, nvram: bool = False):
    args = ["undefine", name]
    if nvram:
        args.append("--nvram")
    result = virsh(config, args, check=False)
    get_recorder().command(f"virsh {_format_argv(args)}", returncode=result.returncode)
    return result


def get_uuid(manager: VMManager, name: str, *, uri: str | None = None) -> str:
    rec = get_recorder()
    result = domain_uuid(manager.config, name, uri=uri)
    rec.check(
        bool(result),
        what=f"获取虚机 {name!r} 的 UUID",
        expected="非空 UUID 字符串",
        actual=repr(result),
    )
    manager.track_uuid(result, uri=uri or manager.config.source_uri)
    return result


def make_service_copy(config: VMTestConfig, directory: Path) -> Path:
    from common.daemon_helpers import service_script_path

    source = service_script_path(config)
    target = directory / "virtrustd-service.sh"
    shutil.copy2(source, target)
    target.chmod(0o755)
    get_recorder().data("已复制服务管理脚本副本", source=source, copy=target)
    return target


def run_service_copy(
    script: Path,
    args: Sequence[str],
    *,
    user: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 20,
):
    command = ["bash", str(script), *args]
    if user and os.geteuid() == 0:
        result = run_as_user(command, user=user, timeout=timeout, cwd=script.parent, env=env)
    else:
        result = subprocess.run(
            command,
            cwd=script.parent,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    extra = {"user": user} if user else {}
    get_recorder().command(f"bash {script.name} {_format_argv(args)}", returncode=result.returncode, **extra)
    return result


def require_clean_node(config: VMTestConfig, manager: VMManager) -> None:
    rec = get_recorder()
    result = list_domains(config)
    success(result, "初始环境检查 (list -a)")
    text = output_text(result)
    existing = len(parse_domain_table(text))
    has_orphan = "[tsb, libvirt]=[true, false]" in text
    rec.data("源端初始环境状态", existing_domains=existing, has_orphan_vroot=has_orphan)
    if existing or has_orphan:
        pytest.skip(
            f"This TSB-capacity test requires a clean source node; found {existing} visible domains or an orphan VRoot. "
            "Set VIRTRUST_VM_PREFIX and clean the test host before retrying."
        )


def create_attempt(config: VMTestConfig, manager: VMManager, name: str, *, label: str):
    """创建临时覆盖盘并执行预期会被拒绝的 create 调用，同时登记清理信息。"""
    rec = get_recorder()
    disk = create_disk(config, label)
    record = VMRecord(name=name, uri=config.source_uri, disk=disk)
    manager.records.append(record)
    before = domain_uuid(config, name)
    create_args = vm_create_args(config, name, disk)
    rec.data("尝试创建虚机的输入参数", name=name, label=label, disk=disk, existing_uuid_before=before)
    result = cli(config, "-c", config.source_uri, "create", *create_args)
    after = domain_uuid(config, name)
    if after and after != before:
        record.vm_uuid = after
        record.owned = True
        record.tsb_owned = True
        manager.track_uuid(after)
    return result


def run_as_non_root_cli(config: VMTestConfig, args: Sequence[str]):
    return cli(config, *args, user=config.non_root_user)


__all__ = [
    "CaseRecorder",
    "VALID_ATTEMPT",
    "VALID_UUID",
    "absent",
    "active_recorder",
    "assert_state",
    "cli",
    "contains",
    "create_and_register",
    "create_attempt",
    "daemon_cli",
    "failure",
    "format_preview",
    "get_recorder",
    "get_uuid",
    "list_domains",
    "make_service_copy",
    "migration",
    "migration_success",
    "native_undefine",
    "native_virsh",
    "only_tsb",
    "prepare_stopped",
    "require_clean_node",
    "require_remote_name_available",
    "reset_active_recorder",
    "run_as_non_root_cli",
    "run_service_copy",
    "start_and_stop",
    "success",
    "unassigned_name",
    "vm_name",
]
