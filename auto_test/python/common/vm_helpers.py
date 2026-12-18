"""Black-box VM, libvirt, disk, and SSH helpers used by lifecycle tests."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import platform
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import uuid
import xml.etree.ElementTree as ET
from typing import Callable, Iterable, Sequence

from .command_runner import artifact_dir, captured_text, run_binary
from .vm_config import VMTestConfig


def virtrust_cli(config: VMTestConfig, args: Sequence[str], *, timeout: float = 30,
                 log_dir: str | Path | None = None, user: str | None = None):
    prefix = config.artifact_dir or artifact_dir()
    return run_binary("virtrust-sh", args, prefix=prefix, timeout=timeout,
                      log_dir=log_dir, user=user)


def virtrustd_cli(config: VMTestConfig, args: Sequence[str], *, timeout: float = 15,
                  log_dir: str | Path | None = None):
    prefix = config.artifact_dir or artifact_dir()
    return run_binary("libvirtrustd", args, prefix=prefix, timeout=timeout,
                      log_dir=log_dir, log_filename="libvirtrustd-cli.log")


def virsh(config: VMTestConfig, args: Sequence[str], *, timeout: float = 60,
          uri: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    command = ["virsh"]
    selected_uri = uri or config.source_uri
    if selected_uri:
        command.extend(["-c", selected_uri])
    command.extend(map(str, args))
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if check and result.returncode:
        raise AssertionError(f"command failed ({result.returncode}): {command!r}\n{captured_text(result)}")
    return result


def vm_create_args(config: VMTestConfig, name: str, disk: Path, *, allow_store_measurements: bool = False,
                   uefi: bool = False, extra: Iterable[str] = ()) -> list[str]:
    args = ["--name", name, "--memory", str(config.memory_mb), "--vcpus", str(config.vcpus),
            "--disk", f"path={disk},format=qcow2", "--import", "--noautoconsole"]
    if platform.machine() == "aarch64":
        args.extend(["--machine", "virt"])
        # Avoid implicit per-VM NVRAM for scenarios that undefine without --nvram.
        if not uefi and "--boot" not in config.extra_create_args:
            # ARM libvirt requires a pflash UEFI loader when ACPI is enabled.
            args.extend(["--features", "acpi=off"])
            args.extend(["--boot", "loader=/usr/share/edk2/aarch64/QEMU_EFI.fd,loader.type=rom,loader.readonly=yes"])
    if config.virt_type:
        args.extend(["--virt-type", config.virt_type])
    if config.os_variant:
        args.extend(["--os-variant", config.os_variant])
    if uefi:
        boot_options = []
        if config.loader:
            boot_options.extend([f"loader={config.loader}", "loader.readonly=yes", "loader.type=pflash"])
        else:
            boot_options.append("uefi")
        if config.nvram_template:
            boot_options.append(f"nvram.template={config.nvram_template}")
        args.extend(["--boot", ",".join(boot_options)])
    if allow_store_measurements:
        args.append("--allow-store-measurements")
    args.extend(config.extra_create_args)
    args.extend(extra)
    return args


def create_disk(config: VMTestConfig, name: str, *, shared: bool = False) -> Path:
    base = config.base_image
    if base is None or not base.is_file():
        raise FileNotFoundError("VIRTRUST_VM_BASE_IMAGE must point to a bootable qcow2 image")
    root = config.shared_dir if shared else config.local_image_dir
    if root is None:
        raise ValueError("VIRTRUST_VM_SHARED_DIR is required for shared-storage cases")
    root.mkdir(parents=True, exist_ok=True)
    path = root / safe_disk_filename(name)
    qemu_img = shutil.which("qemu-img")
    if not qemu_img:
        raise FileNotFoundError("qemu-img is required to create per-test disk overlays")
    info = subprocess.run([qemu_img, "info", "--output=json", str(base)], capture_output=True,
                          text=True, check=False)
    base_format = "qcow2"
    if info.returncode == 0:
        try:
            base_format = json.loads(info.stdout).get("format", "qcow2")
        except (json.JSONDecodeError, AttributeError):
            pass
    if shared:
        command = [qemu_img, "convert", "-O", "qcow2", str(base), str(path)]
    else:
        command = [qemu_img, "create", "-f", "qcow2", "-F", base_format, "-b", str(base), str(path)]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        path.unlink(missing_ok=True)
        raise RuntimeError(f"qemu-img overlay creation failed: {result.stderr.strip()}")
    return path


def safe_disk_filename(name: str) -> str:
    """Build a short ASCII disk filename safe for filesystem and virt-install specs."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:32].strip("._-") or "vm"
    return f"{slug}-{uuid.uuid4().hex[:10]}.qcow2"


def sync_disk_to_remote(config: VMTestConfig, remote: "RemoteHost", disk: Path) -> None:
    """Copy a flattened disk so the destination does not need the source backing image."""
    qemu_img = shutil.which("qemu-img")
    if not qemu_img:
        raise FileNotFoundError("qemu-img is required to flatten a disk before synchronization")
    flattened = disk.with_name(f".{disk.stem}-sync-{uuid.uuid4().hex[:8]}.qcow2")
    try:
        result = subprocess.run([qemu_img, "convert", "-O", "qcow2", str(disk), str(flattened)],
                                capture_output=True, text=True, check=False)
        if result.returncode:
            raise RuntimeError(f"qemu-img convert failed: {result.stderr.strip()}")
        remote.copy_disk(flattened, disk)
    finally:
        flattened.unlink(missing_ok=True)


def domain_uuid(config: VMTestConfig, name: str, *, uri: str | None = None) -> str:
    result = virsh(config, ["domuuid", name], uri=uri, check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def domain_xml(config: VMTestConfig, name: str, *, uri: str | None = None) -> str:
    result = virsh(config, ["dumpxml", name], uri=uri, check=False)
    return result.stdout if result.returncode == 0 else ""


def nvram_path(config: VMTestConfig, name: str, *, uri: str | None = None) -> Path | None:
    xml = domain_xml(config, name, uri=uri)
    if xml:
        try:
            root = ET.fromstring(xml)
            element = root.find("./os/nvram")
            if element is not None and element.text:
                return Path(element.text.strip())
        except ET.ParseError:
            pass
    candidates = sorted(Path("/var/lib/libvirt/qemu/nvram").glob(f"*{name}*.fd"))
    return candidates[0] if candidates else None


def native_domain_xml(name: str, disk: Path, *, memory_mb: int = 1024, vcpus: int = 1,
                      loader: Path | None = None, nvram_template: Path | None = None,
                      virt_type: str = "kvm") -> str:
    domain = ET.Element("domain", type=virt_type)
    ET.SubElement(domain, "name").text = name
    ET.SubElement(domain, "uuid").text = str(uuid.uuid4())
    ET.SubElement(domain, "memory", unit="MiB").text = str(memory_mb)
    ET.SubElement(domain, "currentMemory", unit="MiB").text = str(memory_mb)
    ET.SubElement(domain, "vcpu").text = str(vcpus)
    os_node = ET.SubElement(domain, "os")
    arch = platform.machine()
    machine = {"x86_64": "q35", "aarch64": "virt"}[arch]
    ET.SubElement(os_node, "type", arch=arch, machine=machine).text = "hvm"
    if loader:
        loader_node = ET.SubElement(os_node, "loader", readonly="yes", type="pflash")
        loader_node.text = str(loader)
        nvram = ET.SubElement(os_node, "nvram")
        if nvram_template:
            nvram.set("template", str(nvram_template))
    ET.SubElement(os_node, "boot", dev="hd")
    devices = ET.SubElement(domain, "devices")
    ET.SubElement(devices, "emulator").text = "/usr/libexec/qemu-kvm"
    disk_node = ET.SubElement(devices, "disk", type="file", device="disk")
    ET.SubElement(disk_node, "driver", name="qemu", type="qcow2")
    ET.SubElement(disk_node, "source", file=str(disk))
    ET.SubElement(disk_node, "target", dev="vda", bus="virtio")
    ET.SubElement(devices, "serial", type="pty")
    ET.SubElement(devices, "console", type="pty")
    ET.SubElement(devices, "graphics", type="vnc", port="-1", autoport="yes")
    return ET.tostring(domain, encoding="unicode")


@dataclass
class VMRecord:
    name: str
    uri: str
    disk: Path | None = None
    vm_uuid: str = ""
    native: bool = False
    nvram: Path | None = None
    remote: bool = False
    create_result: object | None = None
    owned: bool = False
    tsb_owned: bool = False
    disk_owned: bool = False


class VMManager:
    """Tracks every test-created disk, domain, NVRAM file, and orphan UUID."""

    def __init__(self, config: VMTestConfig, *, conflict_handler: Callable[[str], None] | None = None):
        self.config = config
        self.conflict_handler = conflict_handler
        self.records: list[VMRecord] = []
        self.orphan_uuids: list[tuple[str, str, bool]] = []
        self.remote = RemoteHost(config)

    def track_uuid(self, vm_uuid: str, *, uri: str | None = None, remote: bool = False) -> None:
        if vm_uuid:
            record = (vm_uuid, uri or self.config.source_uri, remote)
            if record not in self.orphan_uuids:
                self.orphan_uuids.append(record)

    def create(self, name: str, *, allow_store_measurements: bool = False,
               uefi: bool = False, shared: bool = False, uri: str | None = None) -> VMRecord:
        selected_uri = uri or self.config.source_uri
        if domain_uuid(self.config, name, uri=selected_uri):
            message = f"Pre-existing libvirt domain {name!r} on {selected_uri}; set VIRTRUST_VM_PREFIX or clean it first"
            if self.conflict_handler:
                self.conflict_handler(message)
            raise RuntimeError(message)
        disk = create_disk(self.config, name, shared=shared)
        record = VMRecord(name=name, uri=selected_uri, disk=disk)
        self.records.append(record)
        args = ["-c", record.uri, "create", *vm_create_args(
            self.config, name, disk, allow_store_measurements=allow_store_measurements, uefi=uefi)]
        result = virtrust_cli(self.config, args)
        record.create_result = result
        created_uuid = domain_uuid(self.config, name, uri=record.uri)
        if created_uuid:
            record.owned = True
            record.tsb_owned = True
            record.vm_uuid = created_uuid
            self.track_uuid(record.vm_uuid, uri=record.uri)
        if result.returncode:
            raise AssertionError(f"create failed for {name!r}:\n{captured_text(result)}")
        record.owned = True
        record.tsb_owned = True
        if not record.vm_uuid:
            record.vm_uuid = created_uuid
        return record

    def native_create(self, name: str, *, disk: Path | None = None, uefi: bool = False,
                      use_virt_install: bool = False,
                      uri: str | None = None) -> VMRecord:
        selected_uri = uri or self.config.source_uri
        if domain_uuid(self.config, name, uri=selected_uri):
            message = f"Pre-existing libvirt domain {name!r} on {selected_uri}; set VIRTRUST_VM_PREFIX or clean it first"
            if self.conflict_handler:
                self.conflict_handler(message)
            raise RuntimeError(message)
        if disk is None:
            disk = create_disk(self.config, name)
        record = VMRecord(name=name, uri=selected_uri, disk=disk, native=True)
        self.records.append(record)
        if use_virt_install:
            args = vm_create_args(self.config, name, disk, uefi=uefi)
            try:
                result = subprocess.run(
                    ["/usr/bin/virt-install", "--connect", selected_uri, "--noreboot", *args],
                    capture_output=True, text=True, timeout=120, check=False,
                )
                record.create_result = result
            finally:
                record.vm_uuid = domain_uuid(self.config, name, uri=selected_uri)
                record.owned = bool(record.vm_uuid)
            if result.returncode or not record.vm_uuid:
                raise AssertionError(f"virt-install failed for {name!r}:\n{captured_text(result)}")
            return record

        xml = native_domain_xml(name, disk, memory_mb=self.config.memory_mb, vcpus=self.config.vcpus,
                                virt_type=self.config.virt_type or "kvm",
                                loader=(self.config.loader if uefi else None),
                                nvram_template=(self.config.nvram_template if uefi else None))
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".xml", delete=False) as stream:
            stream.write(xml)
            xml_path = Path(stream.name)
        try:
            virsh(self.config, ["define", str(xml_path)], uri=record.uri)
        finally:
            xml_path.unlink(missing_ok=True)
        record.vm_uuid = domain_uuid(self.config, name, uri=record.uri)
        record.owned = bool(record.vm_uuid)
        return record

    def register_remote(self, name: str, vm_uuid: str = "", *, disk: Path | None = None,
                        uri: str | None = None, native: bool = False,
                        owned: bool | None = None, tsb_owned: bool = False,
                        disk_owned: bool = False) -> VMRecord:
        selected_uri = uri or self.config.dest_local_uri
        existing = self.remote.run_virsh(selected_uri, ["domuuid", name], check=False)
        if owned is None:
            owned = existing.returncode != 0
        record = VMRecord(name=name, uri=selected_uri, disk=disk,
                          vm_uuid=vm_uuid, native=native, remote=True, owned=owned,
                          tsb_owned=tsb_owned, disk_owned=disk_owned)
        self.records.append(record)
        return record

    def cleanup(self) -> None:
        for record in reversed(self.records):
            try:
                if record.remote:
                    self._cleanup_remote(record)
                else:
                    self._cleanup_local(record)
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                # Continue through every tracked resource even if one host is unavailable.
                pass
            if record.disk:
                try:
                    record.disk.unlink(missing_ok=True)
                except OSError:
                    pass
            if record.nvram:
                try:
                    record.nvram.unlink(missing_ok=True)
                except OSError:
                    pass
        for vm_uuid, uri, remote in reversed(self.orphan_uuids):
            args = ["-c", uri, "undefine", "--nvram", "--only-tsb", vm_uuid]
            try:
                if remote:
                    self.remote.run_cli(args, check=False)
                else:
                    virtrust_cli(self.config, args, timeout=20)
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                pass

    def _cleanup_local(self, record: VMRecord) -> None:
        # Best effort is intentional: later steps cover partial create/migration states.
        if not record.owned:
            return
        for action in (
            lambda: virtrust_cli(self.config, ["-c", record.uri, "destroy", record.name], timeout=20),
            lambda: virsh(self.config, ["destroy", record.name], uri=record.uri, check=False),
            lambda: virtrust_cli(self.config, ["-c", record.uri, "undefine", "--nvram", record.name], timeout=20),
            lambda: virsh(self.config, ["undefine", record.name, "--nvram"], uri=record.uri, check=False),
        ):
            try:
                action()
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                pass
        if record.vm_uuid and not record.native and record.tsb_owned:
            try:
                virtrust_cli(self.config, ["-c", record.uri, "undefine", "--nvram", "--only-tsb",
                                           record.vm_uuid], timeout=20)
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                pass

    def _cleanup_remote(self, record: VMRecord) -> None:
        if not record.owned:
            if record.disk and record.disk_owned:
                try:
                    self.remote.command(["rm", "-f", "--", str(record.disk)], check=False)
                except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                    pass
            return
        for action in (
            lambda: self.remote.run_cli(["-c", record.uri, "destroy", record.name], check=False),
            lambda: self.remote.run_virsh(record.uri, ["destroy", record.name], check=False),
            lambda: self.remote.run_cli(["-c", record.uri, "undefine", "--nvram", record.name], check=False),
            lambda: self.remote.run_virsh(record.uri, ["undefine", record.name, "--nvram"], check=False),
        ):
            try:
                action()
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                pass
        if record.vm_uuid and not record.native and record.tsb_owned:
            try:
                self.remote.run_cli(["-c", record.uri, "undefine", "--nvram", "--only-tsb",
                                     record.vm_uuid], check=False)
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                pass
        if record.disk and record.disk_owned:
            try:
                self.remote.command(["rm", "-f", "--", str(record.disk)], check=False)
            except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError):
                pass


class RemoteHost:
    """SSH wrapper that quotes every remote argument and captures remote CLI logs."""

    def __init__(self, config: VMTestConfig):
        self.config = config
        self.workdir = f"/tmp/virtrust-auto-test-{uuid.uuid4().hex}"
        self._prepared = False

    def ssh_prefix(self) -> list[str]:
        target = self.config.resolved_dest_ssh()
        if not target:
            raise ValueError("VIRTRUST_DEST_HOST is required for dual-node tests")
        args = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
        if self.config.dest_ssh_config:
            args.extend(["-F", str(self.config.dest_ssh_config)])
        if self.config.dest_ssh_key:
            args.extend(["-i", str(self.config.dest_ssh_key)])
        args.append(target)
        return args

    def _run_remote(self, command: str, *, timeout: float = 60, check: bool = True):
        result = subprocess.run([*self.ssh_prefix(), command], capture_output=True, text=True,
                                timeout=timeout, check=False)
        if check and result.returncode:
            raise AssertionError(f"remote command failed ({result.returncode}): {command}\n{result.stdout}{result.stderr}")
        return result

    def _prepare(self) -> None:
        if not self._prepared:
            self._run_remote(f"mkdir -p -- {shlex.quote(self.workdir)}")
            self._prepared = True

    def run_cli(self, args: Sequence[str], *, timeout: float = 40, check: bool = True):
        self._prepare()
        executable = self.config.dest_virtrust_sh
        cli_args = list(map(str, args))
        if "-c" not in cli_args and "--connect" not in cli_args:
            cli_args = ["-c", self.config.dest_local_uri, *cli_args]
        words = [executable, *cli_args]
        joined = quote_remote_argv(words)
        clear_log = quote_remote_argv(["rm", "-f", "--", "virtrust.log"])
        command = (f"cd -- {shlex.quote(self.workdir)} && {clear_log} && {joined}; rc=$?; "
                   "printf '\\n__VIRTRUST_RC=%s__\\n' \"$rc\"; "
                   "if [ -r virtrust.log ]; then cat virtrust.log; fi; exit \"$rc\"")
        result = self._run_remote(command, timeout=timeout, check=False)
        marker = "\n__VIRTRUST_RC="
        stdout = result.stdout or ""
        log = ""
        if marker in stdout:
            before, after = stdout.split(marker, 1)
            lines = after.split("\n", 1)
            if len(lines) == 2:
                log = lines[1]
            stdout = before
        result.virtrust_log = log
        if check and result.returncode:
            raise AssertionError(f"remote virtrust-sh failed ({result.returncode}):\n{stdout}{result.stderr}{log}")
        result.stdout = stdout
        return result

    def run_virsh(self, uri: str | None = None, args: Sequence[str] = (), *,
                  timeout: float = 90, check: bool = True):
        words = ["virsh", "-c", uri or self.config.dest_local_uri, *map(str, args)]
        command = quote_remote_argv(words)
        return self._run_remote(command, timeout=timeout, check=check)

    def command(self, args: Sequence[str], *, timeout: float = 60, check: bool = True):
        command = quote_remote_argv(args)
        return self._run_remote(command, timeout=timeout, check=check)

    def copy_disk(self, source: Path, destination: Path) -> None:
        parent = shlex.quote(str(destination.parent))
        self._run_remote(f"mkdir -p -- {parent}")
        if self.config.disk_sync_cmd:
            words = shlex.split(self.config.disk_sync_cmd)
            command = [word.format(source=str(source), destination=str(destination),
                                   target=self.config.resolved_dest_ssh()) for word in words]
            result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
            if result.returncode:
                raise AssertionError(f"configured disk sync command failed: {result.stderr}")
            return
        target = self.config.resolved_dest_ssh()
        scp = ["scp", "-q"]
        if self.config.dest_ssh_config:
            scp.extend(["-F", str(self.config.dest_ssh_config)])
        if self.config.dest_ssh_key:
            scp.extend(["-i", str(self.config.dest_ssh_key)])
        scp.extend([str(source), f"{target}:{shlex.quote(str(destination))}"])
        result = subprocess.run(scp, capture_output=True, text=True, timeout=180, check=False)
        if result.returncode:
            raise AssertionError(f"disk transfer failed: {result.stderr}")

    def cleanup(self) -> None:
        if self._prepared:
            self._run_remote(f"rm -rf -- {shlex.quote(self.workdir)}", check=False)


def output_text(result) -> str:
    return captured_text(result)


def parse_domain_table(text: str) -> dict[str, str]:
    """Parse virtrust-sh's fixed Id/Name/State table into name -> state."""
    entries: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] == "Id":
            continue
        state = " ".join(parts[2:])
        if state in {"running", "paused", "shut down", "shut off", "crashed", "unknown"}:
            entries[parts[1]] = state
    return entries


def quote_remote_argv(args: Sequence[str]) -> str:
    """Return one shell-safe command string for OpenSSH's remote shell."""
    return " ".join(shlex.quote(str(argument)) for argument in args)


def ensure_remote_disk(manager: VMManager, record: VMRecord, *, sync: bool) -> Path:
    assert record.disk is not None
    remote_path = record.disk
    if manager.config.shared_dir and manager.config.shared_dir in record.disk.parents:
        return remote_path
    if sync:
        sync_disk_to_remote(manager.config, manager.remote, record.disk)
    else:
        result = manager.remote.command(["test", "!", "-e", str(remote_path)], check=False)
        if result.returncode:
            manager.remote.command(["rm", "-f", "--", str(remote_path)], check=True)
    return remote_path

