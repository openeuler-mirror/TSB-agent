"""Environment and JSON configuration for real VM management tests."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shlex
from typing import Any, Mapping


ENV_TO_FIELD = {
    "VIRTRUST_ARTIFACT_DIR": "artifact_dir",
    "VIRTRUST_SOURCE_URI": "source_uri",
    "VIRTRUST_DEST_HOST": "dest_host",
    "VIRTRUST_DEST_PORT": "dest_port",
    "VIRTRUST_DEST_URI": "dest_uri",
    "VIRTRUST_DEST_LOCAL_URI": "dest_local_uri",
    "VIRTRUST_DEST_SSH": "dest_ssh",
    "VIRTRUST_DEST_SSH_CONFIG": "dest_ssh_config",
    "VIRTRUST_DEST_SSH_KEY": "dest_ssh_key",
    "VIRTRUST_DEST_VIRTRUST_SH": "dest_virtrust_sh",
    "VIRTRUST_VM_BASE_IMAGE": "base_image",
    "VIRTRUST_VM_SHARED_DIR": "shared_dir",
    "VIRTRUST_VM_LOCAL_IMAGE_DIR": "local_image_dir",
    "VIRTRUST_VM_DISK_SYNC_CMD": "disk_sync_cmd",
    "VIRTRUST_SYNC_DISK_TO_DEST": "sync_disk_to_dest",
    "VIRTRUST_VM_LOADER": "loader",
    "VIRTRUST_VM_NVRAM_TEMPLATE": "nvram_template",
    "VIRTRUST_VM_MEMORY_MB": "memory_mb",
    "VIRTRUST_VM_VCPUS": "vcpus",
    "VIRTRUST_VM_VIRT_TYPE": "virt_type",
    "VIRTRUST_VM_OS_VARIANT": "os_variant",
    "VIRTRUST_VM_EXTRA_CREATE_ARGS": "extra_create_args",
    "VIRTRUST_NON_ROOT_USER": "non_root_user",
    "VIRTRUST_DAEMON_CONFIG": "daemon_config",
    "VIRTRUST_SERVICE_SCRIPT": "service_script",
    "VIRTRUST_ALLOW_SYSTEMD_MUTATION": "allow_systemd_mutation",
    "VIRTRUST_COMM_FAULT_MODE": "comm_fault_mode",
    "VIRTRUST_UNREACHABLE_DEST_URI": "unreachable_dest_uri",
    "VIRTRUST_VM_PREFIX": "vm_prefix",
}


def _bool(value: Any, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _path(value: Any) -> Path | None:
    return Path(str(value)).expanduser() if value else None


@dataclass(frozen=True)
class VMTestConfig:
    artifact_dir: Path | None = None
    source_uri: str = "qemu:///system"
    dest_host: str = ""
    dest_port: str = ""
    dest_uri: str = ""
    dest_local_uri: str = "qemu:///system"
    dest_ssh: str = ""
    dest_ssh_config: Path | None = None
    dest_ssh_key: Path | None = None
    dest_virtrust_sh: str = "virtrust-sh"
    base_image: Path | None = None
    shared_dir: Path | None = None
    local_image_dir: Path = Path("/var/lib/libvirt/images/virtrust-auto-test")
    disk_sync_cmd: str = ""
    sync_disk_to_dest: bool = True
    loader: Path | None = None
    nvram_template: Path | None = None
    memory_mb: int = 1024
    vcpus: int = 1
    virt_type: str = ""
    os_variant: str = "detect=on,require=off"
    extra_create_args: tuple[str, ...] = ()
    non_root_user: str = "nobody"
    daemon_config: Path = Path("/etc/virtrust/config.json")
    service_script: Path | None = None
    allow_systemd_mutation: bool = False
    comm_fault_mode: str = "unreachable"
    unreachable_dest_uri: str = "qemu+tls://192.0.2.254/system"
    vm_prefix: str = ""
    config_path: Path | None = None

    def resolved_dest_uri(self) -> str:
        if self.dest_uri:
            return self.dest_uri
        if not self.dest_host:
            return ""
        port = f":{self.dest_port}" if self.dest_port else ""
        return f"qemu+tls://{self.dest_host}{port}/system"

    def resolved_dest_ssh(self) -> str:
        if self.dest_ssh:
            return self.dest_ssh
        return f"root@{self.dest_host}" if self.dest_host else ""

    def vm_name(self, name: str, *, exact: bool = False) -> str:
        return name if exact or not self.vm_prefix else f"{self.vm_prefix}{name}"


def _from_mapping(values: Mapping[str, Any], config_path: Path | None) -> VMTestConfig:
    defaults = VMTestConfig()
    cooked: dict[str, Any] = {}
    for key, value in values.items():
        if key in ENV_TO_FIELD.values():
            cooked[key] = value
    # Environment entries are applied after JSON fields, so they remain the final override.
    for env_name, field in ENV_TO_FIELD.items():
        if env_name in values:
            cooked[field] = values[env_name]

    for name in ("artifact_dir", "dest_ssh_config", "dest_ssh_key", "base_image", "shared_dir",
                 "local_image_dir", "loader", "nvram_template", "daemon_config", "service_script"):
        if name in cooked:
            converted = _path(cooked[name])
            if converted is None and getattr(defaults, name) is not None:
                cooked[name] = getattr(defaults, name)
            else:
                cooked[name] = converted
    if "extra_create_args" in cooked:
        value = cooked["extra_create_args"]
        cooked["extra_create_args"] = tuple(shlex.split(value) if isinstance(value, str) else value)
    for name in ("memory_mb", "vcpus"):
        if name in cooked:
            cooked[name] = int(cooked[name])
    for name, default in (("sync_disk_to_dest", True), ("allow_systemd_mutation", False)):
        if name in cooked:
            cooked[name] = _bool(cooked[name], default)
    cooked["config_path"] = config_path
    return VMTestConfig(**cooked)


def load_vm_config(
    config_path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> VMTestConfig:
    """Load JSON settings, then apply environment variables as overrides."""
    env = os.environ if environ is None else environ
    selected = config_path or env.get("VIRTRUST_VM_TEST_CONFIG")
    path = Path(selected).expanduser().resolve() if selected else None
    values: dict[str, Any] = {}
    if path is not None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(f"Cannot load VM test config {path}: {error}") from error
        if not isinstance(raw, dict):
            raise ValueError(f"VM test config must contain a JSON object: {path}")
        values.update(raw)
    for key in ENV_TO_FIELD:
        if key in env:
            values[key] = env[key]
    config = _from_mapping(values, path)
    if not values.get("VIRTRUST_NON_ROOT_USER") and not values.get("non_root_user"):
        try:
            import pwd

            pwd.getpwnam("user1")
            selected_user = "user1"
        except (ImportError, KeyError):
            selected_user = "nobody"
        return VMTestConfig(**{**config.__dict__, "non_root_user": selected_user})
    return config
