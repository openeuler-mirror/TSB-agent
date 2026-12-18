"""Stdlib-only unit coverage for reusable VM-management test helpers."""

import json
import logging
import os
from pathlib import Path
import inspect
import re
import subprocess
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from common.artifact_env import default_artifact_dir, run_virtrust_cli
from common.case_logger import (
    CaseRecorder,
    active_recorder,
    format_preview,
    get_recorder,
    reset_active_recorder,
)
from common.daemon_helpers import verify_no_pem_secrets
from common.vm_config import VMTestConfig, load_vm_config
from common.vm_helpers import (
    RemoteHost,
    native_domain_xml,
    parse_domain_table,
    quote_remote_argv,
    safe_disk_filename,
    vm_create_args,
)


class VMManagementHelperTests(unittest.TestCase):
    def test_config_json_is_overridden_by_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            config_path = Path(temporary) / "vm.json"
            config_path.write_text(json.dumps({"source_uri": "qemu:///session", "memory_mb": 512,
                                               "dest_host": "192.0.2.10"}), encoding="utf-8")
            config = load_vm_config(config_path, environ={"VIRTRUST_SOURCE_URI": "qemu:///system",
                                                          "VIRTRUST_VM_VCPUS": "4"})
        self.assertEqual(config.source_uri, "qemu:///system")
        self.assertEqual(config.memory_mb, 512)
        self.assertEqual(config.vcpus, 4)
        self.assertEqual(config.resolved_dest_uri(), "qemu+tls://192.0.2.10/system")

    def test_config_rejects_non_object_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            config_path = Path(temporary) / "vm.json"
            config_path.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                load_vm_config(config_path, environ={})

    def test_path_config_and_destination_local_uri_defaults(self):
        with tempfile.TemporaryDirectory() as temporary:
            local_image_dir = Path(temporary) / "images"
            json_path = Path(temporary) / "vm.json"
            json_path.write_text(json.dumps({"local_image_dir": str(local_image_dir)}), encoding="utf-8")
            from_environment = load_vm_config(
                environ={"VIRTRUST_VM_LOCAL_IMAGE_DIR": str(local_image_dir),
                         "VIRTRUST_DEST_HOST": "192.0.2.10"})
            from_json = load_vm_config(json_path, environ={"VIRTRUST_DEST_HOST": "192.0.2.10"})
        self.assertEqual(from_environment.local_image_dir, local_image_dir)
        self.assertIsInstance(from_environment.local_image_dir, Path)
        self.assertEqual(from_json.local_image_dir, local_image_dir)
        self.assertIsInstance(from_json.local_image_dir, Path)
        self.assertEqual(from_environment.dest_local_uri, "qemu:///system")
        self.assertEqual(from_environment.resolved_dest_uri(), "qemu+tls://192.0.2.10/system")
        override = load_vm_config(environ={"VIRTRUST_DEST_LOCAL_URI": "qemu:///session"})
        self.assertEqual(override.dest_local_uri, "qemu:///session")

    def test_empty_non_optional_path_fields_use_dataclass_defaults(self):
        config = load_vm_config(environ={"VIRTRUST_VM_LOCAL_IMAGE_DIR": "",
                                         "VIRTRUST_DAEMON_CONFIG": ""})
        defaults = VMTestConfig()
        self.assertEqual(config.local_image_dir, defaults.local_image_dir)
        self.assertEqual(config.daemon_config, defaults.daemon_config)
        with tempfile.TemporaryDirectory() as temporary:
            config_path = Path(temporary) / "empty-paths.json"
            config_path.write_text(json.dumps({"local_image_dir": "", "daemon_config": ""}),
                                   encoding="utf-8")
            from_json = load_vm_config(config_path, environ={})
        self.assertEqual(from_json.local_image_dir, defaults.local_image_dir)
        self.assertEqual(from_json.daemon_config, defaults.daemon_config)

    def test_artifact_resolution_prefers_environment_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            selected = Path(temporary)
            with mock.patch.dict(os.environ, {"VIRTRUST_ARTIFACT_DIR": str(selected)}):
                self.assertEqual(default_artifact_dir(), selected.resolve())

    def test_command_runner_captures_log_in_a_controlled_working_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            prefix = Path(temporary)
            executable = prefix / "bin" / "virtrust-sh"
            executable.parent.mkdir()
            executable.write_text(
                "#!/usr/bin/python3\n"
                "from pathlib import Path\n"
                "print('stdout marker')\n"
                "print('stderr marker', file=__import__('sys').stderr)\n"
                "Path('virtrust.log').write_text('log marker')\n",
                encoding="utf-8")
            executable.chmod(0o755)
            result = run_virtrust_cli(["fake-arg"], prefix=prefix)
        self.assertEqual(result.returncode, 0)
        self.assertIn("stdout marker", result.stdout)
        self.assertIn("stderr marker", result.stderr)
        self.assertEqual(result.virtrust_log, "log marker")

    def test_artifact_env_public_signatures_are_unchanged(self):
        self.assertEqual(tuple(inspect.signature(default_artifact_dir).parameters), ())
        self.assertEqual(tuple(inspect.signature(run_virtrust_cli).parameters),
                         ("args", "timeout", "prefix"))

    def test_vm_create_builder_preserves_special_name_as_one_argument(self):
        config = load_vm_config(environ={"VIRTRUST_VM_EXTRA_CREATE_ARGS": "--graphics none"})
        name = "测试虚机_@#01"
        args = vm_create_args(config, name, Path("/tmp/image with spaces.qcow2"),
                              allow_store_measurements=True)
        name_index = args.index("--name") + 1
        disk_index = args.index("--disk") + 1
        self.assertEqual(args[name_index], name)
        self.assertEqual(args[disk_index], "path=/tmp/image with spaces.qcow2,format=qcow2")
        self.assertIn("--allow-store-measurements", args)
        self.assertEqual(args[-2:], ["--graphics", "none"])

    def test_native_xml_escapes_domain_names_and_keeps_disk_path(self):
        for arch, machine in (("x86_64", "q35"), ("aarch64", "virt")):
            with self.subTest(arch=arch), mock.patch("platform.machine", return_value=arch):
                disk = Path("/tmp/disk.qcow2")
                root = ET.fromstring(native_domain_xml("guest & test", disk))
                self.assertEqual(root.findtext("name"), "guest & test")
                self.assertEqual(root.find("./devices/disk/source").get("file"), str(disk))
                self.assertEqual(root.find("./os/type").attrib, {"arch": arch, "machine": machine})
                config = load_vm_config(environ={})
                args = vm_create_args(config, "guest", disk)
                if arch == "aarch64":
                    self.assertEqual(args[args.index("--machine") + 1], "virt")
                    self.assertIn("loader.type=rom", args[args.index("--boot") + 1])
                    self.assertIn("--features", args)
                    self.assertEqual(args[args.index("--features") + 1], "acpi=off")
                else:
                    self.assertNotIn("acpi=off", args)
                    self.assertNotIn("--boot", args)
                uefi_args = vm_create_args(config, "guest", disk, uefi=True)
                self.assertNotIn("acpi=off", uefi_args)
                self.assertEqual(uefi_args.count("--boot"), 1)
                config = load_vm_config(environ={"VIRTRUST_VM_EXTRA_CREATE_ARGS": "--boot uefi"})
                custom_args = vm_create_args(config, "guest", disk)
                self.assertEqual(custom_args.count("--boot"), 1)
                self.assertNotIn("acpi=off", custom_args)

    def test_domain_table_parser_handles_multiword_state(self):
        text = "Id    Name       State\n-------------------------\n-     alpha      shut off\n3     beta       running\n"
        self.assertEqual(parse_domain_table(text), {"alpha": "shut off", "beta": "running"})

    def test_remote_argv_quotes_spaces_and_shell_metacharacters(self):
        self.assertEqual(quote_remote_argv(["virtrust-sh", "create", "a b", "x; touch /tmp/no"]),
                         "virtrust-sh create 'a b' 'x; touch /tmp/no'")

    def test_safe_disk_filenames_are_short_ascii_for_special_vm_names(self):
        for name in ("x" * 200, "测试虚机_@#01", "guest,format=raw"):
            with self.subTest(name=name):
                filename = safe_disk_filename(name)
                self.assertRegex(filename, re.compile(r"^[A-Za-z0-9._-]{1,32}-[0-9a-f]{10}\.qcow2$"))
                self.assertLessEqual(len(filename.encode("ascii")), 32 + 1 + 10 + len(".qcow2"))

    def test_remote_cli_clears_log_before_invoking_binary(self):
        remote = RemoteHost(VMTestConfig(dest_host="192.0.2.10"))
        remote._prepared = True

        def fake_remote(command, **_kwargs):
            clear_position = command.index("rm -f -- virtrust.log")
            cli_position = command.index("virtrust-sh")
            self.assertLess(clear_position, cli_position)
            self.assertIn("-c qemu:///system list", command)
            return subprocess.CompletedProcess(
                args=["ssh"], returncode=0,
                stdout="\n__VIRTRUST_RC=0__\nnew log contents", stderr="")

        with mock.patch.object(remote, "_run_remote", side_effect=fake_remote):
            result = remote.run_cli(["list"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.virtrust_log, "new log contents")

    def test_log_redaction_accepts_ordinary_text_and_rejects_pem(self):
        verify_no_pem_secrets("migration failed: certificate path unavailable")
        with self.assertRaisesRegex(AssertionError, "BEGIN PRIVATE KEY"):
            verify_no_pem_secrets("-----BEGIN PRIVATE KEY-----")

    def test_case_recorder_logs_steps_data_and_assertion_expectations(self):
        logger = logging.getLogger("virtrust.test.unit")
        try:
            with self.assertLogs(logger, level="INFO") as captured:
                rec = CaseRecorder("用例 01", logger=logger)
                self.assertIs(active_recorder(), rec)
                self.assertIs(get_recorder(), rec)
                rec.data("测试名称", vm_name="测试虚机_@#01", long_name="x" * 200)
                rec.step("校验名称状态", expected_state="shut off")
                rec.command("virtrust-sh list -a", returncode=0)
                rec.check(True, what="虚机处于关机状态", expected="'shut off'", actual="'shut off'")
                with self.assertRaises(AssertionError) as ctx:
                    rec.check(
                        False,
                        what="虚机数量符合预期",
                        expected=32,
                        actual=31,
                        detail="list output here",
                    )
            joined = "\n".join(captured.output)
            self.assertIn("[用例 01] [数据] 测试名称", joined)
            self.assertIn("len=200", joined)
            self.assertIn("[用例 01] [步骤 1] 校验名称状态", joined)
            self.assertIn("[用例 01] [命令] virtrust-sh list -a | returncode=0", joined)
            self.assertIn("[用例 01] [断言通过] 虚机处于关机状态 | 预期: 'shut off' | 实际: 'shut off'", joined)
            failure_text = str(ctx.exception)
            self.assertIn("[用例 01] [步骤 1: 校验名称状态] 断言失败：虚机数量符合预期", failure_text)
            self.assertIn("预期: 32", failure_text)
            self.assertIn("实际: 31", failure_text)
            self.assertIn("list output here", failure_text)
        finally:
            reset_active_recorder()
        self.assertIsNone(active_recorder())

    def test_format_preview_abbreviates_long_and_multiline_strings(self):
        long_text = "a" * 200
        preview = format_preview(long_text, max_len=40)
        self.assertIn("len=200", preview)
        self.assertLess(len(preview), len(long_text))
        self.assertIn("\\n", format_preview("line1\nline2"))


if __name__ == "__main__":
    unittest.main()
