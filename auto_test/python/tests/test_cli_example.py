import unittest

from common.artifact_env import run_virtrust_cli


class VirtrustCliExampleTest(unittest.TestCase):
    def test_help_lists_migration_result_command(self):
        result = run_virtrust_cli(["--help"])

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?m)^[ \t]+migration-result[ \t]+query\b")
