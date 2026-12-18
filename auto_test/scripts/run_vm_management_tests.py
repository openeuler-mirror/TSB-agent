#!/usr/bin/env python3
"""Run the independent pytest VM management suite."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--help"] or arguments == ["-h"]:
        print("""Run Virtrust Python VM management tests.

Usage: run_vm_management_tests.py [pytest arguments]

Examples:
  run_vm_management_tests.py -m l0
  run_vm_management_tests.py -k 'case_13 or case_23'
  run_vm_management_tests.py --vm-config /path/to/vm-test.json
""")
        return 0
    if importlib.util.find_spec("pytest") is None:
        print("pytest is required for the VM management suite. Install it with:\n"
              "  dnf install python3-pytest\n"
              "or:\n"
              "  pip install pytest", file=sys.stderr)
        return 2

    python_root = Path(__file__).resolve().parents[1] / "python"
    test_root = python_root / "vm_management"
    if not test_root.is_dir():
        print(f"VM management test directory not found: {test_root}", file=sys.stderr)
        return 2
    environment = os.environ.copy()
    previous = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = str(python_root) + (f":{previous}" if previous else "")
    command = [sys.executable, "-m", "pytest", str(test_root), *arguments]
    return subprocess.run(command, env=environment, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
