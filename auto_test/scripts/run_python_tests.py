import argparse
from pathlib import Path
import sys
import unittest


def main():
    parser = argparse.ArgumentParser(description="Discover and run Virtrust Python black-box tests.")
    parser.add_argument(
        "--pattern",
        default="test_*.py",
        help="Filename pattern for unittest discovery (default: test_*.py).",
    )
    parser.add_argument("--count-file", type=Path)
    args = parser.parse_args()

    python_root = Path(__file__).resolve().parents[1] / "python"
    test_dir = python_root / "tests"
    if not test_dir.is_dir():
        sys.exit(f"Python test directory not found: {test_dir}")

    if str(python_root) not in sys.path:
        sys.path.insert(0, str(python_root))

    suite = unittest.defaultTestLoader.discover(
        start_dir=str(test_dir),
        pattern=args.pattern,
        top_level_dir=str(python_root),
    )
    expected = suite.countTestCases()
    if not expected:
        sys.exit(f"No Python tests found in {test_dir}")

    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.skipped or result.expectedFailures or result.testsRun != expected:
        sys.exit("Python nightly requires every discovered test to pass")
    if args.count_file:
        args.count_file.write_text(str(result.testsRun))
    print(f"Python nightly: {result.testsRun} passed, 0 failed, 0 skipped")


if __name__ == "__main__":
    main()
