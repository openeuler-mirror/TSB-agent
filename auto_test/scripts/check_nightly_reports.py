import sys
from pathlib import Path
from xml.etree import ElementTree


def check_report(path, expected):
    root = ElementTree.parse(path).getroot()
    tests = root.findall("./testsuite/testcase")
    identifiers = {(case.attrib["classname"], case.attrib["name"]) for case in tests}
    counts = {
        prefix: sum(group.startswith(prefix) for group, _ in identifiers)
        for prefix in expected
    }
    skipped = sum(case.find("skipped") is not None for case in tests)
    failed = sum(case.find("failure") is not None or case.find("error") is not None for case in tests)
    incomplete = sum(case.get("status") != "run" or case.get("result") != "completed" for case in tests)
    print(f"{Path(path).name}: {len(tests)} tests, {failed} failed, {skipped} skipped")
    if (root.tag != "testsuites" or counts != expected or len(tests) != sum(expected.values())
            or len(tests) != len(identifiers) or failed or skipped or incomplete):
        raise ValueError(f"{path}: expected {expected}, all completed and passing, found {counts}")
    return len(tests)


def check_pytest_report(path, numbers):
    root = ElementTree.parse(path).getroot()
    tests = root.findall("./testsuite/testcase")
    expected = {f"test_case_{number}" for number in numbers}
    names = {case.attrib["name"] for case in tests}
    failed = sum(case.find("failure") is not None or case.find("error") is not None for case in tests)
    skipped = sum(case.find("skipped") is not None for case in tests)
    print(f"{Path(path).name}: {len(tests)} tests, {failed} failed, {skipped} skipped")
    if root.tag != "testsuites" or names != expected or len(tests) != len(expected) or failed or skipped:
        raise ValueError(f"{path}: expected {sorted(expected)}, found {sorted(names)}")
    return len(tests)


def check_vm_reports(reports):
    groups = {
        "single-boot": "10 18 25 30 31",
        "single": "01 02 05 12 13 14 19 21 23 24 26 34 37 38",
        "dual-managed": "42",
        "dual": "39 40 43 44 45 52 54 56 58 60 63 64 65",
    }
    count = int((reports / "unittest.count").read_text())
    if count != 17:
        raise ValueError(f"Expected 17 unittest cases, found {count}")
    for group, numbers in groups.items():
        count += check_pytest_report(reports / f"{group}.xml", numbers.split())
    return count


if __name__ == "__main__":
    try:
        passed = check_report(sys.argv[1], {"Artifact": 24, "Stubbed": 67})
        passed += check_report(sys.argv[2], {"RealEnv": 2})
        print(f"GoogleTest nightly: {passed} passed, 0 failed, 0 skipped")
        if len(sys.argv) > 3:
            passed += check_vm_reports(Path(sys.argv[3]))
            print(f"Nightly: {passed} passed, 0 failed, 0 skipped")
    except (OSError, ValueError, ElementTree.ParseError) as error:
        sys.exit(str(error))
