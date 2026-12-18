#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${VIRTRUST_ARTIFACT_DIR:?Set the Virtrust install prefix}"
: "${VIRTRUST_TEST_BUILD_DIR:?Set the auto_test build directory}"

if [[ ${1:-} == --install-deps ]]; then
    shift
    case $(uname -m) in
        x86_64) firmware=edk2-ovmf ;;
        aarch64) firmware=edk2-aarch64 ;;
        *) echo "Unsupported nightly architecture: $(uname -m)" >&2; exit 1 ;;
    esac
    packages=()
    for package in qemu openssh-clients openssh-server python3 python3-pytest libxml2-devel \
                   kernel libguestfs libguestfs-devel virt-install "$firmware" curl xz; do
        if ! rpm -q "$package" >/dev/null; then packages+=("$package"); fi
    done
    if (( ${#packages[@]} )); then
        options=(-y --disablerepo='*' --enablerepo=OS,everything,EPOL,update
                 --setopt=keepcache=True --setopt=install_weak_deps=False --setopt=retries=3)
        dnf "${options[@]}" install "${packages[@]}" ||
            dnf --cacheonly "${options[@]}" install "${packages[@]}"
    fi
fi
if (( $# )); then
    echo "Usage: bash $0 [--install-deps]" >&2
    exit 2
fi

reports=$(realpath "$VIRTRUST_TEST_BUILD_DIR")/nightly
mkdir -p "$reports"
rm -f "$reports"/{l0-l1,l2,single,single-boot,dual,dual-managed}.xml "$reports/unittest.count"
# The L0/L1 runner overlays /tmp. Keep its XML on a shared path until it exits.
work=$(mktemp -d /var/tmp/virtrust-nightly.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
status=0
VIRTRUST_TEST_MODE=stub VIRTRUST_TEST_BIOS_VERSION=7.12 \
    env -u LD_LIBRARY_PATH bash "$here/run_isolated.sh" \
    --gtest_filter='Artifact*:Stubbed*' --gtest_output="xml:$work/l0-l1.xml" || status=1
if [[ -f $work/l0-l1.xml ]]; then
    mv "$work/l0-l1.xml" "$reports/l0-l1.xml"
fi
python3 -B "$here/run_python_tests.py" --count-file "$reports/unittest.count" || status=1
bash "$here/l2/run_l2_mock.sh" "$reports/l2.xml" || status=1
bash "$here/vm/run_vm_nightly.sh" "$reports" || status=1
python3 "$here/check_nightly_reports.py" "$reports/l0-l1.xml" "$reports/l2.xml" "$reports" || status=1
exit "$status"
