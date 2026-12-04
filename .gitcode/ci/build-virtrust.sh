#!/usr/bin/env bash
set -euo pipefail

build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
prefix="$build_dir/install"

cmake -S virtrust -B "$build_dir/build" \
    -DBUILD_TEST=OFF -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib64
cmake --build "$build_dir/build" --parallel 4
cmake --install "$build_dir/build"

test -x "$prefix/bin/libvirtrustd"
test -x "$prefix/bin/virtrust-sh"
test -s "$prefix/lib64/libvirtrust-shared.so"
test -s "$prefix/include/virtrust/link/migration_result.h"
printf '#include <virtrust/api/domain.h>\n' |
    c++ -std=c++17 -I"$prefix/include" -x c++ -fsyntax-only -

test_build="$build_dir/auto-test"
cmake -S auto_test -B "$test_build" -DVIRTRUST_ARTIFACT_DIR="$prefix"
cmake --build "$test_build" --parallel 4

mkdir -p /run/libvirt /var/log/libvirt
libvirtd -d
for ((attempt = 0; attempt < 50; ++attempt)); do
    if virsh -c qemu:///session list >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done
virsh -c qemu:///session list >/dev/null

export VIRTRUST_ARTIFACT_DIR="$prefix"
export VIRTRUST_TEST_BUILD_DIR="$test_build"
export VIRTRUST_TEST_MODE=stub
env -u LD_LIBRARY_PATH bash auto_test/scripts/run_isolated.sh
