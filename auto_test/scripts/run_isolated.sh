#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
# The nightly build invokes this entry point without GoogleTest arguments.
if [[ $# == 0 && ${VIRTRUST_TEST_MODE:-} == stub && -n ${VIRTRUST_ARTIFACT_DIR:-} &&
      -n ${VIRTRUST_TEST_BUILD_DIR:-} && -f /.dockerenv ]]; then
    exec bash "$here/scripts/run_nightly.sh" --install-deps
fi
if [[ ${1:-} == --no-isolate ]]; then
    shift
    exec "${VIRTRUST_TEST_BUILD_DIR:-$here/build}/artifact_tests" "$@"
fi
exec unshare -m --propagation private bash -s -- "$0" --no-isolate "$@" <<'INNER'
set -euo pipefail
original=$(mktemp -d)
tmp_mounted=false
qemu_overlay_mounted=false
libvirt_overlay_mounted=false
qemu_lower_mounted=false
libvirt_lower_mounted=false
cleanup() {
    if "$qemu_overlay_mounted"; then umount /etc/libvirt/qemu 2>/dev/null || true; fi
    if "$libvirt_overlay_mounted"; then umount /etc/libvirt 2>/dev/null || true; fi
    if "$qemu_lower_mounted"; then umount /run/test-qemu-lower 2>/dev/null || true; fi
    if "$libvirt_lower_mounted"; then umount /run/test-libvirt-lower 2>/dev/null || true; fi
    if "$tmp_mounted"; then umount /tmp 2>/dev/null || true; fi
    umount "$original" 2>/dev/null || true
    rmdir "$original" 2>/dev/null || true
}
trap cleanup EXIT
mount --bind /run "$original"
mount -t tmpfs -o mode=0755 tmpfs /run
if [[ -d "$original/libvirt" ]]; then
    mkdir /run/libvirt
    mount --bind "$original/libvirt" /run/libvirt
fi
# The trusted VM start tests read DMI even when libvirt and guestfs are stubbed.
source "$(dirname "$1")/mount_test_bios.sh"
# DomainStart reads guest XML from /etc/libvirt/qemu. Give that path a private
# upper layer so test fixtures can create XML without writing into the host.
if [[ -d /etc/libvirt/qemu && ! -L /etc/libvirt/qemu ]]; then
    mkdir /run/test-qemu-lower /run/test-qemu-upper /run/test-qemu-work
    mount --bind /etc/libvirt/qemu /run/test-qemu-lower
    qemu_lower_mounted=true
    mount --make-private /run/test-qemu-lower
    mount -t overlay overlay -o lowerdir=/run/test-qemu-lower,upperdir=/run/test-qemu-upper,workdir=/run/test-qemu-work /etc/libvirt/qemu
    qemu_overlay_mounted=true
elif [[ -d /etc/libvirt && ! -L /etc/libvirt ]]; then
    # Some minimal images create qemu/ only when the first guest is defined.
    # Overlay the parent to keep that creation private too.
    mkdir /run/test-libvirt-lower /run/test-libvirt-upper /run/test-libvirt-work
    mount --bind /etc/libvirt /run/test-libvirt-lower
    libvirt_lower_mounted=true
    mount --make-private /run/test-libvirt-lower
    mount -t overlay overlay -o lowerdir=/run/test-libvirt-lower,upperdir=/run/test-libvirt-upper,workdir=/run/test-libvirt-work /etc/libvirt
    libvirt_overlay_mounted=true
    if [[ -L /etc/libvirt/qemu ]]; then
        unlink /etc/libvirt/qemu
    fi
    mkdir -p /etc/libvirt/qemu
fi
# Keep build paths under /tmp visible while giving the legacy business lock
# and temporary files a private writable layer.
mkdir /run/test-tmp-upper /run/test-tmp-work
mount -t overlay overlay -o lowerdir=/tmp,upperdir=/run/test-tmp-upper,workdir=/run/test-tmp-work /tmp
tmp_mounted=true
rm -f /tmp/virtrust-start.lock
mount -t tmpfs -o mode=0755 tmpfs /var/log
"$@"
INNER
