#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
if [[ ${1:-} == --no-isolate ]]; then
    shift
    exec "${VIRTRUST_TEST_BUILD_DIR:-$here/build}/artifact_tests" "$@"
fi
exec unshare -m --propagation private bash -s -- "$0" --no-isolate "$@" <<'INNER'
set -euo pipefail
original=$(mktemp -d)
tmp_mounted=false
cleanup() {
    if "$tmp_mounted"; then umount /tmp; fi
    umount "$original" 2>/dev/null || true
    rmdir "$original"
}
trap cleanup EXIT
mount --bind /run "$original"
mount -t tmpfs -o mode=0755 tmpfs /run
if [[ -d "$original/libvirt" ]]; then
    mkdir /run/libvirt
    mount --bind "$original/libvirt" /run/libvirt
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
