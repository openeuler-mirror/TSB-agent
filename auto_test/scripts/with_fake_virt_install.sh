#!/usr/bin/env bash
set -euo pipefail
fake=$1
shift
if cmp -s "$fake" /usr/bin/virt-install; then
    exec "$@"
fi
exec unshare -m --propagation private bash -s -- "$fake" "$@" <<'INNER'
set -euo pipefail
fake=$1
shift
tmp=$(mktemp -d)
trap 'umount "$tmp" 2>/dev/null || true; rmdir "$tmp"' EXIT
if [[ ! -e /usr/bin/virt-install ]]; then
    mount -t tmpfs tmpfs "$tmp"
    mkdir "$tmp/upper" "$tmp/work"
    mount -t overlay overlay -o "lowerdir=/usr/bin,upperdir=$tmp/upper,workdir=$tmp/work" /usr/bin
    touch /usr/bin/virt-install
fi
mount --bind "$fake" /usr/bin/virt-install
"$@"
INNER
