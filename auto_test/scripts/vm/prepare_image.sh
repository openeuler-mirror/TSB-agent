#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
: "${VM_WORK:?Missing private VM work directory}"
arch=$(uname -m)
case $arch in
    x86_64)
        digest=fff27c52fd7b9921d46c11215488737162a86e91819de2bf5a75743fabd1291f
        raw_digest=3f1c7ef7a553db3137ed3b9b45294d52869c3bb63c1d30aa3b66bbe02ee2ce89
        ;;
    aarch64)
        digest=b645f8cfd922cb49078d06792081e4e54efbbb17977774f38aee817b4c2b3ece
        raw_digest=${VIRTRUST_VM_BASE_SHA256:-}
        ;;
    *) echo "Unsupported VM architecture: $arch" >&2; exit 1 ;;
esac
name=openEuler-24.03-LTS-SP3-$arch.qcow2
base=${VIRTRUST_VM_BASE_IMAGE:-$here/../../build/guest-images/$name}
if [[ -f $base ]]; then
    [[ $raw_digest =~ ^[0-9a-f]{64}$ ]] || {
        echo "Set VIRTRUST_VM_BASE_SHA256 for a pre-extracted ARM64 image" >&2
        exit 1
    }
    cp --reflink=auto "$base" "$VM_WORK/base.qcow2"
elif [[ -n ${VIRTRUST_VM_BASE_IMAGE:-} ]]; then
    echo "Missing guest image: $base" >&2
    exit 1
else
    archive=$base.xz
    if [[ -f $archive ]]; then
        echo "$digest  $archive" | sha256sum -c -
    else
        cache=${VIRTRUST_VM_IMAGE_CACHE:-$VM_WORK}
        mkdir -p "$cache"
        archive=$cache/$name.xz
        if [[ -f $archive ]] && echo "$digest  $archive" | sha256sum -c -; then
            echo "Using verified VM image cache: $archive"
        else
            echo "Downloading VM image: $name.xz"
            # Keep incomplete downloads private until verified, even across concurrent jobs.
            partial=$(mktemp "$cache/.$name.XXXXXXXX")
            trap 'rm -f -- "$partial"' EXIT
            curl --fail --location --retry 3 --connect-timeout 30 --speed-limit 1024 --speed-time 90 \
                -o "$partial" "https://dl-cdn.openeuler.openatom.cn/openEuler-24.03-LTS-SP3/virtual_machine_img/$arch/$name.xz"
            echo "$digest  $partial" | sha256sum -c -
            mv -fT -- "$partial" "$archive"
            trap - EXIT
        fi
    fi
    xz -dc "$archive" >"$VM_WORK/base.qcow2"
fi
if [[ -n $raw_digest ]]; then
    echo "$raw_digest  $VM_WORK/base.qcow2" | sha256sum -c -
fi
chmod 444 "$VM_WORK/base.qcow2"
