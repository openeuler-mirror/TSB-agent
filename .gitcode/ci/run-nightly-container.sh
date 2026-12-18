#!/usr/bin/env bash
set -euo pipefail

# Job-level container images are pulled by GitCode before any step can run.
cd "$(dirname "$0")/../.."
case $(uname -m) in
    aarch64) arch=arm64 ;;
    x86_64) arch=amd64 ;;
    *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
docker info >/dev/null
image=openeuler/openeuler:24.03-lts-sp3
if ! actual=$(docker image inspect --format '{{.Architecture}}' "$image"); then
    echo "Required local image unavailable: $image (pull disabled)" >&2
    exit 1
fi
if [[ $actual != "$arch" ]]; then
    echo "Local image $image has architecture $actual, expected $arch" >&2
    exit 1
fi

echo "Using local image $image ($arch), pull disabled"
git archive HEAD -- .gitcode/ci virtrust auto_test |
    docker run --rm -i --pull=never --cap-add=SYS_ADMIN --device=/dev/kvm \
        -v tsb-agent-dnf-sp3:/var/cache/dnf \
        -v tsb-agent-guest-images:/var/cache/virtrust-images \
        -e VIRTRUST_VM_IMAGE_CACHE=/var/cache/virtrust-images \
        -w /workspace "$image" bash -ec '
            tar -xf -
            bash .gitcode/ci/install-deps.sh
            exec bash .gitcode/ci/build-virtrust.sh
        '
