#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${VIRTRUST_ARTIFACT_DIR:?Missing Virtrust install prefix}"
VM_REPORTS=$(realpath "${1:?Missing nightly report directory}")
[[ $(id -u) == 0 && $(uname -m) =~ ^(x86_64|aarch64)$ && -f /.dockerenv ]] || {
    echo 'VM nightly requires an x86_64 or aarch64 Docker container running as root.' >&2
    exit 1
}
VM_WORK=$(mktemp -d /var/tmp/virtrust-vm.XXXXXXXX)
export VM_REPORTS VM_WORK
destination=
cleanup() {
    if [[ -n $destination ]]; then
        kill -KILL "$destination" 2>/dev/null || true
        wait "$destination" 2>/dev/null || true
    fi
    rm -rf -- "$VM_WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
chmod 711 "$VM_WORK"
mkdir "$VM_WORK"/{single,source,destination,shared}
chmod 755 "$VM_WORK"/{single,source,destination,shared}
umask 077
bash "$here/prepare_image.sh"
export VM_ACCEL=qemu
if [[ -c /dev/kvm && -w /dev/kvm ]]; then VM_ACCEL=kvm; fi
echo "VM nightly virt-type: $VM_ACCEL"
bash "$here/../gen_test_certs.sh" "$VM_WORK" IP:127.0.0.1,IP:127.0.0.2 >"$VM_WORK/cert.log" 2>&1
ports=$(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(3)]
for sock in sockets:
    sock.bind(("0.0.0.0", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
read -r VM_RPC_PORT VM_TLS_PORT VM_SSH_PORT <<< "$ports"
export VM_RPC_PORT VM_TLS_PORT VM_SSH_PORT
for key in host client; do
    ssh-keygen -q -t ed25519 -N '' -f "$VM_WORK/ssh-$key"
done
echo "[127.0.0.2]:$VM_SSH_PORT $(cut -d ' ' -f1,2 "$VM_WORK/ssh-host.pub")" >"$VM_WORK/known_hosts"
cat >"$VM_WORK/ssh_config" <<CONF
Host 127.0.0.2
    Port $VM_SSH_PORT
    IdentityFile $VM_WORK/ssh-client
    UserKnownHostsFile $VM_WORK/known_hosts
    BatchMode yes
    IdentitiesOnly yes
    StrictHostKeyChecking yes
CONF
umask 022
# 仅把本轮生成的本地地址、证书路径和构建参数传给节点，避免继承外部迁移目标。
namespace=(env -i PATH="$PATH" HOME=/root LANG=C.UTF-8
           VIRTRUST_ARTIFACT_DIR="$(realpath "$VIRTRUST_ARTIFACT_DIR")"
           VM_WORK="$VM_WORK" VM_REPORTS="$VM_REPORTS" VM_ACCEL="$VM_ACCEL"
           VM_RPC_PORT="$VM_RPC_PORT" VM_TLS_PORT="$VM_TLS_PORT" VM_SSH_PORT="$VM_SSH_PORT"
           unshare --mount --uts --propagation private --pid --fork --kill-child --mount-proc
           python3 "$here/../l2/l2_namespace_init.py" bash "$here/start_node.sh")
status=0
"${namespace[@]}" single || status=1
"${namespace[@]}" destination &
destination=$!
for ((i=0; i<300; ++i)); do
    if [[ -f $VM_WORK/destination/ready ]]; then break; fi
    kill -0 "$destination" || exit 1
    sleep 0.2
done
[[ -f $VM_WORK/destination/ready ]] || { echo 'Destination not ready' >&2; exit 1; }
"${namespace[@]}" source || status=1
exit "$status"
