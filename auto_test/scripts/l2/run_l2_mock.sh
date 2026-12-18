#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
scripts_dir=$(cd "$here/.." && pwd)
auto_test_dir=$(cd "$scripts_dir/.." && pwd)
: "${VIRTRUST_ARTIFACT_DIR:?Set the Virtrust install prefix}"
: "${VIRTRUST_TEST_BUILD_DIR:?Set the auto_test build directory}"
: "${1:?Pass the path for the L2 GoogleTest XML report}"
VIRTRUST_ARTIFACT_DIR=$(realpath "$VIRTRUST_ARTIFACT_DIR")
VIRTRUST_TEST_BUILD_DIR=$(realpath "$VIRTRUST_TEST_BUILD_DIR")
L2_REPORT=$(realpath -m "$1")
export VIRTRUST_ARTIFACT_DIR VIRTRUST_TEST_BUILD_DIR L2_REPORT
mkdir -p "$(dirname "$L2_REPORT")"
if [[ $(id -u) != 0 ]]; then
    echo 'The L2 container runner requires root and mount namespace permissions.' >&2
    exit 1
fi

umask 077
work=$(mktemp -d)
export L2_WORK=$work
dest_pid=
source_pid=
cleanup() {
    local status=$?
    local pid
    for pid in "$source_pid" "$dest_pid"; do
        if [[ -n $pid ]]; then
            # Killing the unshare parent activates --kill-child for the namespace init.
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if (( status != 0 )); then
        for log in "$work"/{source,destination}/{libvirtd,sshd,peer,log/virtrustd}.log; do
            if [[ -s $log ]]; then tail -n 30 "$log" >&2; fi
        done
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

export L2_SOURCE_IP=127.0.0.1 L2_DEST_IP=127.0.0.2
export L2_VM_NAME=virtrust-l2-test
L2_VM_UUID=$(cat /proc/sys/kernel/random/uuid)
export L2_VM_UUID
ports=$(python3 - <<'PY'
import socket

sockets = [socket.socket() for _ in range(3)]
for sock in sockets:
    sock.bind(("0.0.0.0", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
read -r L2_RPC_PORT L2_LIBVIRT_PORT L2_SSH_PORT <<< "$ports"
export L2_RPC_PORT L2_LIBVIRT_PORT L2_SSH_PORT

if [[ -x /usr/libexec/qemu-kvm ]]; then
    emulator=/usr/libexec/qemu-kvm
else
    emulator=$(command -v "qemu-system-$(uname -m)")
fi
cat > "$work/domain.xml" <<EOF
<domain type='qemu'>
  <name>$L2_VM_NAME</name><uuid>$L2_VM_UUID</uuid>
  <memory unit='MiB'>64</memory><vcpu>1</vcpu>
  <os><type arch='$(uname -m)'>hvm</type></os>
  <devices><emulator>$emulator</emulator></devices>
</domain>
EOF

if ! bash "$scripts_dir/gen_test_certs.sh" "$work" "IP:$L2_SOURCE_IP,IP:$L2_DEST_IP" > "$work/cert.log" 2>&1; then
    cat "$work/cert.log" >&2
    exit 1
fi
ssh-keygen -q -t ed25519 -N '' -f "$work/ssh-host"
ssh-keygen -q -t ed25519 -N '' -f "$work/ssh-client"
printf '[%s]:%s %s\n' "$L2_DEST_IP" "$L2_SSH_PORT" "$(cut -d ' ' -f 1,2 "$work/ssh-host.pub")" \
    > "$work/known_hosts"
cat > "$work/ssh_config" <<EOF
Host virtrust-l2-destination
    HostName $L2_DEST_IP
    Port $L2_SSH_PORT
    User root
    BatchMode yes
    IdentitiesOnly yes
    IdentityFile "$work/ssh-client"
    UserKnownHostsFile "$work/known_hosts"
    StrictHostKeyChecking yes
EOF

# Use the independently built, file-backed TSB mock from the Virtrust install.
c++ -std=c++17 -I"$auto_test_dir/cpp/stub_libs" "$auto_test_dir/cpp/tools/seed_mock_vroot.cpp" \
    -L"$VIRTRUST_ARTIFACT_DIR/lib64" -linterfac -o "$work/seed_mock_vroot"
namespace=(unshare --mount --propagation private --pid --fork --kill-child --mount-proc
           python3 "$here/l2_namespace_init.py" bash "$here/start_l2_node.sh")
"${namespace[@]}" destination &
dest_pid=$!
for ((attempt = 0; attempt < 150; ++attempt)); do
    if [[ -f $work/destination/ready ]]; then break; fi
    if ! kill -0 "$dest_pid" 2>/dev/null; then break; fi
    sleep 0.2
done
if [[ ! -f $work/destination/ready ]]; then
    echo 'L2 destination failed to start.' >&2
    exit 1
fi
"${namespace[@]}" source &
source_pid=$!
status=0
wait "$source_pid" || status=$?
source_pid=
exit "$status"
