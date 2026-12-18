#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
scripts_dir=$(cd "$here/.." && pwd)
role=$1
node=$L2_WORK/$role
prefix=$VIRTRUST_ARTIFACT_DIR
mkdir -p "$node"

overlay() {
    local path=$1 name=$2
    local upper=/run/l2-overlays/$name-upper work=/run/l2-overlays/$name-work
    mkdir "$upper" "$work"
    chmod --reference="$path" "$upper"
    mount -t overlay overlay -o "lowerdir=$path,upperdir=$upper,workdir=$work" "$path"
}

mount -t tmpfs -o mode=0755 tmpfs /run
mkdir /run/l2-overlays
mkdir -m 0755 "$node/log" "$node/log/libvirt"
mount --bind "$node/log" /var/log
overlay /etc etc
overlay /usr/lib64 lib
overlay /var/lib/libvirt libvirt-state
overlay /var/cache/libvirt libvirt-cache
mkdir -p /run/libvirt /run/sshd /etc/pki/CA /etc/pki/libvirt/private /etc/virtrust
# State for this node must start empty, including if the base image has a test VRoot.
mount -t tmpfs -o mode=0755 tmpfs /etc/virtrust
rm -f /etc/libvirt/qemu/networks/autostart/default.xml
cp -a "$prefix/lib64/"libinterfac.so* /usr/lib64/
install -m 755 "$prefix/lib64/libvirtrust-shared.so" /usr/lib64/libvirtrust-shared.so
install -m 644 "$L2_WORK/ca.pem" /etc/pki/CA/cacert.pem
if [[ $role == destination ]]; then
    ip=$L2_DEST_IP
    cert=server
else
    ip=$L2_SOURCE_IP
    cert=client
fi
install -m 644 "$L2_WORK/$cert.pem" "/etc/pki/libvirt/${cert}cert.pem"
install -m 600 "$L2_WORK/$cert.key" "/etc/pki/libvirt/private/${cert}key.pem"
# virsh on the source presents the client certificate to the destination libvirt.
install -m 644 "$L2_WORK/ca.pem" /etc/virtrust/ca.pem
install -m 644 "$L2_WORK/$cert.pem" /etc/virtrust/node.pem
install -m 600 "$L2_WORK/$cert.key" /etc/virtrust/node.key
cat > /etc/virtrust/config.json <<EOF
{"ip":"$ip","port":$L2_RPC_PORT,"caPath":"/etc/virtrust/ca.pem",
 "certPath":"/etc/virtrust/node.pem","skPath":"/etc/virtrust/node.key"}
EOF
cat > "$node/libvirtd.conf" <<EOF
host_uuid = "$(cat /proc/sys/kernel/random/uuid)"
listen_addr = "$ip"
listen_tls = 1
tls_port = "$L2_LIBVIRT_PORT"
listen_tcp = 0
auth_tls = "none"
log_outputs = "1:file:$node/libvirtd.log"
EOF

virtlogd -d
virtlockd -d
if [[ $role == destination ]]; then
    libvirtd --listen -d -f "$node/libvirtd.conf"
    overlay /usr/bin bin
    install -m 755 "$prefix/bin/virtrust-sh" /usr/bin/virtrust-sh
    install -m 600 "$L2_WORK/ssh-client.pub" /etc/virtrust/authorized_keys
    install -m 600 "$L2_WORK/ssh-host" /etc/virtrust/ssh-host
    cat > "$node/sshd_config" <<EOF
ListenAddress $L2_DEST_IP
Port $L2_SSH_PORT
HostKey /etc/virtrust/ssh-host
AuthorizedKeysFile /etc/virtrust/authorized_keys
AllowUsers root
PermitRootLogin prohibit-password
PasswordAuthentication no
UsePAM yes
DisableForwarding yes
EOF
    /usr/sbin/sshd -f "$node/sshd_config" -E "$node/sshd.log"
    "$prefix/bin/libvirtrustd" --config /etc/virtrust/config.json > "$node/peer.log" 2>&1 &
    peer=$!
    for ((attempt = 0; attempt < 75; ++attempt)); do
        if [[ -S /run/virtrust/rpc.sock ]]; then
            touch "$node/ready"
            wait "$peer"
            exit
        fi
        kill -0 "$peer" 2>/dev/null || exit 1
        sleep 0.2
    done
    echo 'Timed out waiting for the L2 destination daemon.' >&2
    exit 1
fi

libvirtd -d -f "$node/libvirtd.conf"
timeout 120 virsh -c qemu:///system define "$L2_WORK/domain.xml"
"$L2_WORK/seed_mock_vroot" "$L2_VM_NAME" "$L2_VM_UUID"
export VIRTRUST_TEST_MODE=real
export VIRTRUST_REAL_SOURCE_URI=qemu:///system
export VIRTRUST_REAL_DEST_URI="qemu+tls://$L2_DEST_IP:$L2_LIBVIRT_PORT/system"
export VIRTRUST_REAL_CONFIG=/etc/virtrust/config.json
export VIRTRUST_REAL_VM_NAME=$L2_VM_NAME VIRTRUST_REAL_VM_UUID=$L2_VM_UUID
export VIRTRUST_REAL_DEST_SSH=virtrust-l2-destination
export VIRTRUST_REAL_DEST_SSH_CONFIG="$L2_WORK/ssh_config"
exec bash "$scripts_dir/run_isolated.sh" --no-isolate --gtest_filter='RealEnv*' --gtest_output="xml:$L2_REPORT"
