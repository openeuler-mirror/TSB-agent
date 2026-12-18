#!/usr/bin/env bash
# 仅由 run_vm_nightly.sh 在私有 PID、UTS 和挂载命名空间内启动。
set -euo pipefail
role=$1
node=$VM_WORK/$role
prefix=$VIRTRUST_ARTIFACT_DIR
scripts=$(cd "$(dirname "$0")/.." && pwd)
[[ $$ == 2 && -d $node ]] || exit 1
python3 -c 'import socket, sys; socket.sethostname("vm-" + sys.argv[1])' "$role"
mount -t tmpfs -o mode=0755 tmpfs /run
export VIRTRUST_TEST_BIOS_VERSION=7.12
source "$scripts/mount_test_bios.sh"

# 配置和动态库使用临时写层，虚机磁盘使用容器磁盘空间。
for path in /etc /usr/lib64 /usr/bin /var/cache/libvirt; do
    upper=/run/overlay-${path##*/}
    mkdir "$upper" "$upper-work"
    mount -t overlay overlay -o "lowerdir=$path,upperdir=$upper,workdir=$upper-work" "$path"
done
mkdir -p "$node/log/libvirt" "$node/state/images" /etc/virtrust
mount --bind "$node/log" /var/log
mount --bind "$node/state" /var/lib/libvirt
mount -t tmpfs -o mode=0755 tmpfs /etc/virtrust
mount -t tmpfs -o mode=0755 tmpfs /etc/libvirt/qemu
mkdir -p /run/{libvirt,sshd} /etc/pki/{CA,libvirt/private}
cp -a "$prefix"/lib64/libinterfac.so* /usr/lib64/
install -m755 "$prefix/lib64/libvirtrust-shared.so" /usr/lib64/
install -m755 "$prefix/bin/virtrust-sh" /usr/bin/
export VIRTRUST_VM_BASE_IMAGE=/var/lib/libvirt/images/base.qcow2
touch "$VIRTRUST_VM_BASE_IMAGE"
mount --bind "$VM_WORK/base.qcow2" "$VIRTRUST_VM_BASE_IMAGE"
mount -o remount,bind,ro "$VIRTRUST_VM_BASE_IMAGE"

# 容器不向 libvirt 委派 cgroup，也不允许它单独管理挂载命名空间。
cat >/etc/libvirt/qemu.conf <<CONF
security_driver = "none"
remember_owner = 0
namespaces = []
cgroup_controllers = []
CONF
if [[ $VM_ACCEL == kvm ]]; then
    gid=$(stat -c %g /dev/kvm)
    getent group "$gid" >/dev/null || groupadd -g "$gid" vm-kvm
    usermod -aG "$gid" qemu
fi
virtlogd -d
virtlockd -d
echo "host_uuid = \"$(cat /proc/sys/kernel/random/uuid)\"" >"$node/libvirtd.conf"
if [[ $role == destination ]]; then
    ip=127.0.0.2
    cert=server
else
    ip=127.0.0.1
    cert=client
fi
install -m644 "$VM_WORK/ca.pem" /etc/pki/CA/cacert.pem
install -m644 "$VM_WORK/$cert.pem" "/etc/pki/libvirt/${cert}cert.pem"
install -m600 "$VM_WORK/$cert.key" "/etc/pki/libvirt/private/${cert}key.pem"
install -m644 "$VM_WORK/ca.pem" /etc/virtrust/
install -m644 "$VM_WORK/$cert.pem" /etc/virtrust/node.pem
install -m600 "$VM_WORK/$cert.key" /etc/virtrust/node.key
cat >/etc/virtrust/config.json <<CONF
{"ip":"$ip","port":$VM_RPC_PORT,"caPath":"/etc/virtrust/ca.pem",
 "certPath":"/etc/virtrust/node.pem","skPath":"/etc/virtrust/node.key"}
CONF
if [[ $role == destination ]]; then
    cat >>"$node/libvirtd.conf" <<CONF
log_outputs = "3:file:$node/libvirtd.log"
listen_addr = "$ip"
listen_tls = 1
tls_port = "$VM_TLS_PORT"
listen_tcp = 0
auth_tls = "none"
CONF
    libvirtd --listen -d -f "$node/libvirtd.conf" || { tail -30 "$node/libvirtd.log" >&2; exit 1; }
    install -m600 "$VM_WORK/ssh-client.pub" /etc/virtrust/authorized_keys
    cat >"$node/sshd_config" <<CONF
ListenAddress $ip
Port $VM_SSH_PORT
HostKey $VM_WORK/ssh-host
AuthorizedKeysFile /etc/virtrust/authorized_keys
AllowUsers root
PermitRootLogin prohibit-password
PasswordAuthentication no
UsePAM yes
DisableForwarding yes
Subsystem sftp internal-sftp
CONF
    /usr/sbin/sshd -f "$node/sshd_config" -E "$node/sshd.log"
else
    libvirtd -d -f "$node/libvirtd.conf"
fi
virsh -c qemu:///system domcapabilities >"$node/caps.xml"
start_daemon() {
    "$prefix/bin/libvirtrustd" --config /etc/virtrust/config.json >"$node/daemon.log" 2>&1 &
    daemon=$!
    for ((i=0; i<100; ++i)); do
        [[ -S /run/virtrust/rpc.sock ]] && return 0
        kill -0 "$daemon" || return 1
        sleep 0.2
    done
    return 1
}
if [[ $role == destination ]]; then
    start_daemon
    touch "$node/ready"
    wait "$daemon"
    exit
fi
source "$scripts/vm/run_cases.sh"
