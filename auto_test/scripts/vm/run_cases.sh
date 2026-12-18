# 在节点内按固件和守护进程要求分组。42 和 34 必须自行管理守护进程。
export VIRTRUST_INCLUDE_LOCAL_INTERFAC=1 PYTHONDONTWRITEBYTECODE=1
export VIRTRUST_VM_PREFIX=nightly- VIRTRUST_VM_OS_VARIANT=generic
if [[ $(uname -m) == aarch64 ]]; then
    export VIRTRUST_VM_LOADER=/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw
    export VIRTRUST_VM_NVRAM_TEMPLATE=/usr/share/edk2/aarch64/vars-template-pflash.raw
else
    export VIRTRUST_VM_LOADER=/usr/share/edk2/ovmf/OVMF_CODE.fd
    export VIRTRUST_VM_NVRAM_TEMPLATE=/usr/share/edk2/ovmf/OVMF_VARS.fd
fi
for firmware in "$VIRTRUST_VM_LOADER" "$VIRTRUST_VM_NVRAM_TEMPLATE"; do
    [[ -s $firmware ]] || { echo "Missing firmware: $firmware" >&2; exit 1; }
done
export VIRTRUST_VM_EXTRA_CREATE_ARGS="--network none --graphics none"
export VIRTRUST_VM_VIRT_TYPE=$VM_ACCEL
status=0
run_cases() {
    local label=$1
    shift
    python3 -B "$scripts/run_vm_management_tests.py" -p no:cacheprovider -v -rs --tb=short \
        --durations=10 --junitxml="$VM_REPORTS/$label.xml" "$@" || status=1
}
if [[ $role == single ]]; then
    export VIRTRUST_TEST_LIBVIRTD_CONFIG="$node/libvirtd.conf"
    normal='case_10 or case_18 or case_25 or case_30 or case_31'
    boot="loader=$VIRTRUST_VM_LOADER,loader.readonly=yes,loader.type=pflash,nvram.template=$VIRTRUST_VM_NVRAM_TEMPLATE"
    VIRTRUST_VM_EXTRA_CREATE_ARGS="$VIRTRUST_VM_EXTRA_CREATE_ARGS --boot $boot" \
        run_cases single-boot -m single_node -k "$normal"
    run_cases single -m single_node -k "not ($normal)"
else
    export VIRTRUST_DEST_HOST=127.0.0.2 VIRTRUST_DEST_PORT=$VM_TLS_PORT
    export VIRTRUST_DEST_SSH_CONFIG=$VM_WORK/ssh_config VIRTRUST_VM_SHARED_DIR=$VM_WORK/shared
    virsh -c "qemu+tls://127.0.0.2:$VM_TLS_PORT/system" list --all
    ssh -F "$VM_WORK/ssh_config" root@127.0.0.2 true
    run_cases dual-managed -m dual_node -k case_42
    start_daemon
    run_cases dual -m dual_node -k 'not case_42'
fi
exit "$status"
