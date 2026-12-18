if [[ -n ${VIRTRUST_TEST_BIOS_VERSION:-} ]]; then
    mkdir -m 0755 /run/test-dmi /run/test-dmi/id
    bios_fixture=/run/test-dmi/id/bios_version
    printf '%s\n' "$VIRTRUST_TEST_BIOS_VERSION" > "$bios_fixture"
    chmod 0444 "$bios_fixture"
    if [[ -f /sys/class/dmi/id/bios_version ]]; then
        mount --bind "$bios_fixture" /sys/class/dmi/id/bios_version
    else
        # Keep the existing sysfs class entries resolvable on images without DMI.
        mkdir -m 0755 /run/test-sys /run/test-sys-class
        mount --bind /sys /run/test-sys
        for entry in /run/test-sys/class/*; do
            if [[ ${entry##*/} != dmi ]]; then
                ln -s "$entry" "/run/test-sys-class/${entry##*/}"
            fi
        done
        ln -s /run/test-dmi /run/test-sys-class/dmi
        mount --bind /run/test-sys-class /sys/class
    fi
fi
