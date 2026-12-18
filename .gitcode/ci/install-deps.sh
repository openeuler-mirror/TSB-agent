#!/usr/bin/env bash
set -eu
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-openEuler
packages=(
  git gcc-c++ cmake make libboundscheck rapidjson-devel openssl-devel
  fmt-devel spdlog-devel grpc-devel grpc-plugins protobuf-devel protobuf-compiler
  gtest-devel libvirt-devel libvirt-daemon libvirt-daemon-driver-qemu
  libvirt-client openssl util-linux pkgconf
)
options=(
  -y --disablerepo='*' --enablerepo=OS,everything,EPOL,update
  --setopt=keepcache=True --setopt=max_parallel_downloads=6
  --setopt=install_weak_deps=False --setopt=retries=3
)
for delay in 10 30; do
  if dnf "${options[@]}" install "${packages[@]}"; then exit 0; fi
  echo "Online install failed; trying cached packages."
  if dnf --cacheonly "${options[@]}" install "${packages[@]}"; then exit 0; fi
  echo "Retrying in ${delay}s."
  sleep "$delay"
done
dnf "${options[@]}" install "${packages[@]}"
