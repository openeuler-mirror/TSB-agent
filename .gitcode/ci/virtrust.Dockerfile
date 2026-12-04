FROM openeuler/openeuler:24.03-lts-sp3
RUN dnf -y --disablerepo=debuginfo,source,update-source install \
      git gcc-c++ cmake make libboundscheck rapidjson-devel openssl-devel \
      fmt-devel spdlog-devel grpc-devel grpc-plugins protobuf-devel protobuf-compiler \
      gtest-devel libvirt-devel libvirt-daemon libvirt-daemon-driver-qemu \
      libvirt-client openssl util-linux pkgconf \
    && dnf clean all
