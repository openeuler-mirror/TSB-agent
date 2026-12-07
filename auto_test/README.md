# virtrust 产物黑盒测试

GoogleTest 注册 58 项用例。23 项 `Artifact*` 覆盖配置、生命周期、权限、入参和准入锁，33 项 `Stubbed*` 覆盖普通操作、迁移、重试、回放和最终查询，2 项 `RealEnv*` 面向真实双节点。各场景直接在 C++ `TEST_F` 内发起操作并检查 RPC 回复、文件系统、锁、事件顺序及子进程输出。`test_api` 单独链接公开共享库，向父进程返回业务码、尝试 ID、确认位、诊断和人工核查标记。GoogleTest 的 XML 记录失败断言及 C++ 源文件行号。

## 构建

在仓库根目录执行。openEuler 所需的测试依赖包括 C++17 编译器、CMake、GoogleTest、pkg-config、RapidJSON 头文件、openssl、util-linux、libvirt-devel、grpc-devel、grpc_cpp_plugin、protobuf-devel 和 protoc。L0 的 CLI 会打开真实 libvirt 连接，需要可访问的本机 libvirtd 与 QEMU 驱动，本组无需虚机。

```sh
prefix="$PWD/virtrust/output/virtrust"
cmake -S virtrust -B virtrust/build -DCMAKE_BUILD_TYPE=Release -DBUILD_TEST=OFF \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib64
cmake --build virtrust/build -j4 && cmake --install virtrust/build
cmake -S auto_test -B auto_test/build -DVIRTRUST_ARTIFACT_DIR="$prefix"
cmake --build auto_test/build -j4
```

针对已安装的 RPM，可使用独立的构建目录。

```sh
export VIRTRUST_ARTIFACT_DIR=/usr
export VIRTRUST_TEST_BUILD_DIR=/tmp/virtrust-rpm-tests
cmake -S auto_test -B "$VIRTRUST_TEST_BUILD_DIR" -DVIRTRUST_ARTIFACT_DIR=/usr
cmake --build "$VIRTRUST_TEST_BUILD_DIR" -j4
```

配置时优先查找已安装的 GoogleTest。离线源码可通过 `-DGTEST_SRC_DIR=/path/to/googletest` 指定。运行时默认使用编译时前缀，`VIRTRUST_ARTIFACT_DIR` 可覆盖为 ABI 兼容的另一套产物。协议代码从本工程内的 `proto/migrate.proto` 生成。更新协议时应同步该契约。

## 运行 L0 和 L1

以 root 执行。默认脚本在私有 mount namespace 内隔离运行目录和日志，保留真实 libvirt socket。L1 的 peer 使用 127.0.0.2 和守护进程同一端口，守护进程监听 127.0.0.1。

```sh
build_dir=${VIRTRUST_TEST_BUILD_DIR:-"$PWD/auto_test/build"}
"$build_dir/artifact_tests" --gtest_list_tests
for layer in Artifact Stubbed RealEnv; do
    env -u LD_LIBRARY_PATH auto_test/scripts/run_isolated.sh \
        --gtest_filter="${layer}*" --gtest_output="xml:$build_dir/$layer.xml"
done
```

L0 和 L2 的子进程清理加载器注入变量。对于缺少 RUNPATH 的本地二进制，运行设施调用其 ELF 解释器并仅暴露所选产物的共享库，以免本地生产构建附带的测试版 libinterfac 进入搜索路径。降权用例复制同一份二进制到可遍历的临时目录，再通过 fork、清空附加组、setresgid、setresuid 执行，覆盖应用层权限检查。

L1 通过 `LD_LIBRARY_PATH` 注入编译出的两个外部库。每个用例的控制文件记录调用、顺序、次数、返回码与门闩。CLI 固定执行 /usr/bin/virt-install，对应测试单独在私有挂载内将该路径指向 fake_virt_install。可通过 `--gtest_filter='Stubbed*:-*DestinationSessionTimeoutReleasesAdmission'` 排除约 30 秒的会话超时用例，全量验收包含该用例。

专用容器可加 `--no-isolate` 使用容器自己的运行目录。无 mount 权限时，运行 L1 应在启动容器时将本次构建的 `stub_libs/fake_virt_install` 只读挂载到容器的 /usr/bin/virt-install。运行器遇到已占用的实例锁、准入锁或活动 socket 会报告冲突。对于非空且空闲的既有运行目录，先在同一文件系统暂存，结束时原样恢复。每项结束后仅回收本项子进程，清理临时文件与测试锁，恢复 root:root 0700 的运行目录。

## L2 真实环境

普通准入用例核对受管虚机名称和 UUID，并在持有独占锁期间验证普通变更返回 BUSY。离线迁移用例会实际迁移指定的已关机测试虚机并清理源端定义和 VRoot。源端使用真实 libvirt、系统部署的 libinterfac 和指定配置启动真实 libvirtrustd；目的端需要运行与配置匹配的 libvirtrustd。本机应能以非交互 SSH 在目的端运行 RPM 安装的 /usr/bin/virtrust-sh，以独立核对目的端受管资源。源端探针还通过公开 DomainCtx 验证两端虚机定义。远端默认连接 qemu:///system。

```sh
export VIRTRUST_TEST_MODE=real
export VIRTRUST_REAL_SOURCE_URI=qemu:///system
export VIRTRUST_REAL_DEST_URI=qemu+tls://192.0.2.20/system
export VIRTRUST_REAL_VM_NAME=dedicated-test-vm
export VIRTRUST_REAL_VM_UUID=12345678-1234-1234-1234-123456789abc
export VIRTRUST_REAL_CONFIG=/etc/virtrust/config.json
# 可选 SSH 别名，默认使用目的 URI 的 IPv4 地址
export VIRTRUST_REAL_DEST_SSH=destination-test-node
auto_test/scripts/run_isolated.sh --gtest_filter='RealEnv*'
```

`run_isolated.sh` 共享宿主机网络命名空间。若配置的源端监听地址和端口已被占用，H1-02 会在发起迁移前报告该地址。请停用宿主机上的同端口服务，或调整配置使两端按约定端口通信。

将示例值替换为测试环境实际值。源 URI 默认 qemu:///system，源端配置默认 /etc/virtrust/config.json。模式或必要目标参数缺失时 GoogleTest 报告 SKIPPED。配置齐备后，连接失败、身份不匹配、资源状态不符均报告失败。测试完成后，成功迁移的虚机保留在目的端。

## 验收实测

2026-12-01，在 openEuler 容器中使用重新构建的生产产物，分别验证了本地前缀和安装 RPM 的 `/usr` 前缀。两次各注册 12 个套件、58 项。以 root 运行，L0 使用真实 libvirtd 的 QEMU 驱动，L1 包含会话超时用例。L2 未提供真实双节点参数。

| 产物前缀 | L0 通过 | L1 通过 | L2 跳过 | 失败 |
|---|---:|---:|---:|---:|
| 本地安装目录 | 23 | 33 | 2 | 0 |
| RPM `/usr` | 23 | 33 | 2 | 0 |

本次本地 XML 位于 `build/{Artifact,Stubbed,RealEnv}.xml`，RPM XML 位于 `build/rpm/`。每项检查的对应关系见 [第 6 节断言核对](ASSERTION_AUDIT.md)。

## 文件清单

| 位置 | 文件 |
|---|---|
| 生产代码 | `virtrust/src/libvirtrustd/utils.cpp`，在解析路径前检查绝对路径 |
| 生产安装和打包 | `virtrust/src/virtrust/link/CMakeLists.txt`、`virtrust/rpm/TSB-agent.spec` |
| 工程根目录 | `CMakeLists.txt`、`.gitignore`、`README.md`、`ASSERTION_AUDIT.md`、`TEST_PLAN.md` |
| common/ | `main.cpp`、`settings.h.in`、`fixture.h`；`artifact_paths`、`process_runner`、`runtime_env_guard`、`stub_control`、`grpc_peer_stub` 各自的 `.h` 和 `.cpp` |
| scripts/ | `run_isolated.sh`、`gen_test_certs.sh`、`with_fake_virt_install.sh` |
| proto/ | `CMakeLists.txt`、`migrate.proto` |
| stub_libs/ | `CMakeLists.txt`、`control.h`、`control.cpp`、`virt.map`、`interfac.map`、`interfac_abi.h`、`fake_libvirt.cpp`、`fake_tsb_interfac.cpp`、`fake_virt_install.cpp` |
| tests/ 公开 API 子进程 | `api_probe.cpp`。UDS 检查由 `DestinationPeerClient` 直接发起 |
| tests/ L0 | `l0_daemon_lifecycle_test.cpp`、`l0_cli_api_validation_test.cpp` |
| tests/ L1 | `l1_ordinary_admission_test.cpp`、`l1_migration_admission_test.cpp`、`l1_migration_replay_test.cpp`、`l1_migration_result_test.cpp`、`l1_migration_retry_test.cpp`、`l1_migration_query_test.cpp` |
| tests/ L2 | `l2_real_env_e2e_test.cpp` |
