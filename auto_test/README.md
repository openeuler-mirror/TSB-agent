# virtrust 产物黑盒测试

`auto_test/` 按用例语言分门别类组织，包含 **C++ 用例（GoogleTest）** 与 **Python 用例（unittest 和 pytest）** 两套测试体系：

- **C++ 用例**（`cpp/`）：GoogleTest 注册 93 项用例，按层级分为 L0（24 项 `Artifact*`，覆盖配置、生命周期、权限、入参和准入锁）、L1（67 项 `Stubbed*`，覆盖普通操作、可信 VM 生命周期、迁移、重试、回放和最终查询）与 L2（2 项 `RealEnv*`，面向真实双节点）。`test_api` 单独链接公开共享库，向父进程返回业务码、尝试 ID、确认位、诊断和人工核查标记；GoogleTest XML 记录失败断言及 C++ 源文件行号。
- **Python 用例**（`python/`）：既有 nightly `unittest` 用例位于 `python/tests/`，公共环境封装位于 `python/common/`；pytest VM 生命周期、迁移、CLI 与守护进程用例位于 `python/vm_management/`。

## 目录结构

```text
auto_test/
├── CMakeLists.txt                   # 顶层 CMake 入口（委托给 cpp/，保持 cmake -S auto_test 兼容）
├── README.md
├── docs/                            # 测试计划与断言核对文档
│   ├── TEST_PLAN.md
│   └── ASSERTION_AUDIT.md
├── cpp/                             # C++ 黑盒测试工程（GoogleTest）
│   ├── CMakeLists.txt
│   ├── common/                      # C++ 公共测试框架（Fixture、进程运行、环境隔离、gRPC Peer Stub）
│   ├── proto/                       # 与产物对齐的 gRPC 契约（migrate.proto）
│   ├── stub_libs/                   # L1 桩库与假安装程序（libvirt、libinterfac、libguestfs、fake_virt_install）
│   ├── tools/                       # C++ 辅助工具（api_probe.cpp -> test_api、seed_mock_vroot.cpp）
│   └── tests/                       # C++ 测试用例（通过文件名前缀区分 l0_/l1_/l2_ 层级）
├── python/                          # Python 黑盒测试工程
│   ├── common/                      # 标准库 helper（artifact、配置、命令、VM、daemon）
│   ├── tests/                       # nightly unittest（自动发现 test_*.py）
│   ├── vm_management/               # 33 项 pytest 虚机生命周期与迁移用例
│   └── pytest.ini                   # pytest 发现规则和自定义 marker
└── scripts/                         # 运行、隔离与 CI 编排脚本
    ├── run_isolated.sh              # C++ 隔离运行入口（兼 CI nightly 入口）
    ├── run_nightly.sh               # 夜间回归编排（C++ L0/L1 + Python + C++ L2 + 报告核查）
    ├── run_python_tests.py          # Python 用例发现与执行入口
    ├── vm/                          # nightly 单节点、双节点初始化与用例分组
    ├── run_vm_management_tests.py   # pytest VM 管理运行器
    ├── check_nightly_reports.py     # GoogleTest 与 pytest XML 报告核查
    ├── gen_test_certs.sh            # 测试证书生成
    ├── with_fake_virt_install.sh    # fake_virt_install 挂载包装
    └── l2/                          # L2 容器双节点编排脚本（run_l2_mock.sh 等）
```

## 构建（C++ 用例）

在仓库根目录执行。openEuler 所需的测试依赖包括 C++17 编译器、CMake、GoogleTest、pkg-config、RapidJSON 头文件、openssl、util-linux、libvirt-devel、libxml2-devel、grpc-devel、grpc_cpp_plugin、protobuf-devel 和 protoc。L0 的 CLI 会打开真实 libvirt 连接，需要可访问的本机 libvirtd 与 QEMU 驱动，本组无需虚机。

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

配置时优先查找已安装的 GoogleTest。离线源码可通过 `-DGTEST_SRC_DIR=/path/to/googletest` 指定。运行时默认使用编译时前缀，`VIRTRUST_ARTIFACT_DIR` 可覆盖为 ABI 兼容的另一套产物。协议代码从 `cpp/proto/migrate.proto` 生成，更新协议时应同步该契约。

## 运行 C++ L0 和 L1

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

L1 通过 `LD_LIBRARY_PATH` 注入编译出的 `libvirt`、`libinterfac` 和 `libguestfs` 桩库。每个用例的控制文件记录调用、顺序、次数、返回码与门闩。CLI 固定执行 `/usr/bin/virt-install`，对应测试单独在私有挂载内将该路径指向 `fake_virt_install`。可通过 `--gtest_filter='Stubbed*:-*DestinationSessionTimeoutReleasesAdmission'` 排除约 30 秒的会话超时用例，全量验收包含该用例。

nightly 第一轮设置 `VIRTRUST_TEST_BIOS_VERSION=7.12`。`run_isolated.sh` 在私有挂载命名空间内提供 `/sys/class/dmi/id/bios_version`，让可信虚机启动用例在没有 DMI 的容器里也能执行。本地单跑该套件时可设置同一环境变量。

专用容器可加 `--no-isolate` 使用容器自己的运行目录。无 mount 权限时，运行 L1 应在启动容器时将本次构建的 `stub_libs/fake_virt_install` 只读挂载到容器的 `/usr/bin/virt-install`。运行器遇到已占用的实例锁、准入锁或活动 socket 会报告冲突。对于非空且空闲的既有运行目录，先在同一文件系统暂存，结束时原样恢复。每项结束后仅回收本项子进程，清理临时文件与测试锁，恢复 `root:root 0700` 的运行目录。

## 运行 Python 用例

Python 用例无需编译，直接依赖 `VIRTRUST_ARTIFACT_DIR`（未设置时默认指向 `virtrust/output/virtrust`）：

```sh
# 运行全部 Python 用例
VIRTRUST_ARTIFACT_DIR="$prefix" python3 -B auto_test/scripts/run_python_tests.py
```

## Python VM 管理用例

`python/vm_management/` 包含 33 个按原始编号命名的 pytest 黑盒用例，由 `run_vm_management_tests.py` 收集。nightly 执行全部 33 项，包括 单节点 19 项、双节点 14 项。也可在已准备好的环境使用独立入口。

每个编号的测试流程和断言直接写在对应的 `Trusted_VM_Lifecycle_Management_XX.py` 文件里。新增用例时，在该文件中定义 `test_case_XX` 并标记所需能力。通用命令执行和虚机操作可复用 `case_helpers.py` 与 `python/common/`。

```sh
# 独立运行全部用例，或按优先级/关键字筛选
auto_test/scripts/run_vm_management_tests.py
auto_test/scripts/run_vm_management_tests.py -m l0
auto_test/scripts/run_vm_management_tests.py -k 'case_13 or case_23'
auto_test/scripts/run_vm_management_tests.py --vm-config /path/to/vm-test.json
```

安装 pytest：`dnf install python3-pytest`，或 `pip install pytest`。pytest 配置位于 `python/pytest.ini`；注册的优先级标记为 `l0`、`l1`、`l2`，能力标记为 `single_node`、`dual_node`、`shared_storage`、`service_script`、`destructive_service`、`non_root`。缺少真实环境前置条件时，用例会报告包含具体变量或依赖安装提示的 skip 原因。

变量可直接通过环境设置，也可写入 JSON 文件并通过 `--vm-config` 或 `VIRTRUST_VM_TEST_CONFIG` 指定。环境变量覆盖 JSON 中同名的小写字段。`VIRTRUST_DEST_PORT` 为空时目的 URI 使用 TLS 默认端口；`VIRTRUST_NON_ROOT_USER` 默认选用 `user1`（若存在），否则使用 `nobody`：

| 用途 | 配置项 |
|---|---|
| 产物与源端 | `VIRTRUST_ARTIFACT_DIR`、`VIRTRUST_SOURCE_URI`（默认 `qemu:///system`） |
| 双节点连接 | `VIRTRUST_DEST_HOST`、`VIRTRUST_DEST_PORT`、`VIRTRUST_DEST_URI`、`VIRTRUST_DEST_LOCAL_URI`（目的端本机默认 `qemu:///system`）、`VIRTRUST_DEST_SSH`、`VIRTRUST_DEST_SSH_CONFIG`、`VIRTRUST_DEST_SSH_KEY`、`VIRTRUST_DEST_VIRTRUST_SH` |
| 来宾磁盘与固件 | `VIRTRUST_VM_BASE_IMAGE`、`VIRTRUST_VM_SHARED_DIR`、`VIRTRUST_VM_LOCAL_IMAGE_DIR`、`VIRTRUST_VM_DISK_SYNC_CMD`、`VIRTRUST_SYNC_DISK_TO_DEST`、`VIRTRUST_VM_LOADER`、`VIRTRUST_VM_NVRAM_TEMPLATE` |
| 来宾规格与隔离 | `VIRTRUST_VM_MEMORY_MB`、`VIRTRUST_VM_VCPUS`、`VIRTRUST_VM_OS_VARIANT`、`VIRTRUST_VM_VIRT_TYPE`、`VIRTRUST_VM_EXTRA_CREATE_ARGS`、`VIRTRUST_VM_PREFIX`、`VIRTRUST_NON_ROOT_USER` |
| 守护进程与故障注入 | `VIRTRUST_DAEMON_CONFIG`、`VIRTRUST_SERVICE_SCRIPT`、`VIRTRUST_ALLOW_SYSTEMD_MUTATION=1`、`VIRTRUST_COMM_FAULT_MODE`、`VIRTRUST_UNREACHABLE_DEST_URI` |

VM 创建/启动/迁移用例需要 `VIRTRUST_VM_BASE_IMAGE` 指向可启动的测量客户机 qcow2 镜像、`qemu-img`、`/usr/bin/virt-install`、libvirt 和 root/TSB 访问权限。双节点迁移 URI 使用 `VIRTRUST_DEST_URI` 或由主机和端口构造的 `qemu+tls` URI；SSH 内部执行的目的端命令使用 `VIRTRUST_DEST_LOCAL_URI`（默认 `qemu:///system`），避免依赖目的端客户端证书。双节点用例还需要 `VIRTRUST_DEST_HOST`（或显式 SSH 目标）、免交互 SSH、目的端 libvirt/守护进程；用例 54 要求 `VIRTRUST_VM_SHARED_DIR` 在两端挂载到同一绝对路径。服务停止用例优先使用测试管理的独立 daemon；若要控制宿主 systemd 服务，必须显式设置 `VIRTRUST_ALLOW_SYSTEMD_MUTATION=1`。CLI 调用在独立工作目录执行并捕获 stdout、stderr 与 `virtrust.log`。

示例 JSON：

```json
{
  "artifact_dir": "/path/to/virtrust/output/virtrust",
  "source_uri": "qemu:///system",
  "dest_host": "192.0.2.20",
  "base_image": "/var/lib/libvirt/images/measured-guest.qcow2",
  "local_image_dir": "/var/lib/libvirt/images/virtrust-auto-test",
  "memory_mb": 1024,
  "vcpus": 1
}
```

## 运行 C++ L2 真实环境

普通准入用例核对受管虚机名称和 UUID，并在持有独占锁期间验证普通变更返回 BUSY。离线迁移用例会实际迁移指定的已关机测试虚机并清理源端定义和 VRoot。源端使用真实 libvirt、系统部署的 libinterfac 和指定配置启动真实 libvirtrustd；目的端需要运行与配置匹配的 libvirtrustd。本机应能以非交互 SSH 在目的端运行 RPM 安装的 `/usr/bin/virtrust-sh`，以独立核对目的端受管资源。源端探针还通过公开 DomainCtx 验证两端虚机定义。远端默认连接 `qemu:///system`。

```sh
export VIRTRUST_TEST_MODE=real
export VIRTRUST_REAL_SOURCE_URI=qemu:///system
export VIRTRUST_REAL_DEST_URI=qemu+tls://192.0.2.20/system
export VIRTRUST_REAL_VM_NAME=dedicated-test-vm
export VIRTRUST_REAL_VM_UUID=12345678-1234-1234-1234-123456789abc
export VIRTRUST_REAL_CONFIG=/etc/virtrust/config.json
# 可选 SSH 别名，默认使用目的 URI 的 IPv4 地址
export VIRTRUST_REAL_DEST_SSH=destination-test-node
# 可选 SSH 配置，默认使用 OpenSSH 的常规配置
# export VIRTRUST_REAL_DEST_SSH_CONFIG=/path/to/ssh_config
auto_test/scripts/run_isolated.sh --gtest_filter='RealEnv*'
```

`run_isolated.sh` 共享宿主机网络命名空间。若配置的源端监听地址和端口已被占用，H1-02 会在发起迁移前报告该地址。请停用宿主机上的同端口服务，或调整配置使两端按约定端口通信。

将示例值替换为测试环境实际值。源 URI 默认 `qemu:///system`，源端配置默认 `/etc/virtrust/config.json`。模式或必要目标参数缺失时 GoogleTest 报告 SKIPPED。配置齐备后，连接失败、身份不匹配、资源状态不符均报告失败。测试完成后，成功迁移的虚机保留在目的端。

## 夜间 CI 容器回归

当前 nightly 共 143 项（93 项 GoogleTest、17 项 unittest、33 项 pytest）。现有 nightly 使用标签为 `self-hosted`、`os=ubuntu` 的 GitCode Runner，在 openEuler 容器内执行。构建脚本设置产物前缀、测试构建目录和 `VIRTRUST_TEST_MODE=stub`，再无参数调用 `run_isolated.sh`。该入口转交给 `run_nightly.sh` 并按以下顺序运行。本地机器若注册了同时具有这两个标签的 Runner，便可参与调度。也可以从 GitCode 手动触发现有 workflow。

1. 用 `stub` 模式执行 `Artifact*:Stubbed*`，共 91 项（24 项 Artifact、67 项 Stubbed）。入口按需安装 QEMU、OpenSSH、Python 3、pytest 和 `libxml2-devel`。随后运行 17 项 Python `unittest`。这些回归可在没有实体 TPCM 和 TSB 的机器上执行。
2. 用 `real` 模式执行 `RealEnv*`，共 2 项。`scripts/l2/run_l2_mock.sh` 在同一个 CI 容器内启动两个具有独立挂载和 PID 命名空间的节点。两个节点通过回环 IPv4 地址通信，使用真实的 QEMU、libvirt TLS、Virtrust gRPC mTLS 和 SSH。两端从产物前缀部署构建出的文件型 TSB mock `libinterfac.so`。源端通过 `cpp/tools/seed_mock_vroot.cpp` 初始化 VRoot 并保留启动记录，目的端从空状态开始。每次运行使用临时证书、SSH 密钥和虚机，两端在退出后清理。真实 TSB 验收仍使用上节的部署方式。

3. [虚机回归入口](scripts/vm/run_vm_nightly.sh) 在作业容器内依次运行单节点、双节点。每个节点通过 [初始化脚本](scripts/vm/start_node.sh) 隔离 PID、挂载和主机名，单独启动 libvirt 并使用文件型 TSB mock。迁移使用回环网络、临时证书和密钥。54 使用共享目录，56 逐台同步 32 份磁盘，60 保留目的端缺盘条件。34、42 由 pytest 管理守护进程。节点退出后清理临时磁盘和密钥。

虚机回归支持 x86_64 和 aarch64，要求同架构的 openEuler 24.03 LTS SP3 Docker 容器、root 和 `--cap-add=SYS_ADMIN`。建议为容器可写层预留至少 70 GiB。可选 `--device=/dev/kvm` 加速，默认无 KVM 时用 QEMU TCG。无需 Docker 套接字。只在专用测试容器内运行，节点内关闭了 libvirt 的安全驱动、挂载命名空间和 cgroup 控制器。脚本为 DMI 提供合成 BIOS 版本 7.12。

`--install-deps` 会补齐 kernel、libguestfs、libguestfs-devel（提供 `libguestfs.so`）、virt-install 和对应固件。x86_64 使用 Q35 与 edk2-ovmf，aarch64 使用 virt 与 edk2-aarch64。默认按 `uname -m` 查找 `auto_test/build/guest-images/openEuler-24.03-LTS-SP3-<架构>.qcow2` 或同名 `.xz`，缺失时从 openEuler 下载。可将同一版本的解压镜像只读挂载到容器并通过 `VIRTRUST_VM_BASE_IMAGE` 指定。预置解压后的 ARM64 镜像时，需用 `VIRTRUST_VM_BASE_SHA256` 提供可信的原始镜像 SHA-256。两种架构的下载压缩包都使用脚本内固定的 SHA-256 校验，测试使用只读基盘和独立覆盖盘。

GitCode nightly 将命名卷 `tsb-agent-guest-images` 挂载到 `/var/cache/virtrust-images`。未预置镜像时，首次下载校验成功后保存压缩包，同一 Docker 主机后续运行会复用，校验失败则重新下载。本地可指定 `VIRTRUST_VM_IMAGE_CACHE` 为可写的持久目录，未设置时下载文件随本轮工作目录清理。每组测试结束打印耗时最长的 10 个阶段。

### 接入 KVM

在 Runner 使用的 Docker 主机上检查设备，并验证 openEuler 容器可以读写打开它。使用 WSL2 时，请在 Runner 使用的 Docker 上下文中执行。

```sh
ls -l /dev/kvm
docker run --rm --device=/dev/kvm openeuler/openeuler:24.03-lts-sp3 \
    bash -ec 'test -c /dev/kvm; exec 3<>/dev/kvm; ls -l /dev/kvm'
```

本地从仓库根目录构建测试镜像并运行完整 nightly，复用镜像缓存卷。

```sh
docker build -f .gitcode/ci/virtrust.Dockerfile -t virtrust-nightly . &&
docker run --rm --cap-add=SYS_ADMIN --device=/dev/kvm \
    -v "$PWD:/workspace:ro" -w /workspace \
    -v tsb-agent-guest-images:/var/cache/virtrust-images \
    -e VIRTRUST_VM_IMAGE_CACHE=/var/cache/virtrust-images \
    virtrust-nightly bash .gitcode/ci/build-virtrust.sh
```

[nightly 工作流](../.gitcode/workflows/nightly-build.yml) 在宿主机检出代码，随后由[容器启动脚本](../.gitcode/ci/run-nightly-container.sh) 使用 `docker run --pull=never` 启动本地同架构镜像。Runner 需要 Git、Docker 和可用的 `/dev/kvm`。只使用本地 `openeuler/openeuler:24.03-lts-sp3`，镜像缺失或架构不匹配时直接报错。

在仓库根目录执行 `bash .gitcode/ci/run-nightly-container.sh` 可复跑当前 HEAD 的已提交内容。脚本通过 Git 归档将源码送入临时容器，保留 DNF 和虚机镜像缓存。首次安装依赖和下载虚机镜像仍需访问 openEuler 源。日志出现 `VM nightly virt-type: kvm` 表示脚本选用了 KVM。

### 复跑测试

复跑时可在装好依赖的 openEuler 容器内直接调用下列命令。容器以 root 运行并添加 `SYS_ADMIN`，第一轮需要容器内已有可用的 `libvirtd`。产物前缀应包含 Virtrust 编译安装的 mock `libinterfac.so`。

```sh
VIRTRUST_ARTIFACT_DIR="$prefix" VIRTRUST_TEST_BUILD_DIR="$build_dir" \
    bash auto_test/scripts/run_nightly.sh
```

单独复跑 33 项虚机测试时，在同样的容器内准备好依赖和产物，然后运行下面的命令。脚本会为每组写出 XML。pytest 在单组日志中显示的 `deselected` 表示该组未选中其他编号，完整 nightly 会逐组核对全部 33 个编号。

```sh
mkdir -p "$build_dir/nightly"
VIRTRUST_ARTIFACT_DIR="$prefix" \
    bash auto_test/scripts/vm/run_vm_nightly.sh "$build_dir/nightly"
```

脚本在测试构建目录的 `nightly/` 下生成 `l0-l1.xml`、`l2.xml`、`single-boot.xml`、`single.xml`、`dual-managed.xml` 和 `dual.xml`，Python `unittest` 结果直接写入 CI 日志。任一用例失败或跳过、报告缺失或数量不符、Python 未发现用例，均使任务失败。现有 CI 构建脚本在退出时清理临时构建目录，日志保留各组汇总。

## 从示例新增用例

- **C++ 用例**：参考 [l0_cli_example_test.cpp](cpp/tests/l0_cli_example_test.cpp)（复用 `ArtifactFixture` 调用 `virtrust-sh --version` 并断言退出码和输出）。直接放入 `cpp/tests/`（按 `l0_` / `l1_` / `l2_` 前缀命名），在 [cpp/CMakeLists.txt](cpp/CMakeLists.txt) 的 `CPP_TEST_SOURCES` 中登记，按 `Artifact`、`Stubbed` 或 `RealEnv` 命名测试套件，并更新 [scripts/check_nightly_reports.py](scripts/check_nightly_reports.py) 中对应层级的预期数量。
- **Python 用例**：参考 [test_cli_example.py](python/tests/test_cli_example.py)（使用 `common.artifact_env.run_virtrust_cli` 在独立临时目录中调用安装产物）。直接放入 `python/tests/`，以 `test_*.py` 命名并在 `unittest.TestCase` 内编写 `test_*` 方法，nightly 会自动发现。新增用例后同步更新 `scripts/check_nightly_reports.py` 中的预期数量或编号。

```sh
env -u LD_LIBRARY_PATH bash auto_test/scripts/run_isolated.sh \
    --gtest_filter='ArtifactCliExampleTest.*'
VIRTRUST_ARTIFACT_DIR="$prefix" python3 -B auto_test/scripts/run_python_tests.py
```

## 验收实测

2026-12-01，在 openEuler 容器中使用重新构建的生产产物，分别验证了本地前缀和安装 RPM 的 `/usr` 前缀。两次各注册 12 个套件、58 项。以 root 运行，L0 使用真实 libvirtd 的 QEMU 驱动，L1 包含会话超时用例。L2 未提供真实双节点参数。

| 产物前缀 | L0 通过 | L1 通过 | L2 跳过 | 失败 |
|---|---:|---:|---:|---:|
| 本地安装目录 | 23 | 33 | 2 | 0 |
| RPM `/usr` | 23 | 33 | 2 | 0 |

本次本地 XML 位于 `build/{Artifact,Stubbed,RealEnv}.xml`，RPM XML 位于 `build/rpm/`。每项检查的对应关系见 [第 6 节断言核对](docs/ASSERTION_AUDIT.md)。

## 文件清单

| 分类 | 位置 | 文件 |
|---|---|---|
| 顶层配置与文档 | `auto_test/` | `CMakeLists.txt`、`.gitignore`、`README.md` |
| 规划与审计文档 | `docs/` | `TEST_PLAN.md`、`ASSERTION_AUDIT.md` |
| C++ 公共框架 | `cpp/common/` | `main.cpp`、`settings.h.in`、`fixture.h`；`artifact_paths`、`process_runner`、`runtime_env_guard`、`stub_control`、`grpc_peer_stub` 各自的 `.h` 和 `.cpp` |
| C++ 协议契约 | `cpp/proto/` | `CMakeLists.txt`、`migrate.proto` |
| C++ 桩库与假工具 | `cpp/stub_libs/` | `CMakeLists.txt`、`control.{h,cpp}`、`virt.map`、`interfac.map`、`guestfs.map`、`interfac_abi.h`、`guestfs_abi.h`、`fake_libvirt.cpp`、`fake_tsb_interfac.cpp`、`fake_libguestfs.cpp`、`fake_virt_install.cpp` |
| C++ 辅助工具 | `cpp/tools/` | `api_probe.cpp`（构建为 `test_api`）、`seed_mock_vroot.cpp`（L2 mock VRoot 初始化） |
| C++ 用例 | `cpp/tests/` | L0：`l0_cli_example_test.cpp`、`l0_daemon_lifecycle_test.cpp`、`l0_cli_api_validation_test.cpp`；L1：`l1_ordinary_admission_test.cpp`、`l1_migration_admission_test.cpp`、`l1_migration_replay_test.cpp`、`l1_migration_result_test.cpp`、`l1_migration_retry_test.cpp`、`l1_migration_query_test.cpp`、`l1_trusted_vm_lifecycle_test.cpp`；L2：`l2_real_env_e2e_test.cpp` |
| Python 公共框架 | `python/common/` | `__init__.py`、`artifact_env.py` |
| Python 用例 | `python/tests/` | `__init__.py`、`test_cli_example.py` |
| 运行与编排脚本 | `scripts/` | `run_isolated.sh`、`run_nightly.sh`、`run_python_tests.py`、`check_nightly_reports.py`、`gen_test_certs.sh`、`with_fake_virt_install.sh` |
| L2 容器编排脚本 | `scripts/l2/` | `run_l2_mock.sh`、`start_l2_node.sh`、`l2_namespace_init.py` |
