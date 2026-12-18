# TSB-agent（virtrust）自动化测试执行计划（!112 ~ !118）

> 本文档面向 Codex 直接执行，用于在仓库根目录新建 `auto_test/` 独立自动化测试工程（基于 GoogleTest）。
> 仅覆盖 **2026-09-30 起新合入的 C++ 产出物能力**（PR `!112` ~ `!118`），不覆盖旧有存量功能，也不包含 `virtrustd-service.sh` 脚本测试。

---

## 1. 变更范围与被测产出物

### 1.1 纳入测试的新合入 PR 清单（2026-09-30 ~ 2026-10-24）

| PR | 合入日期 | 核心变更摘要 |
| --- | --- | --- |
| `!112` | 2026-10-16 | `libvirtrustd` 单实例启动锁、`/run/virtrust` 私有运行目录校验（root:0700、防符号链接/低权限父目录）、固定 UDS `/run/virtrust/rpc.sock`、TLS 证书路径校验与全空明文边界、UDS 遗留/活动 socket 保护、优雅退出与资源回收 |
| `!113` | 2026-10-19 | 节点业务准入（`/run/virtrust/node-admission.lock`：普通变更共享锁 vs 迁移独占锁）、普通变更 API（`DomainCreate`/`DomainDestroy`/`DomainStart`/`DomainUndefine`）接入准入与 root-only（含 `isOnlyTsb=true`）、`VirtrustRc::BUSY` 与 CLI 忙碌提示、多 `-c`/`--connect` 候选连接选择策略 |
| `!114` | 2026-10-21 | 源端与目的端 `libvirtrustd` 在迁移全程持有节点独占资格（目的端跨多阶段 RPC 持有，失败或超时自动回收），并发迁移/普通变更被拒返回 `BUSY` |
| `!115` | 2026-10-22 | 迁移通信可靠性：`attempt_id`（32 位小写十六进制）、目的端阶段级幂等回放缓存（相同请求回放原回复不重复执行、负载冲突拒绝、不同 `attempt_id` / 迟到消息隔离、处理中返回专用 detail）、源端阶段超时与终态收敛 |
| `!116` | 2026-10-23 | 迁移结构化业务结果 `MigrationResult` 与 `FormatMigrationResult`（无敏感信息泄露）、源/目的 URI 严格校验、跨节点身份核查、目的端确认后才按序清理源端 VRoot 与 undefine（支持 `sourceCleanupMaxAttempts` 1~10）及补偿错误记录 |
| `!117` | 2026-10-24 | 节点间迁移 RPC 针对 `UNAVAILABLE` 有界重试（`rpcRetryMaxAttempts` 1~10、`rpcRetryInitialBackoffMs` 1~1000、`rpcRetryMaxBackoffMs` 1~5000）、目的端 `IN_PROGRESS` 轮询不消耗网络失败配额、数据传输/最终通知未知结果收紧补偿（不误回滚/不误删源端） |
| `!118` | 2026-10-24 | 目的端最终结果记录与人工只读查询接口（`DomainQueryMigrationFinalResult` API、`virtrust-sh migration-result` CLI、`QueryMigrationFinalResult` / `DomainQueryMigrationFinalResult` gRPC RPC），以及 `libvirtrustd` 入口异常边界收敛 |

### 1.2 被测产出物清单（黑盒对象）

测试工程**只能调用产出物**，被测产出物固定为以下构建/安装产物：

- 二进制可执行文件：
  - `bin/libvirtrustd`
  - `bin/virtrust-sh`
- 动态共享库：
  - `lib64/libvirtrust-shared.so`（以及运行时所需的依赖动态库）
- 公开安装头文件：
  - `include/virtrust/api/context.h`
  - `include/virtrust/api/defines.h`
  - `include/virtrust/api/domain.h`
  - `include/virtrust/link/migration_result.h`（见第 2 节前置修复）
  - `include/virtrust/base/custom_logger.h`

---

## 2. 强约束与前置修复项

### 2.1 黑盒红线（Codex 必须严格遵守）

1. **严禁直接编译或链接被测源码**：
   - `auto_test/` 的 `CMakeLists.txt` **禁止**将 `virtrust/src/**` 加入 `target_include_directories` 或 `target_sources`，**禁止**链接 `virtrust-obj`、`libvirtrustd-obj`、`virtrust-sh-obj` 或使用 `--wrap` 链接器包装符号。
   - **禁止** `#include` 任何 `virtrust/src/` 下的私有头文件（如 `node_admission.h`、`daemon_instance.h`、`migration_session.h`、`grpc_server.h`、`migration_replay_cache.h` 等）。
2. **仅通过公开产出物接口测试**：
   - C++ API 用例：仅 `#include` 产物安装目录 `${VIRTRUST_ARTIFACT_DIR}/include` 下的公开头文件，并动态链接 `${VIRTRUST_ARTIFACT_DIR}/lib64/libvirtrust-shared.so`。
   - CLI / Daemon 用例：通过 `fork/exec`（或进程管理辅助类）启动 `${VIRTRUST_ARTIFACT_DIR}/bin/virtrust-sh` 与 `${VIRTRUST_ARTIFACT_DIR}/bin/libvirtrustd`，校验退出码、stdout/stderr、文件系统副作用、端口/UDS 状态与跨进程锁行为。
   - gRPC 协议边界用例：允许在 `auto_test/proto/` 内放置一份与产物对齐的协议定义（或由 CMake 仅从公共接口契约 `migrate.proto` 生成 `auto_test` 自己的独立 client/server stub），通过真实 TCP / UDS 通道与被测 `libvirtrustd` 通信。
3. **产物路径可配置**：
   - `auto_test` 必须支持通过 CMake 变量 `-DVIRTRUST_ARTIFACT_DIR=...` 与运行期环境变量 `VIRTRUST_ARTIFACT_DIR` 指定产物前缀：
     - 默认优先支持本地构建输出目录（如 `../virtrust/output/virtrust`）；
     - 同时无缝支持系统 RPM 安装前缀（`/usr`，对应 `/usr/bin/{libvirtrustd,virtrust-sh}`、`/usr/lib64/libvirtrust-shared.so`、`/usr/include/virtrust/...`）。
   - GTest 查找顺序：`find_package(GTest CONFIG/MODULE)` → 可选 `-DGTEST_SRC_DIR=...`（支持离线指向本地 googletest 源码目录） → 明确报错提示，不强依赖外网。

### 2.2 必须优先完成的最小前置修复（打包缺口）

当前代码检查发现一个产物自洽缺口：
- 公开头文件 `virtrust/src/virtrust/api/domain.h` 第 11 行包含 `#include "virtrust/link/migration_result.h"`，但：
  1. `virtrust/src/virtrust/link/CMakeLists.txt` 未安装 `migration_result.h` 到 `${CMAKE_INSTALL_INCLUDEDIR}/virtrust/link/`；
  2. `virtrust/rpm/TSB-agent.spec` 未打包 `%{_includedir}/virtrust/link/*.h`；
  3. 仅执行 `virtrust/build.sh` 或 `cmake --install` 时，需确认 `bin/libvirtrustd`、`bin/virtrust-sh`、`lib64/libvirtrust-shared.so`、`include/virtrust/{api,base,link}/*.h` 全部就位。

**Codex 执行顺序第 0 步**：
1. 在 `virtrust/src/virtrust/link/CMakeLists.txt` 补充 `install(FILES migration_result.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/virtrust/link/ PERMISSIONS OWNER_READ)`；
2. 同步在 `virtrust/rpm/TSB-agent.spec` 补充 `%{_includedir}/virtrust/link` 目录与 `migration_result.h` 安装和 `%files` 条目；
3. 验证 `virtrust/build.sh` 构建产物后，外部工程仅凭 `-I<artifact>/include -L<artifact>/lib64 -lvirtrust-shared` 即可成功编译链接调用 `DomainMigrate` 与 `DomainQueryMigrationFinalResult`。

---

## 3. Fake/Stub 界限与真实环境切换设计（重点）

由于后续需要在**真实环境**（真实 `libvirtd` + 真实 VM + 真实或独立部署的 `libinterfac.so` + 真实双节点 `libvirtrustd`）中复用自动化测试用例，本项目必须**严格划清 Fake/Stub 与真实环境的界限**，绝不把强依赖桩的故障注入用例与可直跑真实环境的用例混在一起。

### 3.1 外部依赖边界说明（仅替换被测产物的“外部依赖”，绝不替换被测产物本身）

被测产物（`libvirtrustd`、`virtrust-sh`、`libvirtrust-shared.so`）**始终是真实编译产物，永不 Fake**。
被测产物对外仅有 4 个标准外部边界：

| 外部边界 | 被测产物的调用方式 | Stub 模式（单机 CI）实现方式 | Real 模式（真实环境）行为 |
| --- | --- | --- | --- |
| **1. libvirt 虚拟化层** | 运行时 `dlopen("libvirt.so")` | `auto_test` 编译独立桩库 `stub_libs/libvirt.so`，仅通过环境变量 `LD_LIBRARY_PATH` 注入给测试进程及子进程；桩库通过共享控制文件/环境变量控制虚机列表、UUID、状态（SHUTOFF/RUNNING）、`virConnectOpen` / `virDomainMigrate3` / `virDomainUndefineFlags` 行为与失败注入 | **不设置**桩库 `LD_LIBRARY_PATH`，完全加载系统真实 `/usr/lib64/libvirt.so` 并连接真实 `libvirtd` |
| **2. TSB 可信组件层** | 运行时 `dlopen("libinterfac.so")` | `auto_test` 编译独立桩库 `stub_libs/libinterfac.so`，经 `LD_LIBRARY_PATH` 注入；可模拟 `GetVRoots` / `CreateVRoot` / `StartVRoot` / `StopVRoot` / `RemoveVRoot` / `GetReport` / `VerifyTrustReport` / `MigrationGetCert` / `MigrationCheckPeerPk` / `MigrationGetVrootCipher` / `MigrationImportVrootCipher` / `MigrationNotify` / `TransDupPub` 的成功、延迟（构造 `IN_PROGRESS`）、失败及原始错误码 | **不设置**桩库 `LD_LIBRARY_PATH`，加载系统部署的真实 `libinterfac.so`（或环境预装的受控测试版 `libinterfac.so`） |
| **3. virt-install 子进程** | `DomainCreate` 执行 `execv(args[0], ...)` | 测试用例传入 `auto_test` 自带的轻量辅助可执行文件 `fake_virt_install`（验证传给子进程的 `--connect`/`--noautoconsole`/`--noreboot` 参数顺序、退出码与信号中止路径） | Real 模式跳过或使用真实 `virt-install` 与测试镜像参数 |
| **4. 远端对端节点（Peer）** | `libvirtrustd` 经 TCP/mTLS gRPC 调用对端 `5031`（或配置端口） | 在本机 loopback（`127.0.0.1:<port>`）启动 `auto_test` 独立的 **gRPC Peer Stub Server** 或 **gRPC Peer Test Client**，用于精确注入：`UNAVAILABLE` 抖动次数、`virtrust.migration.step-in-progress` 详情、重复/冲突/迟到 `attempt_id`、无回复超时、`QueryMigrationFinalResult` 各种终态 | Real 模式使用双机/双环境真实 `libvirtrustd`（通过环境变量 `VIRTRUST_REAL_DEST_URI`、测试虚机名 `VIRTRUST_REAL_VM_NAME` 等配置） |

### 3.2 测试分层与命名标签（支持按层一键筛选）

所有 GTest 测试套件按以下 **3 层（Layer）** 严格命名与分组，便于单机 CI 与真实环境按 `--gtest_filter` 精确执行：

| 层级 | GTest Suite 命名规则 | 依赖外部桩情况 | 真实环境可直接运行？ | 适用场景 |
| --- | --- | --- | --- | --- |
| **L0: PureArtifact（零外部桩）** | `ArtifactDaemon*`<br>`ArtifactConfig*`<br>`ArtifactCliValidation*`<br>`ArtifactAdmissionLock*` | **完全不需要** `libvirt.so` / `libinterfac.so` / gRPC Peer 桩；仅调用真实 `libvirtrustd`、`virtrust-sh`、`libvirtrust-shared.so` 与操作系统文件锁/UDS/权限机制 | **是（100% 可直接跑在真实环境）** | 单实例启动、配置校验、`/run/virtrust` 安全边界、UDS 校验、TLS 凭据检查、非 root 拒绝、入参校验、跨进程锁占用触发 `BUSY` |
| **L1: StubbedBlackbox（单机外部边界桩）** | `StubbedAdmission*`<br>`StubbedMigrationFlow*`<br>`StubbedMigrationRetry*`<br>`StubbedMigrationReplay*`<br>`StubbedMigrationResultQuery*` | 使用 `stub_libs/libvirt.so`、`stub_libs/libinterfac.so`、`fake_virt_install` 和/或本机 gRPC Peer Stub；通过 `VIRTRUST_TEST_MODE=stub`（默认）运行 | **否（专用于单机确定性自动化与故障注入）** | 无法在真实环境稳定复现的故障边界：网络抖动 `UNAVAILABLE` 重试、目的端 `IN_PROGRESS` 轮询、幂等回放与冲突拒绝、目的端确认前/后失败、源端清理重试耗尽、数据传输/最终确认无回复转 `UNKNOWN` |
| **L2: RealEnvE2E（真实环境端到端）** | `RealEnvAdmission*`<br>`RealEnvMigration*` | **禁用所有外部桩**，通过环境变量读取真实环境参数（如 `VIRTRUST_TEST_MODE=real`、`VIRTRUST_REAL_SOURCE_URI`、`VIRTRUST_REAL_DEST_URI`、`VIRTRUST_REAL_VM_NAME`）；未配置环境变量时显式 `GTEST_SKIP()` | **是（专为真实环境验收设计）** | 真实 `libvirtd` + 真实 VM + 真实双节点 `libvirtrustd` 下的准入互斥、正常离线迁移全链路、迁移后 `migration-result` 人工查询验证 |

> **关键设计原则**：同一行为若既可在 L0/L2 真实环境验证、又需在 L1 做精细故障注入，则基础契约放 L0/L2，故障矩阵放 L1，测试代码中严禁出现“在 real 模式下静默回退到 stub”的逻辑！

---

## 4. 运行环境、权限与隔离策略

1. **运行权限**：
   - 被测产物强制校验 `geteuid() == 0` 且 `/run/virtrust` 属主为 `root:root` 权限 `0700`，因此测试进程须以 **root** 运行（若非 root 启动，Fixture 应清晰报错或标记跳过说明原因）。
   - 对于“非 root 用户调用被拒”的用例，测试进程通过 `fork()` + `setresgid`/`setresuid` 降权到 `nobody`（或系统已有非 root UID）执行 `virtrust-sh` / 调用 `libvirtrust-shared.so` API，再回收子进程退出码与输出。
2. **宿主机隔离（可选 `unshare -m` 运行脚本）**：
   - 提供 `auto_test/scripts/run_isolated.sh`：
     - 使用 `unshare -m` 创建独立 mount namespace，在 namespace 内对 `/run/virtrust`（或临时 tmpfs 挂载到 `/run/virtrust`）及 `/var/log`（tmpfs 或临时 bind mount）进行隔离挂载，确保测试过程完全不干扰宿主机可能正在运行的生产 `libvirtrustd` 服务，也不会污染宿主机 `/var/log/virtrustd.log`；
     - 同时支持 `--no-isolate` 模式，便于在专用一次性容器/真实测试机上直接执行。
3. **内置冲突检测与清理（SetUp / TearDown 兜底）**：
   - 在测试 Fixture 启动 `libvirtrustd` 或修改 `/run/virtrust` 前，先以非破坏性方式探测 `/run/virtrust/libvirtrustd.lock` 是否已被非本测试进程占用；若被外部进程占用，**禁止强杀外部进程**，立即 fail 并提示使用 `run_isolated.sh` 或先停止宿主机服务。
   - 每个用例在 `TearDown()` 中保证：优雅停止本用例拉起的 `libvirtrustd`（先 `SIGTERM`，超时 `SIGKILL` 并 `waitpid`）、释放本用例持有的测试锁文件描述符、清理测试临时目录与临时证书、恢复 `/run/virtrust` 为干净的 `root:root 0700` 状态。
   - 所有依赖超时的测试用例设置合理用例超时上限（避免死等导致 CI 挂起），并选用动态空闲本地 TCP 端口避免与宿主机 `5031` 冲突。

---

## 5. 建议目录结构（根目录 `auto_test/`）

```text
auto_test/
├── TEST_PLAN.md                        # 本计划文档
├── CMakeLists.txt                      # 独立顶层 CMake，仅依赖产物前缀与 GTest/gRPC/Protobuf
├── README.md                           # 构建、L0/L1/L2 运行方式、真实环境环境变量说明
├── scripts/
│   ├── run_isolated.sh                 # unshare -m 隔离运行器（隔离 /run/virtrust 与 /var/log）
│   └── gen_test_certs.sh               # 测试用临时 mTLS CA/Server/Client 证书生成脚本（输出到临时目录）
├── proto/
│   └── CMakeLists.txt                  # 生成 auto_test 独立 gRPC Peer Stub 协议代码（仅引用接口定义）
├── common/
│   ├── artifact_paths.h/.cpp           # 解析 VIRTRUST_ARTIFACT_DIR（output 或 /usr），定位 bin/lib/include
│   ├── process_runner.h/.cpp           # 子进程启动、环境变量/LD_LIBRARY_PATH 注入、降权运行、stdout/stderr 捕获、信号停止
│   ├── runtime_env_guard.h/.cpp        # /run/virtrust 冲突检测、备份/恢复、空闲端口分配、临时目录与配置生成
│   ├── stub_control.h/.cpp             # L1 外部边界桩的控制通道（JSON/文件控制桩库返回值、延迟、故障次数、调用记录）
│   └── grpc_peer_stub.h/.cpp           # L1 独立 gRPC Peer Server / Peer Client（支持 mTLS/明文、UNAVAILABLE/IN_PROGRESS/回放注入）
├── stub_libs/                          # 【仅 L1 使用，明确隔离】
│   ├── CMakeLists.txt                  # 编译 libvirt.so、libinterfac.so 与 fake_virt_install
│   ├── fake_libvirt.cpp                # 外部边界桩 libvirt.so（实现 Libvirt dlopen 所需的 16 个 C 符号）
│   ├── fake_tsb_interfac.cpp           # 外部边界桩 libinterfac.so（实现 TsbAgent dlopen 所需的 15 个 C 符号）
│   └── fake_virt_install.cpp           # 轻量外部程序，记录 argv 并按控制文件返回退出码/信号
└── tests/
    ├── l0_daemon_lifecycle_test.cpp    # L0: !112 / !118 守护进程单实例、配置校验、运行目录、TLS/UDS、退出收敛
    ├── l0_cli_api_validation_test.cpp  # L0: !113 / !116 / !118 CLI 与 API 权限、入参、URI 校验、跨进程锁 BUSY
    ├── l1_ordinary_admission_test.cpp  # L1: !113 普通 API/CLI 准入互斥、共享并发、create 多候选连接与 fork/exec
    ├── l1_migration_admission_test.cpp # L1: !114 源/目的端迁移独占资格跨 RPC 保持、互斥、失败/超时释放
    ├── l1_migration_replay_test.cpp    # L1: !115 目的端 attempt_id 校验、幂等回放、负载冲突、处理中、跨会话隔离
    ├── l1_migration_result_test.cpp    # L1: !116 正常迁移全链路、结构化结果/格式化、确认后按序清理源端与补偿边界
    ├── l1_migration_retry_test.cpp     # L1: !117 UNAVAILABLE 有界重试、IN_PROGRESS 轮询、阶段期限与未知结果保护
    ├── l1_migration_query_test.cpp     # L1: !118 目的端最终结果记录、DomainQueryMigrationFinalResult API & CLI 查询
    └── l2_real_env_e2e_test.cpp        # L2: 真实环境（无桩）准入互斥、离线迁移与结果查询端到端用例
```

---

## 6. 自动化测试用例详细计划

> **符号约定**：
> - 产物入口：`libvirtrustd`（守护进程二进制）、`virtrust-sh`（CLI 二进制）、`libvirtrust-shared.so`（动态库公开 C++ API）。
> - 层级标签：`[L0-无桩]` 可直跑任何环境；`[L1-边界桩]` 依赖 `stub_libs/` 和/或 `grpc_peer_stub`；`[L2-真实环境]` 无桩，读取真实环境参数执行。

---

### 模块 A：守护进程单实例、配置校验与 gRPC 生命周期（对应 `!112`、`!118`）

#### 用例组 A1：`ArtifactConfigTest` `[L0-无桩]`（测试文件：`l0_daemon_lifecycle_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 测试目标与验证点 |
| --- | --- | --- | --- | --- |
| TC-A1-01 | `HelpAndVersionDoNotRequireConfigOrLock` | !112 | `libvirtrustd` | 验证 `--help` / `--version` 返回退出码 0，不要求 `--config`，且不创建 `/run/virtrust/libvirtrustd.lock` 或抢占已运行实例锁 |
| TC-A1-02 | `RejectMissingOrInvalidJsonConfig` | !112 / !118 | `libvirtrustd` | 验证缺 `--config`、相对路径、不存在文件、非法 JSON、非对象 JSON 均以非零退出并输出错误诊断，且不残留 lock/socket |
| TC-A1-03 | `RejectNonFixedUdsPath` | !112 | `libvirtrustd` | 验证配置中 `udsPath` 为 `/tmp/grpc.sock`、空字符串 `""`、非字符串（数字/数组）或含非法字符时，守护进程拒绝启动并返回非零；省略 `udsPath` 或显式填写 `/run/virtrust/rpc.sock` 可正常通过校验 |
| TC-A1-04 | `ValidateTlsCertPathCombinations` | !112 | `libvirtrustd` | 验证 `caPath`/`certPath`/`skPath`：（1）仅部分为空字符串时拒绝启动；（2）指向不存在/不可读或无效 PEM 文件时拒绝启动（不静默回退明文）；（3）三者全部显式为 `""` 时允许以非 TLS TCP 启动；（4）三者均为有效临时 mTLS 证书时以双向 TLS 成功启动 |
| TC-A1-05 | `ValidateSourceCleanupMaxAttemptsBounds` | !116 | `libvirtrustd` | 验证 `sourceCleanupMaxAttempts` 合法边界 `1` 和 `10` 可启动；`0`、`11`、负数、字符串等非法值被拒绝启动（不静默回退为 3） |
| TC-A1-06 | `ValidateRpcRetryConfigBoundsAndRelation` | !117 | `libvirtrustd` | 验证 `rpcRetryMaxAttempts`（1~10）、`rpcRetryInitialBackoffMs`（1~1000）、`rpcRetryMaxBackoffMs`（1~5000）的越界/非整数值被拒绝；重点验证 `rpcRetryMaxBackoffMs < rpcRetryInitialBackoffMs`（含省略 initial 使用默认 100 而 max=50 的组合）被拒绝启动 |

#### 用例组 A2：`ArtifactDaemonLifecycleTest` `[L0-无桩]`（测试文件：`l0_daemon_lifecycle_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 测试目标与验证点 |
| --- | --- | --- | --- | --- |
| TC-A2-01 | `SingleInstanceRejectsSecondDaemonWithoutAffectingFirst` | !112 | `libvirtrustd` | 先启动实例 1（监听空闲端口与 `/run/virtrust/rpc.sock`），再启动实例 2：验证实例 2 因无法获取 `/run/virtrust/libvirtrustd.lock` 立即非零退出并输出失败诊断；且实例 1 的 UDS socket 未被删除、仍可正常响应 gRPC 请求 |
| TC-A2-02 | `RejectRuntimeDirWithUnsafeModeOrSymlink` | !112 | `libvirtrustd` | 分别将 `/run/virtrust` 设为：（1）权限 `0755`；（2）非 root 属主；（3）指向其他目录的符号链接。验证 `libvirtrustd` 全部拒绝启动且**不自动修改目录权限** |
| TC-A2-03 | `RejectNonRootDaemonStartup` | !112 | `libvirtrustd` | 降权为非 root UID 启动 `libvirtrustd`，验证因有效 UID 与 root 策略不匹配直接非零退出 |
| TC-A2-04 | `CleanStaleUdsAndProtectNonSocketOrActiveUds` | !112 | `libvirtrustd` | （1）`/run/virtrust/rpc.sock` 为无监听者的遗留 root socket 文件时，`libvirtrustd` 成功清理并重新监听；（2）路径为普通文件时拒绝删除并退出失败；（3）路径为另一个活动进程正在监听的 unix socket（即使无实例锁）时拒绝删除并退出失败 |
| TC-A2-05 | `GracefulShutdownReleasesLockAndCleansUds` | !112 / !118 | `libvirtrustd` | 向运行中的 `libvirtrustd` 发送 `SIGTERM`（及单独用例覆盖 `SIGINT`），验证进程返回 0、`/run/virtrust/rpc.sock` 被清理、`/run/virtrust/libvirtrustd.lock` 锁已释放，随后立即重启新实例可成功启动；同时验证 `SIGPIPE` 不会导致进程退出 |
| TC-A2-06 | `StartupFailureReleasesInstanceLock` | !112 / !118 | `libvirtrustd` | 构造端口已被其他进程占用导致 gRPC TCP 绑定失败的场景，验证 `libvirtrustd` 退出非零且已释放 `/run/virtrust/libvirtrustd.lock`（释放端口后再次启动能成功，不会残留死锁或遗留 socket） |

---

### 模块 B：节点业务准入与普通变更 API / CLI 行为（对应 `!113`）

#### 用例组 B1：`ArtifactAdmissionLockTest` `[L0-无桩]`（测试文件：`l0_cli_api_validation_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 测试目标与验证点 |
| --- | --- | --- | --- | --- |
| TC-B1-01 | `OrdinaryApisReturnBusyWhenExclusiveAdmissionHeld` | !113 | `libvirtrust-shared.so` | 测试辅助子进程先对 `/run/virtrust/node-admission.lock` 持 `LOCK_EX` 独占锁，随后调用 `DomainDestroy`（普通及 `isOnlyTsb=true`）、`DomainStart`（普通及 `isOnlyTsb=true`）、`DomainUndefine`（普通及 `isOnlyTsb=true`），验证全部立即返回 `VirtrustRc::BUSY`（不阻塞、不自动重试） |
| TC-B1-02 | `CliPrintsBusyMessageAndExitsNonZeroWhenAdmissionBusy` | !113 | `virtrust-sh` | 持有 `/run/virtrust/node-admission.lock` 独占锁期间执行 `virtrust-sh destroy --only-tsb <uuid>` / `start --only-tsb <uuid>` / `undefine --only-tsb <uuid>`，验证退出码为 1 且 stderr 包含精确提示 `"Node is busy. The requested operation was not started."` |
| TC-B1-03 | `OrdinaryApisRejectNonRootIncludingOnlyTsb` | !113 | `libvirtrust-shared.so` / `virtrust-sh` | 降权为非 root UID 分别调用普通变更 API（含 `isOnlyTsb=true` 分支）及对应 `virtrust-sh` 命令，验证返回 `VirtrustRc::ERROR`（非 `BUSY`），CLI 退出非零 |
| TC-B1-04 | `ParameterValidationFailsBeforeAdmissionLock` | !113 | `libvirtrust-shared.so` | 在 `/run/virtrust/node-admission.lock` 已被独占持有的前提下，传入非法参数（如 `conn==nullptr`、非 36 位 UUID 的 `only-tsb`、非法 `flags`、`DomainCreate` 缺失 `--name` 或连接 URI 不匹配），验证返回 `VirtrustRc::ERROR` 而非 `BUSY`（证明参数校验先于准入获取） |
| TC-B1-05 | `OrdinaryApisWorkWithoutDaemonRunning` | !113 | `libvirtrust-shared.so` | 确认 `libvirtrustd` 未启动且 `/run/virtrust` 尚不存在时，调用普通变更 API（验证准入自动创建 `0700` 目录并完成准入获取，不因守护进程未运行而失败） |

#### 用例组 B2：`StubbedAdmissionTest` `[L1-边界桩]`（测试文件：`l1_ordinary_admission_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 外部桩使用说明 | 测试目标与验证点 |
| --- | --- | --- | --- | --- | --- |
| TC-B2-01 | `OrdinaryMutationHoldsSharedLockAndBlocksMigration` | !113 | `libvirtrust-shared.so` | `stub_libs/libinterfac.so`（在 `StopVRoot` 中延迟等待信号） | 进程 A 调用 `DomainDestroy(..., isOnlyTsb=true)` 进入 TSB 延迟阶段期间：（1）进程 B 尝试对 `node-admission.lock` 加 `LOCK_SH` 可立即成功（普通变更共享准入）；（2）进程 C 尝试加 `LOCK_EX` 立即 `EWOULDBLOCK`（迁移独占被互斥）；进程 A 返回后 `LOCK_EX` 恢复可获取 |
| TC-B2-02 | `DomainCreateRejectsMismatchedExplicitConnectUri` | !113 | `libvirtrust-shared.so` | `stub_libs/libvirt.so` | `ConnCtx` 已连接到 `qemu:///system`，传入 `args` 中含 `--connect qemu:///session` 或多组不一致 `-c` 选项调用 `DomainCreate`，验证直接返回 `VirtrustRc::ERROR` 且不 fork 子进程 |
| TC-B2-03 | `CliCreateTriesCandidateConnectUrisInOrder` | !113 | `virtrust-sh` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` | 执行 `virtrust-sh -c qemu:///bad1 -c qemu:///system create --name vm1 ...`，桩 `libvirt.so` 让第一个 URI `virConnectOpen` 失败、第二个成功；验证 `virtrust-sh` 按序切换候选连接并把唯一选中的 `--connect qemu:///system` 传入后续流程；若第一个已连上但后续业务失败，不再回退尝试后续候选 |
| TC-B2-04 | `DomainCreateForkExecReleasesChildLockAndHandlesExit` | !113 | `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `fake_virt_install` | 调用 `DomainCreate` 将 `args[0]` 指向 `fake_virt_install`：（1）验证传入子进程的参数包含唯一 `--connect <uri>`、`--noautoconsole`、`--noreboot` 且位于 `--` 之前；（2）验证子进程执行期间不继承持有 `node-admission.lock`（仅父进程持有）；（3）验证子进程非零退出或被信号杀死时返回 `ERROR` 且不调用 `CreateVRoot`；（4）子进程成功退出后调用 `CreateVRoot` 并释放锁 |

---

### 模块 C：守护进程迁移独占资格与跨 RPC 生命周期（对应 `!114`）

#### 用例组 C1：`StubbedMigrationAdmissionTest` `[L1-边界桩]`（测试文件：`l1_migration_admission_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 外部桩使用说明 | 测试目标与验证点 |
| --- | --- | --- | --- | --- | --- |
| TC-C1-01 | `SourceDaemonHoldsExclusiveAdmissionDuringMigration` | !114 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer`（在 `PrepareMigration` 阻塞等待门闩） | 源端发起 `DomainMigrate` 并停留在跨节点阶段期间：（1）另一并发 `DomainMigrate`（及 `virtrust-sh migrate`）立即返回 `rc=BUSY`、`outcome=FAILED_BEFORE_EFFECT`、`operation=ACQUIRE_ADMISSION`、`manualCheckRequired=false`；（2）普通变更 API（`DomainDestroy --only-tsb` 等）也返回 `BUSY`；迁移结束清理后独占锁立即释放，后续请求恢复正常 |
| TC-C1-02 | `DestinationDaemonHoldsExclusiveAdmissionAcrossRpcs` | !114 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 外部客户端向目的端 `libvirtrustd` 发送 `PrepareMigration` 成功后，在后续阶段（`ExchangePkAndReport`、`StartMigration`、`SendVRsourceData`）之间停留：验证期间（1）同机普通变更 API 返回 `BUSY`；（2）另一个不同 UUID 的 `PrepareMigration` 返回 `result=BUSY` 且诊断 `side=DESTINATION, operation=ACQUIRE_ADMISSION`；（3）完成 `NotifyVRMigrateResult` 后独占资格立即释放 |
| TC-C1-03 | `DestinationPrepareFailureReleasesAdmissionImmediately` | !114 | `libvirtrustd` | `stub_libs/libinterfac.so`（设置 `GetVRoots` 返回 32 个虚机达上限或失败）+ `GrpcPeerTestClient` | 目的端收到 `PrepareMigration` 但预检失败时，验证返回 `ERROR` 诊断且立即清理会话并释放节点独占资格（下一笔合法请求或普通变更可立即获锁） |
| TC-C1-04 | `DestinationMidStageFailureReleasesAdmissionImmediately` | !114 | `libvirtrustd` | `stub_libs/libinterfac.so`（在 `ExchangePkAndReport` 或 `SendVRsourceData` 注入失败）+ `GrpcPeerTestClient` | 目的端在 `Prepare` 之后任一阶段发生业务失败，验证响应方会话被清理且节点独占资格立即释放 |
| TC-C1-05 | `DestinationSessionTimeoutReleasesAdmission` | !114 | `libvirtrustd` | `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 目的端接收 `PrepareMigration` 后源端失联不再发送后续 RPC，等待目的端会话超时定时器触发后，验证目的端自动清理超时会话并释放节点独占资格（用例需显式标注耗时并与默认快跑可区分或验证实际超时时长） |

---

### 模块 D：通信可靠性——尝试 ID、幂等去重与结果回放（对应 `!115`）

#### 用例组 D1：`StubbedMigrationReplayTest` `[L1-边界桩]`（测试文件：`l1_migration_replay_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 外部桩使用说明 | 测试目标与验证点 |
| --- | --- | --- | --- | --- | --- |
| TC-D1-01 | `RejectMissingOrMalformedAttemptId` | !115 | `libvirtrustd` | `GrpcPeerTestClient` | 向目的端 `PrepareMigration` / `ExchangePkAndReport` / `StartMigration` / `SendVRsourceData` / `NotifyVRMigrateResult` 发送空 `attempt_id`、长度非 32、含大写字母或非十六进制字符的请求，验证全部返回 `gRPC StatusCode::INVALID_ARGUMENT`，不触发任何 TSB 调用 |
| TC-D1-02 | `IdenticalRetryReplaysCachedReplyWithoutReExecution` | !115 | `libvirtrustd` | `stub_libs/libinterfac.so`（记录各 TSB 函数调用计数）+ `GrpcPeerTestClient` | 对每个迁移阶段（`Prepare`、`Exchange`、`Start`、`Transfer`、`Finish`），使用完全相同的 `attempt_id` 和请求负载发送两次：验证第二次返回与第一次一致的业务回复（含 `Exchange` 返回的证书/公钥/tcm2Key、以及会话结束后 `Finish` 的回放），且桩 `libinterfac.so` 中对应有副作用函数（如 `MigrationImportVrootCipher`、`CreateVRoot`、`MigrationNotify`）调用次数严格为 **1** |
| TC-D1-03 | `SameAttemptDifferentPayloadRejectedAsConflict` | !115 | `libvirtrustd` | `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 同一 `attempt_id` 与同一阶段，先发送一次成功请求，再篡改请求负载（如更换 `cipherData`、`cert` 或 `domainName`）重发：验证返回 `gRPC StatusCode::FAILED_PRECONDITION`，且不再次执行业务动作 |
| TC-D1-04 | `ConcurrentDuplicateRequestReturnsInProgressDetail` | !115 / !117 | `libvirtrustd` | `stub_libs/libinterfac.so`（在 `MigrationImportVrootCipher` 阻塞等待门闩）+ `GrpcPeerTestClient` | 首个 `SendVRsourceData` 仍在执行时，并发发送相同 `attempt_id` 和相同负载的第二个 `SendVRsourceData`：验证第二个请求立即返回 `gRPC StatusCode::UNAVAILABLE` 且 `error_details() == "virtrust.migration.step-in-progress"`，不并发二次进入 TSB；放行首个请求后，第三次同请求收到回放成功回复 |
| TC-D1-05 | `DifferentAttemptIdRejectedAgainstActiveSession` | !115 | `libvirtrustd` | `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 目的端存在 `attempt_id = A` 的活跃会话时，使用相同 `uuid` 但 `attempt_id = B` 发送 `ExchangePkAndReport` / `StartMigration` / `SendVRsourceData` / `NotifyVRMigrateResult`：验证返回业务失败（`operation=CHECK_IDENTITY, origin=VALIDATION`），且原活跃会话 A 不被破坏、仍可继续完成 |
| TC-D1-06 | `StaleAttemptReplayBlockedWhenNewAttemptActive` | !115 | `libvirtrustd` | `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 尝试 A 完成后，同一 UUID 开启新尝试 B 处于活跃态；此时迟到的尝试 A 的重发请求到达目的端：验证返回 `FAILED_PRECONDITION`，不会越过当前会话 B 返回旧成功回复 |

---

### 模块 E：结构化业务结果、身份防护与安全清理顺序（对应 `!116`）

#### 用例组 E1：`ArtifactCliValidationTest` `[L0-无桩]`（测试文件：`l0_cli_api_validation_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 测试目标与验证点 |
| --- | --- | --- | --- | --- |
| TC-E1-01 | `MigrateRejectsNonLocalSourceUri` | !116 | `libvirtrust-shared.so` / `virtrust-sh` | 传入远端或非法源 URI（如 `qemu+tls://10.0.0.1/system`、空串）调用 `DomainMigrate` 与 `virtrust-sh -c ... migrate`：验证预检查直接拒绝，返回 `rc=ERROR`、`outcome=FAILED_BEFORE_EFFECT`、`stage=PREFLIGHT`、`side=SOURCE`、`operation=VALIDATE`、`origin=VALIDATION`、`manualCheckRequired=false`，CLI stderr 输出固定结构化诊断 |
| TC-E1-02 | `MigrateRejectsInvalidDestinationUriAndFlags` | !116 | `libvirtrust-shared.so` / `virtrust-sh` | 验证非法目的 URI（非 `qemu+tls://`、非 `/system`、含前导零 IP、含 query/fragment、端口 0 或 >65535、非 IPv4 主机名）以及不支持的 `flags` 全部在预检查拒绝（`outcome=FAILED_BEFORE_EFFECT`, `manualCheckRequired=false`），且日志/输出不回显潜在敏感 URI 原文 |
| TC-E1-03 | `UdsMigrateEndpointIndependentlyValidatesInputs` | !116 | `libvirtrustd` | 绕过 `libvirtrust-shared.so`，直接通过 `/run/virtrust/rpc.sock` 发送非法 `localUri`、非法 `destUri`、非法 `flags`、非法非空 `attempt_id` 的 `DomainMigrate` UDS 请求，验证守护进程独立拦截并返回 `FAILED_BEFORE_EFFECT`（且有效 `attempt_id` 会回填到 reply） |
| TC-E1-04 | `FormatMigrationResultOmitsSensitiveDataAndFormatsFields` | !116 | `libvirtrust-shared.so` | 直接调用公开 API `FormatMigrationResult` 验证：（1）成功结果输出 `"Migration succeeded."`；（2）失败/部分/未知结果包含 `outcome=`、`stage=`、`side=`、`operation=`、`origin=`、`raw_code=`（仅 `hasRawCode=true`）、`confirmed_steps=`、`attempt_id=`、`compensation[i]:` 及 `Manual verification required.` 等精确字段；（3）`DESTINATION_COMMIT + NOTIFY_PEER + GRPC + UNKNOWN` 附加 `"Destination may have committed despite the missing final reply."` |

#### 用例组 E2：`StubbedMigrationFlowTest` `[L1-边界桩]`（测试文件：`l1_migration_result_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 外部桩使用说明 | 测试目标与验证点 |
| --- | --- | --- | --- | --- | --- |
| TC-E2-01 | `EndToEndMigrationSuccessRecordsAllConfirmedStepsAndOrder` | !116 | `libvirtrustd` + `libvirtrust-shared.so` + `virtrust-sh` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer`（或本机双角色协议交互） | 跑通完整离线迁移成功流程：验证返回 `rc=OK`、`outcome=SUCCESS`、`manualCheckRequired=false`、`attemptId` 为合法 32 位小写十六进制、`confirmedSteps` 包含全部 6 个里程碑位（`LibvirtTransferred | DestinationDataAccepted | SourceTsbCommitted | DestinationConfirmed | SourceVRootRemoved | SourceDefinitionUndefined`）；通过桩调用日志验证**严格执行顺序**：`NotifyVRMigrateResult` 收到目的端确认成功**之后**，源端才调用 `RemoveVRoot` 与 `virDomainUndefineFlags` |
| TC-E2-02 | `PreflightRecheckDetectsDomainStateChangeInDaemon` | !116 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so`（在 API 第一次列表返回 `SHUTOFF`，守护进程复核时变为 `RUNNING` 或消失）+ `stub_libs/libinterfac.so` | 验证源端守护进程拿到独占锁后会复核源虚机存在性、UUID/名称一致性和 `SHUTOFF` 状态；变化时返回 `FAILED_BEFORE_EFFECT`、`stage=PREFLIGHT`，不发起任何跨节点 RPC |
| TC-E2-03 | `DestinationKeyExchangeFailureStopsBeforeLibvirtTransfer` | !116 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer`（`ExchangePkAndReport` 返回带 `VERIFY_REPORT` / `TSB` 原始错误码的失败诊断） | 验证源端保留目的端根因诊断（`side=DESTINATION, stage=KEY_EXCHANGE, hasRawCode=true`），不调用 `virDomainMigrate3`，源端虚机和 VRoot 保持不动 |
| TC-E2-04 | `DataTransferBusinessFailureCompensatesOnlyMatchingDestUuid` | !116 / !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer`（`SendVRsourceData` 返回明确业务失败） | 验证两种补偿子场景：（1）目的端 libvirt 虚机 UUID 与本次迁移一致时，源端尝试取消目的端定义并通知目的端结束会话，同时保留源端资源；（2）目的端 libvirt 查到的同名虚机 UUID 不匹配时，**拒绝删除**目的端定义并在 `compensationErrors` 中追加补偿错误、`manualCheckRequired=true` |
| TC-E2-05 | `SourceCleanupRetriesWithinConfiguredBoundAndReportsPartial` | !116 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 配置 `sourceCleanupMaxAttempts=2`：（1）`RemoveVRoot` 第 1 次失败第 2 次成功，验证迁移仍成功完成且调用次数为 2；（2）`RemoveVRoot` 或 `virDomainUndefineFlags` 连续失败 2 次耗尽上限，验证只尝试 2 次，返回 `outcome=PARTIAL`、`stage=SOURCE_CLEANUP`、`manualCheckRequired=true`，`confirmedSteps` 保留 `DestinationConfirmed` 而不置位失败的清理步骤 |
| TC-E2-06 | `SourceCommitFailureDoesNotDeleteSourceOrSendUndo` | !116 / !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so`（源端 `MigrationNotify(success)` 返回失败）+ `GrpcPeerStubServer` | 验证源端 TSB 提交失败时，不向目的端发反向撤销、不删除源端 VRoot 与虚机定义，返回 `manualCheckRequired=true` 且保留 `SOURCE_COMMIT` 根因与原始码 |

---

### 模块 F：节点间 RPC 有界重试、处理中轮询与未知结果收紧（对应 `!117`）

#### 用例组 F1：`StubbedMigrationRetryTest` `[L1-边界桩]`（测试文件：`l1_migration_retry_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 外部桩使用说明 | 测试目标与验证点 |
| --- | --- | --- | --- | --- | --- |
| TC-F1-01 | `TransientUnavailableRetriesWithSameAttemptIdAndSucceeds` | !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 配置 `rpcRetryMaxAttempts=3, rpcRetryInitialBackoffMs=20, rpcRetryMaxBackoffMs=80`。`GrpcPeerStubServer` 在 `PrepareMigration`（及单独验证 `SendVRsourceData`）前 2 次返回普通 `gRPC UNAVAILABLE`，第 3 次返回成功：验证源端自动重试并在第 3 次成功，且 3 次请求携带**完全相同的 `attempt_id`** 与一致负载 |
| TC-F1-02 | `RetryStopsAtConfiguredMaxAttemptsOnPersistentUnavailable` | !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 配置 `rpcRetryMaxAttempts=2, rpcRetryInitialBackoffMs=20, rpcRetryMaxBackoffMs=40`。对端在 `PrepareMigration` 持续返回 `UNAVAILABLE`：验证源端发送请求总数严格为 **2**（不超限），随即收敛返回 `origin=GRPC` 失败诊断 |
| TC-F1-03 | `NonRetryableGrpcErrorDoesNotRetry` | !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 对端返回 `INVALID_ARGUMENT`、`FAILED_PRECONDITION` 或 `ABORTED` 时，验证源端**立即停止（请求次数严格为 1）**，不触发重试 |
| TC-F1-04 | `InProgressPollingDoesNotConsumeNetworkRetryQuota` | !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 配置 `rpcRetryMaxAttempts=2, rpcRetryInitialBackoffMs=20, rpcRetryMaxBackoffMs=40`。对端在 `SendVRsourceData` 连续 4 次返回 `UNAVAILABLE` + `error_details="virtrust.migration.step-in-progress"`，第 5 次返回成功：验证尽管超过 `rpcRetryMaxAttempts=2`，源端仍在阶段总期限内持续轮询直至第 5 次成功 |
| TC-F1-05 | `DataTransferUnknownReplyDoesNotUndoOrDeleteSource` | !117 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 对端在 `SendVRsourceData` 持续 `UNAVAILABLE` 耗尽重试（无有效回复）：验证源端返回 `outcome=UNKNOWN`、`stage=DATA_TRANSFER`、`origin=GRPC`、`manualCheckRequired=true`，且**不调用**目的端 libvirt undefine、**不删除**源端 VRoot 或源端虚机 |
| TC-F1-06 | `MissingFinalNotifyReplyAutoQueriesDestinationAndProceedsIfSuccess` | !117 / !118 | `libvirtrustd` + `libvirtrust-shared.so` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 对端在 `NotifyVRMigrateResult` 耗尽网络重试无回复，随后在源端发起的 `QueryMigrationFinalResult` 自动核查中：先返回 `FINAL_RESULT_IN_PROGRESS`，再返回 `FINAL_RESULT_COMPLETED_SUCCESS`：验证源端据此确认目的端已提交，继续执行源端清理并最终返回 `outcome=SUCCESS` |
| TC-F1-07 | `MissingFinalNotifyReplyAndUnknownQueryPreservesSource` | !117 / !118 | `libvirtrustd` + `libvirtrust-shared.so` + `virtrust-sh` | `stub_libs/libvirt.so` + `stub_libs/libinterfac.so` + `GrpcPeerStubServer` | 对端在 `NotifyVRMigrateResult` 无回复且后续 `QueryMigrationFinalResult` 持续返回 `FINAL_RESULT_UNKNOWN`（或不可达）：验证源端**绝不删除**源端 VRoot 与虚机定义，返回 `outcome=UNKNOWN, stage=DESTINATION_COMMIT, side=SOURCE, operation=NOTIFY_PEER, origin=GRPC, manualCheckRequired=true`；CLI stderr 输出包含 `attempt_id=` 及 `"Destination may have committed despite the missing final reply."` |

---

### 模块 G：目的端最终结果记录与人工核查命令（对应 `!118`）

#### 用例组 G1：`ArtifactQueryValidationTest` `[L0-无桩]`（测试文件：`l0_cli_api_validation_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 测试目标与验证点 |
| --- | --- | --- | --- | --- |
| TC-G1-01 | `CliMigrationResultRejectsInvalidArgsAndNonRoot` | !118 | `virtrust-sh` | （1）缺参/多参、非法 UUID、非法 `desturi`、非法 `attempt-id`（非 32 位小写十六进制）均返回非零并打印参数错误或用法；（2）合法参数在降权非 root 下运行，返回非零且 stderr 包含 `"Migration result query requires root."` |
| TC-G1-02 | `ApiQueryFinalResultReturnsUnknownOnInvalidInputOrNonRoot` | !118 | `libvirtrust-shared.so` | 传入空 UUID、非法 URI、非法 `attemptId` 或非 root 调用 `DomainQueryMigrationFinalResult`，验证安全返回 `MigrationFinalState::Unknown`（不抛异常、不连接 UDS） |

#### 用例组 G2：`StubbedMigrationResultQueryTest` `[L1-边界桩]`（测试文件：`l1_migration_query_test.cpp`）

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 外部桩使用说明 | 测试目标与验证点 |
| --- | --- | --- | --- | --- | --- |
| TC-G2-01 | `DestinationRecordsAndReturnsCompletedSuccessViaRpc` | !118 | `libvirtrustd` | `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 对目的端 `libvirtrustd` 跑完迁移 5 阶段 RPC 且 `NotifyVRMigrateResult(result=0)` 成功结束会话后，调用 `QueryMigrationFinalResult(uuid, attempt_id)`：验证返回 `FINAL_RESULT_COMPLETED_SUCCESS`；同时验证换用错误 UUID 或未知 `attempt_id` 返回 `FINAL_RESULT_UNKNOWN` |
| TC-G2-02 | `DestinationRecordsCompletedFailureWithDiagnostic` | !118 | `libvirtrustd` | `stub_libs/libinterfac.so`（在 `NotifyVRMigrateResult` 阶段注入 `MigrationNotify` 失败，以及单独覆盖源端上报 `request.result != 0` 的失败通知）+ `GrpcPeerTestClient` | 验证目的端 `QueryMigrationFinalResult` 返回 `FINAL_RESULT_COMPLETED_FAILURE`（绝不因 ACK=0 误判成功），并附带目的端业务诊断 |
| TC-G2-03 | `DestinationReportsInProgressWhileFinishIsRunning` | !118 | `libvirtrustd` | `stub_libs/libinterfac.so`（在 `NotifyVRMigrateResult` 的 `MigrationNotify` 阻塞等待门闩）+ `GrpcPeerTestClient` | `NotifyVRMigrateResult` 正在执行期间，并发调用 `QueryMigrationFinalResult`：验证立即返回 `FINAL_RESULT_IN_PROGRESS`（不阻塞等待终态）；放行后再查询返回 `FINAL_RESULT_COMPLETED_SUCCESS` |
| TC-G2-04 | `ManualQueryViaApiAndCliForwardsAllFourStatesWithoutAdmission` | !118 | `libvirtrustd` + `libvirtrust-shared.so` + `virtrust-sh` | `GrpcPeerStubServer`（模拟远端目的节点响应 4 种状态） | 启动本机 `libvirtrustd`，同时外部进程**持有 `/run/virtrust/node-admission.lock` 独占锁**，通过 `DomainQueryMigrationFinalResult` API 与 `virtrust-sh migration-result <uuid> <desturi> <attempt-id>` 分别查询 4 种状态，验证：（1）**不申请节点独占锁、不受 BUSY 阻塞**；（2）`COMPLETED_SUCCESS` 时 CLI 退出码 0 且 stdout 提示核对源端清理；（3）`COMPLETED_FAILURE` 时 CLI 退出码 1 且 stderr 输出格式化诊断；（4）`IN_PROGRESS` 立即展示不轮询阻塞，退出码 1；（5）`UNKNOWN` 退出码 1 且提示核对两端勿重试 |
| TC-G2-05 | `QueryReturnsUnknownWhenDifferentAttemptSessionIsActive` | !118 | `libvirtrustd` | `stub_libs/libinterfac.so` + `GrpcPeerTestClient` | 同一 UUID 上尝试 A 已完成并记录结果，之后启动新尝试 B 处于活跃态；查询尝试 A 的最终结果，验证返回 `FINAL_RESULT_UNKNOWN`（防止旧记录误导当前任务） |

---

### 模块 H：真实环境端到端验收套件（无桩模式）

#### 用例组 H1：`RealEnvE2ETest` `[L2-真实环境]`（测试文件：`l2_real_env_e2e_test.cpp`）

> 运行前提：设置 `VIRTRUST_TEST_MODE=real`，并按需提供环境变量 `VIRTRUST_REAL_SOURCE_URI`（默认 `qemu:///system`）、`VIRTRUST_REAL_DEST_URI`（如 `qemu+tls://<dest-ip>/system`）、`VIRTRUST_REAL_VM_NAME`、`VIRTRUST_REAL_VM_UUID`。未满足前提条件时自动 `GTEST_SKIP()` 并打印缺失变量说明；**本组严禁加载任何 `stub_libs/`**。

| 用例编号 | GTest 用例名 | 对应 PR | 被测产出物 | 测试目标与验证点 |
| --- | --- | --- | --- | --- |
| TC-H1-01 | `RealEnvOrdinaryAdmissionAndListSmoke` | !113 | `libvirtrust-shared.so` / `virtrust-sh` | 在真实 `libvirtd` 与真实 TSB 环境下，确认 `DomainList` 正常、且当本机 `node-admission.lock` 被独占持有时普通变更 CLI/API 立即返回 `BUSY` 不触发真实虚机变更 |
| TC-H1-02 | `RealEnvOfflineMigrationAndManualResultQuery` | !114 ~ !118 | `libvirtrustd` + `virtrust-sh` + `libvirtrust-shared.so` | 在真实双节点环境对已关机的受管测试虚机执行 `DomainMigrate`，验证返回 `outcome=SUCCESS`、全部 6 个 `confirmedSteps` 置位、源端已清理、目的端虚机与 VRoot 正常存在；随后使用返回的 `attemptId` 执行 `virtrust-sh migration-result <uuid> <desturi> <attemptId>` 验证返回 `COMPLETED_SUCCESS` |

---

## 7. 给 Codex 的分阶段实施步骤与验收标准

请 Codex 严格按以下顺序执行，每完成一个阶段进行编译与测试验证：

1. **阶段 0：前置产物安装修复**
   - 修改 `virtrust/src/virtrust/link/CMakeLists.txt` 与 `virtrust/rpm/TSB-agent.spec` 安装 `migration_result.h`；
   - 按 `virtrust/build.sh`（或等价 CMake 命令）完成一次生产产物构建，确认 `virtrust/output/virtrust`（或指定前缀）包含 `bin/libvirtrustd`、`bin/virtrust-sh`、`lib64/libvirtrust-shared.so`、`include/virtrust/{api,base,link}/*.h`。
2. **阶段 1：搭建 `auto_test/` 骨架与公共基础设施**
   - 编写独立 `auto_test/CMakeLists.txt`（绝不引用 `virtrust/src/` 编译目标或私有头文件）；
   - 实现 `common/`（产物路径解析、子进程管理含降权执行、`/run/virtrust` 冲突检测与恢复、临时证书生成、动态端口分配）及 `scripts/run_isolated.sh`。
3. **阶段 2：实现 L0 无桩套件并验证通过**
   - 完成 `l0_daemon_lifecycle_test.cpp` 与 `l0_cli_api_validation_test.cpp`；
   - 通过 `auto_test/scripts/run_isolated.sh --gtest_filter="Artifact*"` 全量跑通。
4. **阶段 3：实现外部边界桩（`stub_libs/` + `grpc_peer_stub`）与 L1 全量套件**
   - 核对 `virtrust/src/virtrust/dllib/libvirt.h` 与 `tsb_agent.h` 的 C 符号签名，确保 `fake_libvirt.cpp`、`fake_tsb_interfac.cpp` 导出符号与 ABI 完全一致；
   - 依次完成并跑通 `l1_ordinary_admission_test.cpp`、`l1_migration_admission_test.cpp`、`l1_migration_replay_test.cpp`、`l1_migration_result_test.cpp`、`l1_migration_retry_test.cpp`、`l1_migration_query_test.cpp`。
5. **阶段 4：实现 L2 真实环境套件与文档**
   - 完成 `l2_real_env_e2e_test.cpp`（默认无真实环境变量时 `GTEST_SKIP`，严禁回退到桩）；
   - 编写 `auto_test/README.md`，说明针对本地构建产物目录和系统 RPM 安装产物（`/usr`）两种运行命令，以及真实环境运行方式。

### 最终验收红线 Checklist

- [ ] `grep -rn "virtrust/src" auto_test/` 无任何将源码作为 `#include` 或 CMake 编译依赖的引用（仅允许说明文档或构建时定位公共 `migrate.proto` 契约）。
- [ ] `auto_test/` 可独立指向 `/usr`（RPM 产物）或 `virtrust/output/virtrust`（源码构建产物）编译并通过全部 L0 + L1 用例。
- [ ] 所有 L0 用例在完全不设置 `LD_LIBRARY_PATH`（零桩）条件下 100% 通过。
- [ ] 所有 L1 用例对外部桩的依赖边界清晰隔离在 `stub_libs/` 与 `grpc_peer_stub` 内，被测 `libvirtrustd` / `virtrust-sh` / `libvirtrust-shared.so` 均为未修改的真实产出物。
- [ ] 所有用例执行完毕后无残留 `libvirtrustd` 僵尸进程、无残留 `/run/virtrust/rpc.sock`、不破坏宿主机环境。
