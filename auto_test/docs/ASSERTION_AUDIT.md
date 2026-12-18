# 第 6 节断言核对

每行对应计划第 6 节的一项用例，入口指向执行断言的 C++ GoogleTest 文件。2026-12-01 重新构建并安装生产产物，以本地前缀及 RPM `/usr` 前缀逐层运行并核对 XML。两者各 56 项通过、2 项因缺少真实环境而跳过。H1-02 另行验证了端口冲突提示，实际双节点迁移待真实环境验收。

| 编号 | 场景入口 | 已核对的观测点 | 本地 / RPM |
|---|---|---|---|
| TC-A1-01 | [HelpAndVersionDoNotRequireConfigOrLock](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 无配置时分别运行 help/version，检查锁文件未创建；实例持锁期间再次运行并检查实例存活。 | 通过 / 通过 |
| TC-A1-02 | [RejectMissingOrInvalidJsonConfig](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 缺参、缺文件、坏 JSON、非对象的配置诊断及无残留；另用真实存在的合法文件区分相对路径与文件不存在。 | 通过 / 通过 |
| TC-A1-03 | [RejectNonFixedUdsPath](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 固定 UDS 路径的空串、其他路径、类型错误、内嵌 NUL 反例，与缺省和显式固定路径的可连接正例。 | 通过 / 通过 |
| TC-A1-04 | [ValidateTlsCertPathCombinations](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 单项为空、单项有值、缺文件、坏 PEM；全空建立明文 TCP gRPC 通道；无客户端证书握手失败，带证书协商 h2 成功。 | 通过 / 通过 |
| TC-A1-05 | [ValidateSourceCleanupMaxAttemptsBounds](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 0、11、负数、字符串拒绝；1 和 10 启动并退出。 | 通过 / 通过 |
| TC-A1-06 | [ValidateRpcRetryConfigBoundsAndRelation](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 三个整数字段上下界、类型、显式倒挂、缺省初值倒挂，最小和最大合法组合。 | 通过 / 通过 |
| TC-A2-01 | [SingleInstanceRejectsSecondDaemonWithoutAffectingFirst](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 第二实例返回持锁诊断；第一实例 PID 存活，socket inode 保持且仍响应真实 UDS RPC。 | 通过 / 通过 |
| TC-A2-02 | [RejectRuntimeDirWithUnsafeModeOrSymlink](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 分别改变权限、属主、替换为符号链接，检查拒绝和相应路径属性。 | 通过 / 通过 |
| TC-A2-03 | [RejectNonRootDaemonStartup](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 降权进程可读合法配置；若日志初始化先失败，用私有可写日志重试，要求明确返回有效 UID 不匹配诊断。 | 通过 / 通过 |
| TC-A2-04 | [CleanStaleUdsAndProtectNonSocketOrActiveUds](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 遗留 socket 可重新监听，普通文件内容保留，活动监听者的 socket inode 保留。 | 通过 / 通过 |
| TC-A2-05 | [GracefulShutdownReleasesLockAndCleansUds](../cpp/tests/l0_daemon_lifecycle_test.cpp) | SIGPIPE 后完成 UDS 请求；分别发送 SIGTERM、SIGINT，断言退出 0、socket 消失、锁可获取及立即重启。 | 通过 / 通过 |
| TC-A2-06 | [StartupFailureReleasesInstanceLock](../cpp/tests/l0_daemon_lifecycle_test.cpp) | 占用 TCP 端口时启动失败，断言锁可获取及 socket 消失；释放端口后原配置可启动。 | 通过 / 通过 |
| TC-B1-01 | [OrdinaryApisReturnBusyWhenExclusiveAdmissionHeld](../cpp/tests/l0_cli_api_validation_test.cpp) | 对三个普通 API 的两条分支分别持外部独占锁，检查 BUSY 及单次调用耗时。 | 通过 / 通过 |
| TC-B1-02 | [CliPrintsBusyMessageAndExitsNonZeroWhenAdmissionBusy](../cpp/tests/l0_cli_api_validation_test.cpp) | 三个 only-tsb CLI 分别校验退出 1 和 stderr 中的忙碌诊断。 | 通过 / 通过 |
| TC-B1-03 | [OrdinaryApisRejectNonRootIncludingOnlyTsb](../cpp/tests/l0_cli_api_validation_test.cpp) | 三个操作的普通及 only-tsb API/CLI 均降权；Create 对同一组有效参数验证 root 得 BUSY、已连接再降权得 ERROR。 | 通过 / 通过 |
| TC-B1-04 | [ParameterValidationFailsBeforeAdmissionLock](../cpp/tests/l0_cli_api_validation_test.cpp) | 持锁时验证空连接、错误 UUID、flags、已连接 Create 缺 name 与 URI 不匹配，均得 ERROR。 | 通过 / 通过 |
| TC-B1-05 | [OrdinaryApisWorkWithoutDaemonRunning](../cpp/tests/l0_cli_api_validation_test.cpp) | 从无运行目录开始，持旧业务锁暂停 API，跨进程探测它确实持有准入，检查新目录权限和锁文件。 | 通过 / 通过 |
| TC-B2-01 | [OrdinaryMutationHoldsSharedLockAndBlocksMigration](../cpp/tests/l1_ordinary_admission_test.cpp) | StopVRoot 门闩期间共享锁可取、独占锁不可取，操作结束后独占可取。 | 通过 / 通过 |
| TC-B2-02 | [DomainCreateRejectsMismatchedExplicitConnectUri](../cpp/tests/l1_ordinary_admission_test.cpp) | 两种显式连接冲突返回 ERROR；检查子进程资源记账、活动子进程及安装程序调用次数。 | 通过 / 通过 |
| TC-B2-03 | [CliCreateTriesCandidateConnectUrisInOrder](../cpp/tests/l1_ordinary_admission_test.cpp) | 按序记录连接候选，检查传给安装器的唯一 URI；覆盖首选连接已成功但后续业务失败。 | 通过 / 通过 |
| TC-B2-04 | [DomainCreateForkExecReleasesChildLockAndHandlesExit](../cpp/tests/l1_ordinary_admission_test.cpp) | 安装器记录 argv 并检查继承的 FD；暂停子进程验证父进程仍持共享锁，分别验证成功、非零退出和信号终止的副作用。 | 通过 / 通过 |
| TC-C1-01 | [SourceDaemonHoldsExclusiveAdmissionDuringMigration](../cpp/tests/l1_migration_admission_test.cpp) | Prepare 门闩期间并发迁移和普通变更得 BUSY，核对诊断和 CLI；结束后实际执行普通变更成功。 | 通过 / 通过 |
| TC-C1-02 | [DestinationDaemonHoldsExclusiveAdmissionAcrossRpcs](../cpp/tests/l1_migration_admission_test.cpp) | 四个阶段间隙逐一探测互斥，不同 UUID 收到目的端 ACQUIRE_ADMISSION，完成后可取锁。 | 通过 / 通过 |
| TC-C1-03 | [DestinationPrepareFailureReleasesAdmissionImmediately](../cpp/tests/l1_migration_admission_test.cpp) | 容量上限造成 Prepare 失败并返回阶段诊断，恢复容量后同 UUID 的新尝试能进入。 | 通过 / 通过 |
| TC-C1-04 | [DestinationMidStageFailureReleasesAdmissionImmediately](../cpp/tests/l1_migration_admission_test.cpp) | 交换时注入可信组件错误，检查原始码、即时释放和新尝试获准。 | 通过 / 通过 |
| TC-C1-05 | [DestinationSessionTimeoutReleasesAdmission](../cpp/tests/l1_migration_admission_test.cpp) | Prepare 后测量约 30 秒真实超时，确认先被占用、后可重新获取。 | 通过 / 通过 |
| TC-D1-01 | [RejectMissingOrMalformedAttemptId](../cpp/tests/l1_migration_replay_test.cpp) | 五阶段分别遍历空 ID、错误长度、大写和非十六进制字符，要求 INVALID_ARGUMENT 且无 TSB 事件。 | 通过 / 通过 |
| TC-D1-02 | [IdenticalRetryReplaysCachedReplyWithoutReExecution](../cpp/tests/l1_migration_replay_test.cpp) | 每阶段比较完整原回复和回放回复，检查交换材料非空、回放未增加事件和关键副作用只发生一次。 | 通过 / 通过 |
| TC-D1-03 | [SameAttemptDifferentPayloadRejectedAsConflict](../cpp/tests/l1_migration_replay_test.cpp) | 同阶段改密文重发，要求 FAILED_PRECONDITION 且导入计数保持为一。 | 通过 / 通过 |
| TC-D1-04 | [ConcurrentDuplicateRequestReturnsInProgressDetail](../cpp/tests/l1_migration_replay_test.cpp) | 首个导入暂停，同请求得到 UNAVAILABLE 及精确二进制详情；放行后再次回放并核对次数。 | 通过 / 通过 |
| TC-D1-05 | [DifferentAttemptIdRejectedAgainstActiveSession](../cpp/tests/l1_migration_replay_test.cpp) | 另一 ID 的四种阶段请求均得到 CHECK_IDENTITY 和 VALIDATION，原会话仍可完成。 | 通过 / 通过 |
| TC-D1-06 | [StaleAttemptReplayBlockedWhenNewAttemptActive](../cpp/tests/l1_migration_replay_test.cpp) | 新尝试已进入后，旧尝试的完成请求得到 FAILED_PRECONDITION。 | 通过 / 通过 |
| TC-E1-01 | [MigrateRejectsNonLocalSourceUri](../cpp/tests/l0_cli_api_validation_test.cpp) | 对远端和空源 URI 分别执行 API 和 CLI，检查预检分类及 CLI stderr。 | 通过 / 通过 |
| TC-E1-02 | [MigrateRejectsInvalidDestinationUriAndFlags](../cpp/tests/l0_cli_api_validation_test.cpp) | API/CLI 覆盖协议、路径、IPv4、端口、查询和片段，核查日志与输出；API 单独验证不支持的 flags。 | 通过 / 通过 |
| TC-E1-03 | [UdsMigrateEndpointIndependentlyValidatesInputs](../cpp/tests/l0_cli_api_validation_test.cpp) | 独立 C++ UDS 探针发四种无效请求，直接断言传输状态、业务码、结构化 outcome 及有效 ID 回填。 | 通过 / 通过 |
| TC-E1-04 | [FormatMigrationResultOmitsSensitiveDataAndFormatsFields](../cpp/tests/l0_cli_api_validation_test.cpp) | 分别构造成功、失败、部分、未知结果，断言诊断字段、步骤、补偿、原始码、人工提示和敏感值省略。 | 通过 / 通过 |
| TC-E2-01 | [EndToEndMigrationSuccessRecordsAllConfirmedStepsAndOrder](../cpp/tests/l1_migration_result_test.cpp) | 暂停最终回复验证两种源清理均未发生；放行后核对事件顺序、六位确认、成功结果、ID，另走 CLI。 | 通过 / 通过 |
| TC-E2-02 | [PreflightRecheckDetectsDomainStateChangeInDaemon](../cpp/tests/l1_migration_result_test.cpp) | 在第二次 GetVRoots 暂停并验证独占，分别改变状态、移除虚机、更名或更换 UUID，检查预检失败和无 Peer 调用。 | 通过 / 通过 |
| TC-E2-03 | [DestinationKeyExchangeFailureStopsBeforeLibvirtTransfer](../cpp/tests/l1_migration_result_test.cpp) | 注入目的端验报告错误，检查 side、stage、operation、origin、原始码及无转移/源清理。 | 通过 / 通过 |
| TC-E2-04 | [DataTransferBusinessFailureCompensatesOnlyMatchingDestUuid](../cpp/tests/l1_migration_result_test.cpp) | 两次执行分别匹配和错配目的 UUID，检查目的端删除数、源端保留、失败通知身份与补偿诊断。 | 通过 / 通过 |
| TC-E2-05 | [SourceCleanupRetriesWithinConfiguredBoundAndReportsPartial](../cpp/tests/l1_migration_result_test.cpp) | RemoveVRoot 失败一次后恢复；RemoveVRoot 和 undefine 各自耗尽两次，核对 PARTIAL、人工提示与精确步骤位。 | 通过 / 通过 |
| TC-E2-06 | [SourceCommitFailureDoesNotDeleteSourceOrSendUndo](../cpp/tests/l1_migration_result_test.cpp) | 源端提交失败，保留 SOURCE_COMMIT、原始码、人工提示，检查无逆向通知和删除副作用。 | 通过 / 通过 |
| TC-F1-01 | [TransientUnavailableRetriesWithSameAttemptIdAndSucceeds](../cpp/tests/l1_migration_retry_test.cpp) | Prepare、数据发送分别独立注入两次 UNAVAILABLE，检查三个请求完全相等且携带 API 返回的 ID。 | 通过 / 通过 |
| TC-F1-02 | [RetryStopsAtConfiguredMaxAttemptsOnPersistentUnavailable](../cpp/tests/l1_migration_retry_test.cpp) | 持续不可用时精确两次 Prepare，返回 GRPC 失败诊断。 | 通过 / 通过 |
| TC-F1-03 | [NonRetryableGrpcErrorDoesNotRetry](../cpp/tests/l1_migration_retry_test.cpp) | 逐一注入三种不可重试状态，每次仅新增一个请求。 | 通过 / 通过 |
| TC-F1-04 | [InProgressPollingDoesNotConsumeNetworkRetryQuota](../cpp/tests/l1_migration_retry_test.cpp) | 连续四次专用处理中详情后第五次成功，超过两次普通网络配额。 | 通过 / 通过 |
| TC-F1-05 | [DataTransferUnknownReplyDoesNotUndoOrDeleteSource](../cpp/tests/l1_migration_retry_test.cpp) | 数据阶段耗尽两次请求，检查 UNKNOWN、阶段、来源、人工提示和无撤销通知或源/目的删除。 | 通过 / 通过 |
| TC-F1-06 | [MissingFinalNotifyReplyAutoQueriesDestinationAndProceedsIfSuccess](../cpp/tests/l1_migration_retry_test.cpp) | 两次最终通知无回复，同 ID 查询先处理中后成功，最后一次查询之后才按序清理。 | 通过 / 通过 |
| TC-F1-07 | [MissingFinalNotifyReplyAndUnknownQueryPreservesSource](../cpp/tests/l1_migration_retry_test.cpp) | API 与 CLI 均触发最终通知未知场景；检查完整诊断、查询 ID 和 CLI 提示，两端不删除。 | 通过 / 通过 |
| TC-G1-01 | [CliMigrationResultRejectsInvalidArgsAndNonRoot](../cpp/tests/l0_cli_api_validation_test.cpp) | 缺参、多参及非法字段分别匹配用法或参数错误，合法参数降权匹配 root 提示。 | 通过 / 通过 |
| TC-G1-02 | [ApiQueryFinalResultReturnsUnknownOnInvalidInputOrNonRoot](../cpp/tests/l0_cli_api_validation_test.cpp) | 在可连接的 UDS 监听路径下检查非法参数及降权调用返回 Unknown，监听队列始终为空。 | 通过 / 通过 |
| TC-G2-01 | [DestinationRecordsAndReturnsCompletedSuccessViaRpc](../cpp/tests/l1_migration_query_test.cpp) | 五阶段完成后查询成功，分别更换 UUID 或尝试 ID 得 UNKNOWN。 | 通过 / 通过 |
| TC-G2-02 | [DestinationRecordsCompletedFailureWithDiagnostic](../cpp/tests/l1_migration_query_test.cpp) | 分别验证目的端 MigrationNotify 注入失败的原始诊断，（DESTINATION、has_raw_code、71），以及源端上报失败、ACK 为零时查询仍返回 COMPLETED_FAILURE。 | 通过 / 通过 |
| TC-G2-03 | [DestinationReportsInProgressWhileFinishIsRunning](../cpp/tests/l1_migration_query_test.cpp) | 结束动作暂停时查询 IN_PROGRESS，放行后得到 COMPLETED_SUCCESS。 | 通过 / 通过 |
| TC-G2-04 | [ManualQueryViaApiAndCliForwardsAllFourStatesWithoutAdmission](../cpp/tests/l1_migration_query_test.cpp) | 独占准入期间分别由 API/CLI 查询四态，核对返回码、输出通道、提示、格式化错误及单次转发次数。 | 通过 / 通过 |
| TC-G2-05 | [QueryReturnsUnknownWhenDifferentAttemptSessionIsActive](../cpp/tests/l1_migration_query_test.cpp) | 先证实 A 已有可查的成功记录，再开始 B，重查 A 得 UNKNOWN。 | 通过 / 通过 |
| TC-H1-01 | [RealEnvOrdinaryAdmissionAndListSmoke](../cpp/tests/l2_real_env_e2e_test.cpp) | 核对目标受管 VM；独占期间 API/CLI 均被拒，前后比较该 VM 的名称、UUID 与状态。 | 跳过 / 跳过 |
| TC-H1-02 | [RealEnvOfflineMigrationAndManualResultQuery](../cpp/tests/l2_real_env_e2e_test.cpp) | 配置端口占用时报明共享网络命名空间及处理办法；迁移前核对关机源目标，迁移后核对六位、成功、两端定义和受管列表，再用返回 ID 查询成功。 | 跳过 / 跳过 |
