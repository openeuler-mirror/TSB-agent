# tsb 差分包 —— 内核 6.6 适配 + firewall 模块
# 基准目录: H:\prev_tsb\tsb
# 生成时间: 2026-12-01 12:35

================================================================
重要说明：本补丁为「向后兼容」的增量补丁
================================================================

所有内核 API 改动均采用

    #if   LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0)
        ... 6.6 新写法 ...
    #elif LINUX_VERSION_CODE >= KERNEL_VERSION(5,10,0)
        ... 5.10 写法 ...
    #else
        ... 基准原有写法（完整保留，未被删除）...
    #endif

的三段式条件编译结构。
基准代码中的旧 API 调用全部保留在 #else / #elif 分支中，
在 5.x / 4.x / 3.x 内核上编译时仍然走原有逻辑，功能不受影响。
仅在 6.6 内核上编译时，预处理器才会选用新分支。


================================================================
一、内核 6.6 适配（9 个文件，共 50 处版本门控）
================================================================

[platform 模块]

  hook/syscall.c                       门控 1 处
      6.6 分支: ARM64 下 syscall 表变为只读映射，改用 vmap 重映射后写入
      (#if 6.6 && CONFIG_ARM64 ... #else 保留原有 wirte_syscall_enrty 实现)
      x86_64 仍走原有 cr0 方案，互不影响

  policy/feature_configure.c           门控 2 处
      第 1 处: 6.6 下新增 #include <linux/mnt_idmapping.h>
      第 2 处: vfs_mkdir 签名变更
              #if   6.6    -> vfs_mkdir(&nop_mnt_idmap, ...)
              #elif 5.15   -> vfs_mkdir(&init_user_ns, ...)      （原有）
              #else        -> vfs_mkdir(d_inode(...), ...)        （原有）

  utils/write_protect.c                门控 1 处
      #if   6.6  -> ptep = pte_offset_kernel(pmd, addr)
      #else      -> ptep = pte_offset_map(pmd, addr)             （原有）


[dmeasure 模块]

  task/task.c                          门控 14 处
      1) 6.6 下新增 #include <linux/mmap_lock.h>
                        #include <linux/tracepoint.h>
      2) 进程退出监测:
         #if   6.6  -> register_tracepoint_init()   （查找 sched_process_exit）
         #else      -> profile_event_register(PROFILE_TASK_EXIT, ...)  （原有，保留）
      3) 进程地址空间加锁:
         #if   6.6  -> mmap_read_lock(mm) / mmap_read_unlock(mm)
         #elif 5.10 -> down_read(&mm->mmap_lock) / up_read(...)       （原有）
         #else      -> down_read(&mm->mmap_sem)  / up_read(...)       （原有）
      4) VMA 遍历:
         #if   6.6  -> VMA_ITERATOR(vmi, mm, 0); for_each_vma(vmi, vma)
         #else      -> for (vma = mm->mmap; vma; vma = vma->vm_next)  （原有）
      5) get_user_pages_remote 参数个数:
         #if   6.6   -> (mm, from, n, flags, pages, NULL)             6 参
         #elif 5.10  -> (mm, from, n, flags, pages, NULL, NULL)       7 参 （原有）
         #elif 4.10  -> (task, mm, from, n, flags, pages, NULL, NULL)    （原有）
         #else       -> 更早期写法                                        （原有）

  process_identity/process_identity.c  门控 12 处（两组独立路径）
      每组包含:
        mmap_read_lock / down_read(mmap_lock) / down_read(mmap_sem)
        find_vma(mm,0) != NULL      vs   mm->mmap != NULL
        VMA_ITERATOR + for_each_vma vs   for (vma = mm->mmap; vma; vma = vma->vm_next)
        mmap_read_unlock / up_read
      旧写法全部保留在 #else 分支

  modules/modules/modules.c            门控 6 处
      模块代码段地址获取，core_layout 在 6.6 改为 mem[MOD_TEXT]:
        #if   6.6    -> mod->mem[MOD_TEXT].size / .base
        #elif 4.5    -> mod->core_layout.text_size / .base          （原有）
        #else        -> mod->core_text_size / mod->module_core      （原有）
      涉及 6 处:
        取代码段大小、算 link_once 差值、sm3_update 两处、
        跳转表 memcmp、mod_info->base 快照 memcpy


[smeasure 模块]

  engine/smeasure_engine.c             门控 3 处
      1) 6.6 下新增 #include <linux/percpu_counter.h>
      2) rss_stat 结构变更:
         #if   6.6   -> struct percpu_counter* fbc = &mm->rss_stat[MM_ANONPAGES];
                        local_irq_save ... fbc->count += diff ... local_irq_restore
         #elif 5.5   -> atomic_long_add(pages, &mm->rss_stat.count[MM_FILEPAGES]) （原有）
         #else       -> add_mm_counter(...)                                       （原有）
      3) get_user_pages_remote 参数个数（6/7/8 参，各级旧写法均保留）

  protection/process_protect.c         门控 4 处
      1) 6.6 下新增 #include <linux/tracepoint.h>
      2) 进程退出监测:
         #if   6.6  -> register_tracepoint_init()
         #else      -> profile_event_register(PROFILE_TASK_EXIT, ...)  （原有，保留）
      3) tracepoint 查找 / 注册 / 注销 各 1 处


[accessctl 模块]

  policy/list_fac.c                    门控 7 处
      1) 6.6 下新增 #include <linux/mmap_lock.h>
      2) get_user_pages 参数个数:
         #if   6.6   -> get_user_pages(from, npages, 0, pages)                    4 参
         #elif 4.6   -> get_user_pages(from, npages, 0, pages, NULL)              5 参 （原有）
         #else       -> get_user_pages(task, mm, from, npages, 0, 0, pages, NULL)    （原有）
      3) mmap_read_lock / down_read(mmap_lock) / down_read(mmap_sem)
      4) find_vma(mm,0)  vs  mm->mmap
      5) VMA_ITERATOR + for_each_vma  vs  for (... vm_next)
      6) mmap_read_unlock / up_read


================================================================
二、新增 firewall 模块（httcnet.ko）
================================================================
  kernel/firewall/                 34 个文件
      基于 netfilter 的端口/IP 过滤模块，基准版本中完全没有此模块。
      依赖 platform 模块导出的:
        httcsec_io_command_register / httcsec_io_command_unregister
        kernel_audit_log
        get_global_feature_conf
        register_feature_conf_notify / unregister_feature_conf_notify
        httc_protect_module_on / check_module_protect_status
      使用 feature_configure.h 中的 FEATURE_NET 枚举作为特性通知索引。


================================================================
三、配套与支撑文件
================================================================

  platform/policy/feature_configure.h
      新增 FEATURE_NET 枚举（追加在末尾，不改变 FEATURE_WHITELIST ~
      FEATURE_FAC 的原有取值 1~6），供 firewall 模块注册特性通知使用。
      新增 struct global_conf / struct tsb_* 等类型定义。
      FEATURE_MAX 由 7 变为 8，仅用于数组大小与边界检查，属放大，无兼容风险。

  smeasure/protection/process_protect.h
      新增 get_protect_switch() / is_protect_task() 声明。
      这两个函数在基准 .c 中已存在，本包仅补声明，
      避免 6.6 下 -Werror=implicit-function-declaration 报错。

  kernel/platform/Makefile
      注释掉对 httc_file_capture/file_capture/Module.symvers 的引用。
      该目录不在基准中，保留引用会导致 modpost 阶段失败。

  kernel/smeasure/Makefile
      同上，注释掉 httc_file_capture 引用，并保持基准的对象列表
      （不引入 blacklist / exp_path_policy / encryption/sm2）。

  kernel/accessctl/Makefile
      使用基准版本，不引入 ex_whitelist/modify_whitelist。

  build_tsb.sh
      解注释 firewall 编译段，使 httcnet.ko 参与构建。

  kernel/srv
      新增 start_net() 加载 httcnet.ko
      tsb_start() 中在 start_fac 之后调用 start_net
      tsb_stop() 中增加 rmmod httcnet


================================================================
四、本包未包含的内容（相对当前项目做了裁剪）
================================================================

  为使补丁在基准上可独立编译，以下业务模块未纳入:

    业务模块（未包含）
      kernel/encryption/sm2/
      kernel/accessctl/ex_whitelist/          (modify_whitelist)
      kernel/smeasure/policy/blacklist/
      kernel/smeasure/policy/exp_path_policy/
      kernel/dmeasure/ptrace/
      platform/tpcm/tpcm_real.c 中的 sync_measure_zone_to_tpcm 度量区上报功能

    文件裁剪
      list_fac.c        剔除 modify_whitelist 的 include / ioctl / init / exit 调用
      smeasure_engine.c 剔除无条件 include 的 sm2.h（未使用该库任何符号）
                        BLACKLIST / EXP_PATH 相关代码本就在 #ifdef 内，
                        未定义宏即不参与编译
      modules.c         剔除 sync_dmeasure_modinfo / sync_measure_zone_to_tpcm
                        等度量区上报逻辑，仅保留 6 处 mem[MOD_TEXT] 的 6.6 适配

    以上裁剪均不影响原有安全功能（白名单校验、动态度量、审计上报）。


================================================================
五、需要留意的行为变化
================================================================

  1) module_param 权限收紧
     基准: module_param(syscall_table, ulong, 0644)
     补丁: module_param(syscall_table, ulong, 0400)
     涉及 syscall_table / init_mm_address / tasklistlock / start_text /
          end_text / k_kallsyms_lookup_name / modules_addr 等
     影响: 加载后无法通过 /sys/module/*/parameters/ 读写，
           需在 insmod 时通过参数传入

  2) process_protect.c 并发模型重构（与本补丁的 6.6 适配无关）
     基准: static struct process_node protect_list[PROCESS_MAX_NUM] + mutex
     补丁: RCU 链表 list_head + spinlock + call_rcu 延迟释放
     该重构来自独立业务提交，恰好与本文件的 tracepoint 改造同文件，
     按整文件保留原则一并纳入。功能语义等价，但不再有数组上限。

  3) firewall 模块默认随 srv 加载
     若 /usr/local/httcsec/conf/network_config.data 为空或不存在，
     加载后不拦截任何流量，等同于未启用。
     如不需要，注释 srv 中 start_net() 调用即可。


================================================================
六、已知限制
================================================================

  task.c 与 process_protect.c 的 6.6 分支使用 for_each_kernel_tracepoint
  查找 sched_process_exit tracepoint。该 API 在 Linux 主线 6.6 已被移除，
  但 openEuler 6.6.0-145 内核仍导出，故本环境可正常编译运行。

  若迁移到主线 6.6 或更高版本内核，这两个文件需改用直接指定 tracepoint
  符号的方式注册（如 __tracepoint_sched_process_exit），届时需重新适配。


================================================================
七、编译验证结果
================================================================

  验证环境: 6.6.0-145.1.29.166.oe2403sp1.aarch64
  验证方式: 在纯净基准上应用本补丁后执行 ./build_tsb.sh

  基准（未打补丁）:
      platform   1 个错误，无产物
      smeasure   2 个错误，无产物
      dmeasure   9 个错误，无产物
      accessctl  4 个错误，无产物
      firewall   基准无此模块

  应用本补丁后:
      编译错误 0 个
      platform.ko        5,356,512 字节
      httcsmeasure.ko    2,184,264 字节
      httcdmeasure.ko    3,726,192 字节
      httcfac.ko         1,345,976 字节
      httcnet.ko         1,378,000 字节
      libhttctsb.so         89,000 字节
      全部模块 vermagic 均为 6.6.0-145.1.29.166.oe2403sp1.aarch64

  模块依赖关系:
      platform.ko       depends: httctcs, httctdd
      httcsmeasure.ko   depends: platform
      httcdmeasure.ko   depends: platform, httcsmeasure
      httcfac.ko        depends: platform, httcdmeasure, httcsmeasure
      httcnet.ko        depends: platform


================================================================
八、使用方法
================================================================

  tar xzf tsb-kernel6.6-firewall-delta.tar.gz
  cd tsb
  ./apply-delta.sh <基准tsb目录>
  cd <基准tsb目录>
  ./build_tsb.sh


================================================================
全部文件清单
================================================================
  apply-delta.sh
  build_tsb.sh
  kernel/accessctl/Makefile
  kernel/accessctl/policy/list_fac.c
  kernel/dmeasure/modules/modules/modules.c
  kernel/dmeasure/process_identity/process_identity.c
  kernel/dmeasure/task/task.c
  kernel/firewall/Makefile
  kernel/firewall/common/net/fwIpList.c
  kernel/firewall/common/net/fwIpList.h
  kernel/firewall/common/net/fwPortList.c
  kernel/firewall/common/net/fwPortList.h
  kernel/firewall/common/xobject.c
  kernel/firewall/common/xobject.h
  kernel/firewall/filter.c
  kernel/firewall/filter.h
  kernel/firewall/globals.c
  kernel/firewall/globals.h
  kernel/firewall/include/audit_fmt.h
  kernel/firewall/include/const_def.h
  kernel/firewall/include/ctl_fmt.h
  kernel/firewall/include/data_types.h
  kernel/firewall/include/fw_mod.h
  kernel/firewall/include/linux_kernel_port.h
  kernel/firewall/include/misc/list_head.h
  kernel/firewall/include/misc/net_misc.h
  kernel/firewall/include/net/addr.h
  kernel/firewall/include/net/ethernet.h
  kernel/firewall/include/net/inet_protocol.h
  kernel/firewall/include/net/ip_hdr.h
  kernel/firewall/include/net/tcp_hdr.h
  kernel/firewall/include/net/udp_hdr.h
  kernel/firewall/include/net_misc.h
  kernel/firewall/include/precompile.h
  kernel/firewall/include/xPortCtrlDef.h
  kernel/firewall/init.c
  kernel/firewall/init.h
  kernel/firewall/load_net.sh
  kernel/firewall/main.c
  kernel/firewall/scheme.h
  kernel/firewall/unload_net.sh
  kernel/platform/Makefile
  kernel/platform/hook/syscall.c
  kernel/platform/policy/feature_configure.c
  kernel/platform/policy/feature_configure.h
  kernel/platform/utils/write_protect.c
  kernel/smeasure/Makefile
  kernel/smeasure/engine/smeasure_engine.c
  kernel/smeasure/protection/process_protect.c
  kernel/smeasure/protection/process_protect.h
  kernel/srv
