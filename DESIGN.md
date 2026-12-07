# ufg — 通用火焰图生成器 设计文档

> 状态：草案 v0.1 · 2026-12-05
> 技术栈：Go + cilium/ebpf（BPF 程序用 C 编写、CO-RE、bpf2go 嵌入）

---

## 1. 目标与非目标

### 目标

1. **一个二进制，五种火焰图**：内置 `oncpu`、`offcpu`、`wakeup`、`offwake`、`pagefault`，一条命令完成「采集 → 符号化 → 渲染」。
2. **通用**：五种图共用一套数据模型、符号化器和渲染器。新增一种火焰图时，只需要写一个 BPF 程序和一个很薄的 Go 采集器。
3. **低开销**：在内核里按栈聚合，用户态只在采集结束时读一次 map，不逐事件上报。
4. **兼容生态**：可以导出标准 folded 格式，给 flamegraph.pl、inferno、speedscope 用。也可以读入 folded 文件离线渲染，例如来自 BCC 或 perf 的数据。
5. **部署简单**：静态链接的单个二进制。依赖 CO-RE，目标机不需要编译器和内核头文件。
6. **可扩展到任意探针**：用户可以用声明式的 ProbeSpec 把任意 kprobe、uprobe、tracepoint 或 perf 事件关联到栈。也可以用自然语言描述问题，由配方库或可选的大模型规划器生成 ProbeSpec，见 §9。

### 非目标（v1）

- 不支持 macOS/Windows 上的采集，但 `ufg render` 离线渲染跨平台可用。
- 不做持续 profiling 服务（Parca/Pyroscope 那类），只做一次性采集。
- 默认沿帧指针回溯用户栈；`--unwind dwarf` 按 `.eh_frame` 展开指定进程的栈（§7.3），系统范围的 DWARF 展开不在范围内。

---

## 2. 总体架构

### 2.1 总览

```
                          ┌──────────── 输入 ────────────┐
   ufg record <内置类型>   ufg record -f spec.yaml / --recipe   ufg plan "描述"   ufg render -i x.folded
          │                       │                              │                   │
          │                       │                ┌─────────────┴────────────┐      │
          │                       │                │ Planner                  │      │
          │                       │                │  RecipePlanner（关键词）  │      │
          │                       │                │  LLMPlanner（可选，工具）  │      │
          │                       │                └─────────────┬────────────┘      │
          │                       ▼                              ▼                   │
          │                  ProbeSpec ◄─────────────────────────┘                   │
          │                       │                                                  │
          │                 Validator + 预探测（符号存在、黑名单、内联、开销）              │
          ▼                       ▼                                                  │
   ┌──────────────── Collector（Go，cilium/ebpf）────────────────┐                   │
   │ 设置 .rodata 参数 → 加载预编译 BPF → attach → 等待 → 读 map    │                   │
   └──────────────────────────────┬──────────────────────────────┘                   │
                                  │ RawSample{栈段[], value}                          │
                                  ▼                                                  │
                    Symbolizer（kallsyms / ELF / perf-PID.map）                       │
                                  ▼                                                  │
                    profile.Profile{Type, Unit, Samples[]} ◄────── ReadFolded ───────┘
                                  ▼
                     Render：folded / SVG
```

### 2.2 内核侧（全部预编译，CO-RE）

| BPF 程序 | 挂载点 | 用途 |
|---|---|---|
| `sampler.bpf.c` | perf_event（CPU_CLOCK / PAGE_FAULTS） | on-cpu、pagefault |
| `offcpu.bpf.c` | `tp_btf/sched_switch` | off-cpu |
| `wakeup.bpf.c` | `sched_switch` + `sched_waking` | wakeup |
| `offwake.bpf.c` | `sched_switch` + `sched_waking` | offwake |
| `probe.bpf.c` | 任意 kprobe、uprobe、tracepoint | 自定义探针（ProbeSpec，§9） |

共同约定：输出都是 `counts: key → u64`，key 里含若干个 `stack_id`；栈存在 `stacks`（STACK_TRACE map）；丢失计数存在 `errors`。用户态的差别只在于一个 key 里有几段栈、怎样拼接。

### 2.3 用户侧模块

| 模块 | 职责 |
|---|---|
| `internal/profile` | 统一数据模型（Frame/Sample/Profile）、调用树、folded 读写 |
| `internal/collector` | Collector 接口与注册表：五种内置图 + 通用探针 |
| `internal/spec` | ProbeSpec 解析（YAML / 一行式）、静态校验、运行环境检查与探针列表、开销估算（预探测本身挂 BPF，在 `internal/collector`） |
| `internal/recipe` | 内置配方（`internal/recipe/recipes/*.yaml`，go:embed）、参数代入、RecipePlanner（关键词匹配） |
| `internal/planner` | LLMPlanner（可选，M7，OpenAI；只输出 ProbeSpec）、查询工具、脱敏 |
| `internal/envprobe` | 查内核函数、tracepoint、ELF 符号（CLI 和大模型共用） |
| `internal/symbolize` | 内核与用户态符号化 |
| `internal/render` | folded、可交互 SVG，按类型配色（HTML 在路线图中） |

### 2.4 核心设计原则

1. **统一模型**：所有火焰图都规约为「根 → 叶的帧序列 + 数值」。采集和渲染之间只通过 `Profile` 交互。
2. **零运行时编译**：BPF 全部预编译。ProbeSpec 只通过 `.rodata` 参数和挂载位置来定制程序（见 §9.3）。
3. **大模型可选**：核心不依赖大模型。大模型只是 ProbeSpec 的生成者之一，产出要经过同样的校验。

### 2.5 实现状态（2026-12-07）

- **M1 已完成**：`internal/profile`（数据模型、调用树、folded 读写）、`internal/render`（可交互 SVG：悬停、点击缩放、Ctrl-F 搜索；五种配色）、kallsyms 符号化、`ufg list` / `ufg render`。
- **M2 已完成**：`oncpu`、`offcpu` 采集器、`ufg record`、用户态 ELF 符号化、采集期间每 200ms 预取进程映射、丢失事件分类统计、`--stack-storage`。与 BCC `profile` 对比，on-cpu 各进程占比相差 ≤2 个百分点；与 bpftrace 对比，off-cpu 各进程占比相差 ≤0.6 个百分点。
- **M3 已完成**：`wakeup`、`offwake`、`pagefault`（`--fault all|major|minor`、`--period`）采集器；剥离内核栈叶子端的跟踪框架帧；聚合 map 容量随 `--stack-storage` 放大。集成测试用已知答案验证：
  - pagefault：触碰 5000 个新页，all/minor 计为 5000、major 为 0，`--period 10` 换算后仍为 5000；
  - wakeup / offwake：管道读写的唤醒链路，唤醒者栈中的 `pipeWriter` 与 `pipe_write`、阻塞栈中的 `pipeReader` 均被正确关联，阻塞时长与理论值一致。
- **栈正确性验证（`test/cdemo/`）**：用 C 编写的演示程序，每个都有固定的调用链和 2:1 的时间比例，交叉编译后在 Linux 上由 `run.sh` 采集、`verify.py` 逐条核对。核心判据：凡是包含演示叶子函数的栈，必须带有完整、连续、顺序正确的用户态调用链，用户帧位于内核帧之前，内核路径按序出现；offwake 的唤醒者一侧要整体倒置。结果：
  - oncpu：450 个样本 100% 链完整，两条路径之比 2.10，perf 为 2.09，调用链与 perf 逐帧一致（perf 在 arm64 上会用 LR 补帧，导致调用者重复一次，比较前已合并）；
  - offcpu：用户链之后接 `__arm64_sys_nanosleep → hrtimer_nanosleep → do_nanosleep → schedule`，比例 1.94，5 秒窗口内计入 4.88 秒；
  - wakeup：`ufg-reader ← ufg-writer`，唤醒者栈 `writer_outer → writer_notify → … → vfs_write → pipe_write → … → try_to_wake_up`，计入 4.92 秒；
  - offwake：阻塞侧 `reader_outer → reader_inner → … → pipe_read → schedule`，`--` 之后是倒置的完整写路径，最后是 `ufg-writer`，计入 4.93 秒；
  - wakeup/offwake 配对（`wakepair_demo`）：一个 reader 交替被两个 waker 唤醒，wakeup 中两个唤醒者的栈互不混杂，比例 2.01；offwake 中 `reader_a_wait` 只与 `waker_a_notify` 配对、`reader_b_wait` 只与 `waker_b_notify` 配对，交叉配对权重为 0；
  - pagefault（`pagefault_demo`）：minor 两条路径 100% 链完整，比例 2.00，总数与 `perf stat` 完全相同（67584）；major 缺页 100% 落在 `major_outer → major_read`（解除映射 + `fadvise(DONTNEED)` + `MADV_RANDOM` 制造），匿名内存路径为 0，总数 87844，perf stat 为 87912；
  - mutex 争用（`mutex_demo`，经过真实的 glibc `pthread_mutex_lock/unlock`）：wakeup 中 `mx-waiter ← mx-holder`，唤醒者栈 `hold_x → holder_unlock_x → (libc) → __arm64_sys_futex → futex_wake → wake_up_q → try_to_wake_up`，两个解锁点之比 1.98；offwake 阻塞侧 `waiter_lock → pthread_mutex_lock → (libc) → futex_wait → futex_wait_queue → schedule`，两侧栈 100% 完整；
  - 无帧记录叶子（`leaf_demo`，naked 函数）：on-cpu 与 off-cpu 都还原出 `main → *_outer → *_mid → naked_*`，修复前的版本缺少 `*_mid`；其余 demo 的叶子都有帧记录，校验其调用链没有出现重复帧；
  - 调试文件（`oncpu_demo_stripped`）：strip 后的 oncpu_demo，符号只在 `.debug/oncpu_demo_stripped.debug` 中，ufg 经 `.gnu_debuglink` 还原出 100% 完整的调用链；移走调试文件的对照组中样本全部只剩 `[oncpu_demo_stripped]`。
- 以上均在 Ubuntu 22.04 / 内核 6.8 / arm64 上验证；x86_64 的验证见下方「x86_64」。
- **已知限制**：短命进程在被预取前退出时无法符号化（v2 用 exec/exit 钩子解决）；进程频繁创建时栈表冲突较多，可用 `--stack-storage` 缓解。
- **调试文件**：被 strip 的二进制按 build-id / `.gnu_debuglink` 查找调试文件并合并符号表（§5.3）。单元测试用 `internal/symbolize/testdata/debuginfo/` 中的样本覆盖全部查找位置及 CRC、build-id 不匹配时的拒绝；集成验证见下方 `oncpu_demo_stripped`。
- **无帧记录的叶子函数（arm64）**：叶子函数没有建立帧记录时，调用者的返回地址只在 LR 中，仅靠帧指针回溯会丢掉叶子的直接调用者（例如 `__pthread_mutex_unlock_usercnt → __lll_lock_wake` 中的前者）。BPF 侧经 `bpf_task_pt_regs` 记下用户态 LR（`stack_key.user_lr`），用户态在「LR ≠ 栈中第二帧、LR 不在叶子函数内、LR 可解析」时补上这一帧（`insertLeafCaller`），因此不会像 perf 那样产生重复帧。需要 5.15+（更早的内核自动跳过）。x86_64 没有链接寄存器，返回地址在栈顶：BPF 读出用户态 `[sp]`，只有当它前面紧挨一条 call 指令（`E8 rel32`，或 `FF /2` 的各种间接调用）时才作为候选，再交给同一个 `insertLeafCaller`。函数中间的 `[sp]` 多半是局部变量或保存的寄存器，call 指令的检查把它们挡在外面。
- **M4 已完成**（交互式 HTML 与进程退出前快照移入路线图，见 §11）：
  - 已完成：C++ / Rust 符号还原（`--demangle short|full|none`）；JIT 符号（`/tmp/perf-<pid>.map`）。C demo 验证：`cpp_demo` 默认得到 `main → ufg::Engine::run_a → ufg::Worker<2>::spin`，`--demangle full` 得到带参数的 `ufg::Engine::run_a(long)`，均无残留的 mangled 名字；`jit_demo` 在匿名映射中生成两段相同的代码，按 perf map 区分为 `jit_spin_a` / `jit_spin_b`（比例约 2:1），JIT 帧标为 `_[j]`，其调用者 `jit_call` 由 LR 补回。
- **M5 已完成**：自定义探针（§9）。`internal/spec`（ProbeSpec 的 YAML 与一行式解析、静态校验、运行环境检查、开销估算）、`bpf/probe.bpf.c`（kprobe/kretprobe、uprobe/uretprobe、tracepoint；count / latency / arg / retval / field）、`ufg record -f spec.yaml` 与 `ufg record <探针点> --value …`、`ufg probe ls kernel|tracepoint|user`。验证：
  - Go 集成测试（`TestProbe*`）：测试线程向 /dev/null 写 20 次、每次 1000 字节，tracepoint 与 kprobe 的 count 都在 `probeWrite` 下精确为 20，`kprobe:vfs_write` arg3、`kretprobe:vfs_write` retval、`sys_enter_write` 的 `count` 字段都精确为 20000；`sampling.every 5` 换算后仍为 20；min / max 过滤在边界处含 / 不含都正确。latency：5 次 50ms 的 nanosleep，`hrtimer_nanosleep` 的 kprobe+kretprobe 与 `sys_enter/exit_nanosleep` 两个 tracepoint 放在同一 spec 中，各自计入约 254ms。预探测测出的频率与负载一致（约 820 次/秒）；全系统采集时不记录 ufg 自己。
  - C demo（`probe_demo`，经过真实的 glibc malloc）：一行式 `uprobe:libc:malloc` 的次数之比 alloc_big : alloc_small 精确为 1 : 4，`--value arg1` 的字节数之比精确为 4 : 1，100% 带有 `main → alloc_round → alloc_{big,small} → malloc`（malloc 的直接调用者由入口处的返回地址补回）；YAML spec 中两对 uprobe/uretprobe 的 latency 之比 1.88（理论 2 : 1，fast_op 的固定开销占比更大），两条链 100% 完整。
- **USDT（count / latency）已完成**：`usdt:PATH:PROVIDER:NAME`、`ufg probe ls usdt`。单元测试用 `internal/spec/testdata/usdt/`（真实 `<sys/sdt.h>` 编译，一个带信号量、展开在两处的探针和一个不带信号量的探针）独立核对解析结果：每个位置在文件中都是 `nop`，落在调用它的函数内，信号量指向 `.probes` 节中的变量。C demo（`usdt_demo`）：带信号量、两个位置的 `req__start` 计数 handle_fast : handle_slow = 2.02，不带信号量的 `tick` 为 2.000，两者 100% 链完整；`req__start → req__done` 的 latency 之比 1.86（理论 2 : 1），4 秒内计入 3.92 秒。
- **M6 已完成**：配方库（§9.4）。前提三项：`perf:` 探针、按值配对（`match`）、配方的 `requires`。验证：
  - `perf:` 探针（`TestProbePerf`）：`perf:sw:page-faults` 在 `touchPages` 下精确为 5000（与内置 pagefault 图相同，`sampling.every 10` 换算后仍为 5000），major 为 0；`perf:sw:cpu-clock` 199 Hz × 600ms 采到 119 个样本。在 C demo 上与内置图对比：`pagefault_demo` 两条 minor 路径与 major 路径的比例一致，`oncpu_demo` 为 196 / 97（内置 oncpu 为 195 / 98）。
  - `match`（`TestProbeMatch`）：线程 A `write(fd, K)`、线程 B 等 20ms 后 `read(fd, K)`，入口与出口按 `[fd, count]` 或 `count` 配对，10 轮计入 215.9ms（理论 200ms 加调度延迟）；同一 spec 按线程配对时为 0。真实块设备上 `dd oflag=direct` 的请求按 `[dev, sector]` 配对，延迟记在 `dd` 的提交栈下，部分由 kworker 下发（见配方说明的局限）。
  - 配方（`internal/recipe`）：15 个配方全部能用默认参数代入并通过校验；字符串参数不能借引号、换行、花括号改动 spec；规划器的 27 条「描述 → 配方」用例全部命中（含应当给出多个候选、应当不命中的描述）。集成测试（`recipe_linux_test.go`）在已知负载上核对数值：syscall-latency（10 × 20ms nanosleep，209–216ms）、futex-wait（10 × 20ms 超时等待，214ms）、context-switches（50 次睡眠，精确 50）、mmap-growth（20 × 3MB，精确 62914560 字节）、page-faults（5000，every 10 时仍为 5000）、cpu（116 个样本）；fsync-latency、block-io-latency 只核对「非零且不超过运行时间」与 `min` 过滤；cache-misses 在没有硬件计数器的虚拟机里给出明确的错误。C demo 中 `--recipe malloc-bytes` 代替一行式的 `--value arg1`，比例仍精确为 4 : 1。
  - tcp-retransmit：在虚拟机的 `lo` 上临时加 `tc qdisc … netem loss 5%`，用 Python 在回环上做 4 秒 TCP 传输，全系统按配方采集，计数与同一时段 `/proc/net/snmp` 的 RetransSegs 增量完全相同（两次分别为 131 / 131、320 / 320）；第二次中 308 次的内核栈经过 `tcp_ack`（快速重传 / RACK），12 次经过 `tcp_retransmit_timer`（超时重传）。约一半事件发生在软中断里，当前任务是 swapper，与配方说明一致。测完删除 netem。这个测试会改动网络配置，没有放进自动化测试。
  - direct-reclaim：不制造整机内存压力（可能触发 OOM、杀掉 sshd），而是在临时 cgroup（`memory.max=64M`）里用 dd 写 256MB 缓冲文件，压力只落在这个 cgroup 上。回收停顿（22.4ms）全部记在 `memcg` 探针、`dd → write → ext4_buffered_write_iter → generic_perform_write → …` 下，整机直接回收为 0；用一行式 count 数 `mm_vmscan_memcg_reclaim_begin` 得到 1806 次，与该 cgroup `memory.events` 的 `max` 计数（1806）完全相同。测完删除 cgroup 与文件。整机直接回收（`direct` 探针）没有实测。
  - 整机直接回收（arm64 VM，6.8，3.8GB 内存、无 swap）：先持有 2.4GB 匿名内存，再由 4 个进程反复申请并写满 300MB、同时读大文件，持续约 8 秒；配方记到 5 次 `direct` 停顿，与 `/proc/vmstat` 的 allocstall 增量、tracefs 中 `mm_vmscan_direct_reclaim_begin` 的条数都是 5。只做一次性的大块申请时 kswapd 跟得上，几乎没有直接回收。
  - 入口与出口类型不同（arm64 VM，按线程配对）：`kprobe:hrtimer_nanosleep → tracepoint:syscalls:sys_exit_clock_nanosleep` 与 `tracepoint:syscalls:sys_enter_clock_nanosleep → kretprobe:hrtimer_nanosleep` 在 100 × 10ms `clock_nanosleep` 上都记到 1075ms。用户态入口配内核出口在校验时拒绝。x86_64（内核 7.0）上同一测试两对都是 1011ms。
  - **tracepoint 内核栈叶子重复一帧**：perf_fetch_caller_regs 把 pc 设为 perf_trace_* 的返回地址，回溯又从 perf_trace_* 的帧开始，叶子端两个地址相同（arm64 上看到 `try_to_free_pages` 出现两次）。叶子的 pc 不可能等于其调用者帧中的返回地址，因此内核栈最靠叶子的两个地址相同时去掉一个（`dropRepeatedLeaf`）；修复后重跑，叶子端不再重复。x86_64 上 `sched:sched_process_exec` 的内核栈叶子是 `exec_binprm`，没有重复（20 次 `/bin/true` 记到 20 次）。
  - 硬件 perf 事件：arm64 VM 与 x86 的 t3.nano 都没有 PMU（`/sys/bus/event_source/devices` 下没有 `cpu`），`cache-misses` 配方在挂载时报错并提示虚拟机里通常没有硬件计数器；有 PMU 时的数值尚未验证。
- **x86_64**：在 AWS 上的 Ubuntu 24.04（内核 7.0，2 核、412MB 内存）上跑完整的 `make vm-test`（`UFG_VM_LOGIN=x86.txt`），Go 集成测试（collector、symbolize、recipe）与 C demo 栈校验全部通过；修复后在 arm64 VM 上重跑同样全部通过。第一次运行暴露的问题与处理：
  - **`-d` 把加载时间算进了采集时长**：这台机器加载 BPF 约 0.7 秒，`-d 3s` 实际只采了约 2.3 秒（缺页总数比 perf stat 少 20%）。`collector.Record` 改为从探针挂好之后才开始计时；修复后缺页总数与 perf stat 完全相同（3840）。测试负载也改为等 `Start` 返回再开始，不再固定等几百毫秒。
  - **x86 上叶子的调用者丢失**：JIT 代码（没有帧记录）丢了 `jit_call`，USDT 位于序言之前（shrink-wrapping）时丢了 `serve`。用上述 `[sp]` + call 指令检查补回后，JIT、USDT、`leaf_demo`（第一次在 x86 上运行）的链全部 100% 完整，比例分别为 2.09、2.03。
  - **内核 7.0 的系统调用入口 tracepoint 漏事件**：`sys_enter_write` 等带有拷贝用户缓冲区内容的字段（`__data_loc char[] __buf_val`），BPF 程序只能看到一小部分事件。同一循环里每轮一次 lseek、一次 write：`sys_enter_lseek` 208 次、`sys_exit_write` 209 次，`sys_enter_write` 只有 2–11 次。字段本身读得对（count 每次都是 1000）。环境检查对这类 tracepoint 给出警告并建议 `sys_exit_*`、`raw_syscalls:sys_enter` 或 kprobe；测试改用 `sys_exit_write` 的 `ret` 字段，按值配对的测试改为 `flock(fd, LOCK_SH)` → `fcntl(fd, F_GETFD)` 按 `[fd, cmd]` 配对。
  - **`vfs_fsync_range` 被内联**：内核 7.0 中 `vfs_fsync` 内联了 `vfs_fsync_range`，fsync 不再经过它的入口（kprobe 计数 0，`do_fsync` 与 `sys_enter_fsync` 都是 37）。fsync-latency 配方改用 `sys_enter/exit_fsync` 与 `sys_enter/exit_fdatasync` 两个 tracepoint 探针；不再覆盖 msync、sync_file_range。
  - **内核 6.16 起匿名管道函数改名**：`pipe_write` / `pipe_read` 成为 `anon_pipe_write` / `anon_pipe_read`，verify.py 用后缀匹配两者。
  - **多探针 spec 的耗时可以略超过 `-d`**：探针按顺序加载，第一个挂好后、其余还在加载时它已在记录（慢机器上约 0.5 秒），verify.py 的上限放宽到 1.15 倍。
- **M7 已完成**（大模型规划器，§9.5）：`internal/planner`，OpenAI 的 Chat Completions 接口（工具调用），`ufg plan --llm cloud`。验证：
  - 单元测试用假的 OpenAI 服务（`httptest`）按剧本回复：正常流程（查配方、查 tracepoint 与字段格式、提交）、spec 两次被退回后修正（字段不是整数；函数不存在并附「did you mean」）、连续 3 次不通过时放弃、模型不调用工具时提醒一次后把它的说明交给用户、调用次数上限、HTTP 401；脱敏：发出的进程库列表中 `/home/alice/` 变成 `/home/$USER/`、`[heap]` 等非文件映射不发送，模型用占位符写的 uprobe 路径在校验前换回真实路径，退回的错误里也不含真实用户名；保存的方案文件可以直接被 `spec.Parse` 读回。
  - 端到端（arm64 VM，假的 OpenAI 服务）：`ufg plan --llm cloud --pid N --run --yes` 走完「没有配方 → 模型三轮调用 → 校验通过 → 保存方案 → 挂载采集」，工具返回的是 VM 上的真实数据（`syscalls:sys_*_fsync`、`sys_enter_fsync` 的字段），采到 Python 进程 fsync 的栈。
  - 真实调用（arm64 VM，`gpt-5`）：「进程频繁打开文件，想知道是哪段代码在打开、各打开了多少次」，3 次调用、5505 + 2936 个 token。模型选了 `sys_exit_openat` 而不是会漏事件的 `sys_enter_openat`（系统提示中的提醒起了作用），另外挂了三个 0 次的 open 类 tracepoint；3 秒记到 852 次打开，与负载（约 290 次/秒）吻合。评测集（DESIGN §12 第 7 条）尚未运行。
  - 同时修正了 M6 的配方匹配：只命中「卡顿」「慢」「延迟」这类泛泛的词时不再直接选中配方（此前「数据库提交时偶尔卡顿」会因「卡顿」选中内存回收配方），这类词只算一半分。
- **未写**：USDT 参数；评测集。本地模型：`--llm cloud` 加 `OPENAI_BASE_URL` 指向本地的兼容服务（Ollama、vLLM 等），不需要密钥，模型可自动选；不另设 `local` 取值。

---

## 3. 统一数据模型

### 3.1 内核侧 key

```c
struct stack_key {            // 一段「线程 + 栈」
    __u32 tgid, tid;
    __s32 user_stack_id;      // <0: 无用户栈
    __s32 kern_stack_id;      // <0: 无内核栈
    char  comm[16];           // 线程名
    char  pcomm[16];          // 进程名（group_leader->comm，在内核里读，短命进程也拿得到）
    __u64 user_lr;            // 用户态 LR，补回无帧记录叶子的调用者（§2.5）
};
```

| 类型 | counts 的 key | value |
|---|---|---|
| oncpu / pagefault | `stack_key` | 命中次数 |
| offcpu | `stack_key`（阻塞线程） | 阻塞纳秒 |
| wakeup | `{stack_key waker; char target_comm[16]; char target_pcomm[16]}` | 被唤醒者的阻塞纳秒 |
| offwake | `{stack_key target; stack_key waker}` | 阻塞纳秒 |

Go 侧用布局相同的 struct 直接解码，不依赖 bpf2go 生成的类型名，这样四个程序可以共用一套读取代码。

### 3.2 用户侧模型（`internal/profile`）

```go
type Frame   struct { Name string; Kind FrameKind; Role Role }
type Sample  struct { Stack []Frame /* 根 → 叶 */; Value uint64 }
type Profile struct { Type string; Unit Unit; Samples []Sample; Meta map[string]string; Lost uint64 }
```

- `FrameKind`：`User` / `Kernel` / `JIT` / `Process`（合成的进程名帧）/ `Separator`（`--`）/ `Unknown`。
- `Role`：`Primary` / `Waker`。off-wake 图的同一条栈里有两种角色，渲染器按角色选色系。
- `Unit`：`samples` / `ns` / `faults`，tooltip 和标题据此格式化。

### 3.3 段（segment）拼接规则

每段栈展开成「根 → 叶」的顺序：

```
[进程名] ; [线程名] ; user[n-1] … user[0] ; kern[m-1] … kern[0]
```

根部的进程/线程帧由 `--comm` 决定：

| `--comm` | 根部 | 用途 |
|---|---|---|
| `both`（默认） | 进程名 → 线程名；两者相同（单线程程序、主线程）时只保留进程名 | 先按进程看占比，展开后看线程分工 |
| `process` | 只有进程名 | 全系统概览 |
| `thread` | 只有线程名 | 与 BCC / perf 的 folded 输出一致，便于对照 |

多线程程序只用线程名时会在根部散成几十块（Java 的 `GC Thread#0..7`、`C2 CompilerThre` 等），看不出整个进程的占比；只用进程名又看不到线程分工。默认的两层结构兼顾两者，且不影响单线程程序。注意：「进程名」是线程组 leader 的 comm，主线程若用 `pthread_setname_np` 改了名，进程名也随之改变。带编号的线程名（`GC Thread#0..7`）暂不合并，以免误合并本应区分的线程。

内核返回的 IP 数组以叶子为首，所以要反转。用户栈在前、内核栈在后，因为调用方向是 syscall 从用户态进入内核。

| 类型 | 一条样本的帧序列 |
|---|---|
| oncpu / offcpu / pagefault | `seg(self)` |
| wakeup | 被唤醒者的进程/线程帧 → `seg(waker)` |
| offwake | `seg(target)` → `--` → `reverse(seg(waker))` |

offwake 采用 Brendan Gregg offwaketime 的经典布局：唤醒者的栈倒着叠在阻塞栈上方，两段的叶子在 `--` 处相接。下半部分回答「在等什么」，上半部分回答「是谁、从哪条路径解除了等待」。

### 3.4 folded 格式与注解

输出格式为 `a;b;c 123`，沿用 flamegraph.pl 的后缀约定，并做了一处扩展：

| 后缀 | 含义 |
|---|---|
| `_[k]` | 内核帧 |
| `_[j]` | JIT 帧 |
| `_[w]` | 唤醒者一侧（本项目扩展） |

读入时，`--` 之后的帧自动视为唤醒者，所以 BCC `offwaketime -f` 的输出不带注解也能正确着色。

---

## 4. 五种火焰图

### 4.1 On-CPU

| 项 | 设计 |
|---|---|
| 问题 | CPU 时间花在哪些代码路径上 |
| 挂载点 | 每个在线 CPU 打开一个 `PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK` 事件，按频率采样，用 `PERF_EVENT_IOC_SET_BPF` 挂上 `sampler.bpf.c` |
| key / value | `stack_key` → 次数 |
| 默认参数 | `-F 99`。用 99 而不是 100，是为了避免和定时任务同步造成采样偏差 |
| 过滤 | `-p/-t`、`--user-only/--kernel-only`、`--include-idle`（默认丢弃 tid 0 的 idle） |
| 配色 | `hot`：用户态红黄，内核橙色 |
| 说明 | 使用软件时钟，因此在虚拟机和容器里也可用；硬件 cycles 事件放到路线图 |

### 4.2 Off-CPU

| 项 | 设计 |
|---|---|
| 问题 | 线程不在 CPU 上时在等什么：锁、I/O、sleep、调度延迟 |
| 挂载点 | `tp_btf/sched_switch` |
| 算法 | 触发时 `current == prev`。① prev 换下 CPU 时，在它自己的上下文里抓栈并记录 `start[prev.tid] = {ts, key}`。② next 换上 CPU 时，取出 `start[next.tid]`，累加 `now - ts` |
| key / value | `stack_key` → 纳秒 |
| 过滤 | `--state R,S,D`（默认三种都统计；`R` 表示被抢占，反映的是 CPU 争用），`--min-block 1us`，`--max-block` |
| 配色 | `io`：蓝色系 |
| 坑 | ① 栈要在 prev 换下时抓，换上时 current 已经变了。② 5.14 起 `task_struct::state` 改名为 `__state`，用 CO-RE 的 `bpf_core_field_exists` 兼容。③ 开销与调度频率成正比，繁忙机器上可能达到每秒几十万次，需在文档中提示 |

### 4.3 Wakeup

| 项 | 设计 |
|---|---|
| 问题 | 我关心的线程是被谁、从哪条代码路径唤醒的 |
| 挂载点 | `tp_btf/sched_switch`（记录 wakee 开始阻塞的时刻）+ `tp_btf/sched_waking`（在唤醒者上下文中抓栈） |
| 为何用 sched_waking | 它在 `try_to_wake_up` 入口、唤醒者上下文中触发。`sched_wakeup` 在远程唤醒（ttwu_queue）时可能运行在目标 CPU 上，此时 current 不再是真正的唤醒者 |
| key / value | `{waker stack_key, target_comm, target_pcomm}` → wakee 的阻塞纳秒 |
| 过滤语义 | `-p/-t/--state` 作用于 **wakee**；唤醒者不过滤，它可能是中断上下文里被打断的任意任务 |
| 帧序列 | 被唤醒者的进程/线程帧 → 唤醒者的进程/线程帧 → 唤醒者栈（根 → 叶，`try_to_wake_up` 在顶端） |
| 配色 | `wakeup`：青色系 |
| 方向 | 与其他图一致：底部是入口，顶部是叶子。唤醒者栈从入口开始合并，回答「唤醒者的哪段代码在唤醒我」，这也是排查时最终要改的地方。不把唤醒者栈改为叶子在前：那样会先按唤醒机制（`futex_wake`、`pipe_write`、时钟中断……）合并，而这个视角 offwake 图已经提供（其唤醒侧正是叶子在前，且带着阻塞栈）。需要上下翻转的 icicle 视图时用 `--inverted` |

### 4.4 Off-Wake

| 项 | 设计 |
|---|---|
| 问题 | 把 off-cpu 和 wakeup 合在一张图里：阻塞路径与解除阻塞的路径 |
| 挂载点 | 同 wakeup，外加一个 `wakers` map |
| 算法 | prev 阻塞：`start[tid] = {ts, 阻塞栈}`，并清除残留的 `wakers[tid]`。sched_waking(p)：若 p 在 start 中，`wakers[p] = 唤醒者栈`。next 恢复：组合 `{阻塞栈, 唤醒者栈}`，累加阻塞时长 |
| 无唤醒者 | 例如被抢占的情况，没有经过 ttwu。此时唤醒者栈 id 为 -1，渲染时只显示阻塞栈和 `--` |
| key / value | `{target stack_key, waker stack_key}` → 纳秒（80 字节 key） |
| 配色 | `offwake`：下半部分蓝色，`--` 灰色，上半部分青色 |
| 限制 | 只追溯**一层**唤醒者。A 被 B 唤醒，B 又在等 C，这种多层链（chain graph）放到路线图 |

### 4.5 Page Fault

| 项 | 设计 |
|---|---|
| 问题 | 哪些代码路径在触碰新内存，导致 RSS 增长或 major fault |
| 挂载点 | 复用 `sampler.bpf.c`，perf 事件换成 `PERF_COUNT_SW_PAGE_FAULTS`，`--fault=major` 和 `--fault=minor` 分别对应 `_MAJ` / `_MIN` |
| 为何不用 `exceptions:page_fault_user` | 那个 tracepoint 只在 x86 上有；软件 perf 事件在所有架构上都有 |
| key / value | `stack_key` → 次数 × 采样周期 |
| 默认参数 | `--period 1`，即每次缺页都记录。缺页风暴时可以调大以降低开销 |
| 配色 | `mem`：绿色系 |

### 4.6 小结

| 类型 | 挂载点 | BPF 程序 | 单位 | 配色 |
|---|---|---|---|---|
| oncpu | perf SW CPU_CLOCK | sampler | samples | hot |
| offcpu | tp_btf/sched_switch | offcpu | ns | io |
| wakeup | sched_switch + sched_waking | wakeup | ns | wakeup |
| offwake | sched_switch + sched_waking | offwake | ns | offwake |
| pagefault | perf SW PAGE_FAULTS | sampler | faults | mem |

### 4.7 示例：用 C 演示程序生成并读图

`test/cdemo/` 中的演示程序有固定的调用链和已知的比例，适合拿来熟悉每种图的样子（程序说明与校验结果见 §2.5）。

**生成**

```bash
make cdemo build-linux                         # Mac 上交叉编译演示程序和 ufg
# Linux 上（root）：采集全部 19 份 folded 到 out/，并逐条校验
./run.sh ../ufg-linux-arm64 5
# 任意平台：把 folded 渲染为 SVG
ufg render --type offwake -o wakepair-offwake.svg out/wakepair-offwake.folded
open *.svg                                     # macOS，用浏览器查看
```

SVG 可交互：点击方块放大该层，点 `all` 复原；`Ctrl-F` 或右上角搜索按函数名高亮。

**各图的样子**

| 文件 | 演示程序 | 能看到什么 |
|---|---|---|
| `oncpu.svg` | `oncpu_demo` | `path_a` / `path_b` 两座塔，宽度约 2:1；每座塔自下而上为 `oncpu_demo → _start → __libc_start_main → main → path_x_outer → path_x_middle → path_x_leaf` |
| `offcpu.svg` | `offcpu_demo` | 两条睡眠路径，宽度约 2:1；用户帧 `sleep_x_inner` 之上接内核路径 `__arm64_sys_nanosleep → hrtimer_nanosleep → do_nanosleep → schedule` |
| `wakeup.svg`<br>`wakepair-wakeup.svg` | `wake_demo`<br>`wakepair_demo` | 底部是被唤醒者的进程名和线程名（`wake_demo;ufg-reader`），其上是唤醒者的进程名、线程名和栈：`writer_notify → … → pipe_write → … → try_to_wake_up`；wakepair 中 `pr-waker-a` 与 `pr-waker-b` 两座塔约 2:1，互不混杂 |
| `offwake.svg`<br>`wakepair-offwake.svg` | `wake_demo`<br>`wakepair_demo` | 下半截蓝色是阻塞侧（`reader_x_wait → … → pipe_read → schedule`），中间灰色 `--` 为分隔，上半截青色是倒置的唤醒侧（`try_to_wake_up` 在下，唤醒者的线程名、进程名在塔顶）；`reader_a_wait` 上方只有 `pr-waker-a`，`reader_b_wait` 上方只有 `pr-waker-b` |
| `pagefault-minor.svg` | `pagefault_demo` | 缺页落在 `minor_a_touch` / `minor_b_touch`，宽度 2:1 |
| `pagefault-major.svg` | `pagefault_demo` | 只有一座塔 `main → major_outer → major_read`，匿名内存路径不出现 |
| `mutex-wakeup.svg`<br>`mutex-offwake.svg` | `mutex_demo` | 唤醒者是 `holder_unlock_a/b` 里的 `pthread_mutex_unlock → futex_wake`，约 2:1；offwake 阻塞侧为 `waiter_lock → pthread_mutex_lock → futex_wait → schedule`。libc 内部函数显示为 `[libc.so.6]`，装上 `libc6-dbg` 后显示真实函数名 |
| `leaf-oncpu.svg`<br>`leaf-offcpu.svg` | `leaf_demo` | 叶子 `naked_spin` / `naked_nanosleep` 没有帧记录，图中仍是完整的 `main → *_outer → *_mid → naked_*`（`*_mid` 由 LR 补回） |
| `cpp.svg`<br>`cpp-full.svg` | `cpp_demo` | 可读的 C++ 名字 `ufg::Engine::run_a → ufg::Worker<2>::spin`；`--demangle full` 时带参数 `(long)` |
| `jit.svg` | `jit_demo` | 顶端是 JIT 帧 `jit_spin_a` / `jit_spin_b`（2:1），名字来自 `/tmp/perf-<pid>.map` |
| `oncpu-stripped.svg`<br>`oncpu-stripped-nodebug.svg` | `oncpu_demo_stripped` | 前者与 `oncpu.svg` 相同（符号来自调试文件）；后者是移走调试文件后的对照，演示函数全部变成 `[oncpu_demo_stripped]` |

**读图时容易误解的两点**（以 `wakepair-offwake.svg` 为例，均非缺陷）：

- **图中不止 reader 的塔**：按进程（`-p`）采集时，进程内每个线程的阻塞都会出现。例如 `pr-waker-a` 每次 `sleep 60ms` 后被时钟中断唤醒，它的塔是阻塞侧 `waker_a_outer → nanosleep → schedule`、唤醒侧 hrtimer 中断路径。因此总量约为「线程数 × 采集时长」（3 个线程 × 5 秒 ≈ 14.8 秒），而不是 5 秒。
- **唤醒者 comm 为 `swapper/N`**：唤醒发生在空闲 CPU 的中断上下文中，当前任务是该 CPU 的 idle 任务，内核把它命名为 `swapper/N`，因此显示正确。

---

## 5. Go 侧模块设计

### 5.1 Collector 接口

```go
type Options struct {
    PID, TID       uint32
    Duration       time.Duration
    UserStacks     bool
    KernelStacks   bool
    IncludeIdle    bool
    Frequency      uint64        // oncpu
    Period         uint64        // pagefault
    Fault          string        // all|major|minor
    StateMask      uint32        // offcpu/wakeup/offwake
    MinBlock       time.Duration
    MaxBlock       time.Duration
}

type Collector interface {
    Type() profile.Type
    Start(opts Options) error                               // 加载并挂载
    Collect(sym symbolize.Symbolizer) (*profile.Profile, error) // 读 map、符号化、组装
    Close() error
}

func Register(name string, f func() Collector)
func New(name string) (Collector, error)
```

- `collector_linux.go`：五个实现。`collector_other.go`：非 Linux 平台返回 “only supported on Linux”。
- 公共 helper 有三个：`openPerfEvents(attr, cpus)`、`attachTracing(prog)`、`readStack(stacks, id)`。
- 读 map 统一用 `Map.Iterate()`；栈通过 `stacks.Lookup(id, &[127]uint64{})` 取出，遇到 0 截断。
- 读取 `errors`（per-CPU 数组）后求和，写入 `Profile.Lost`。不为 0 时提示用户调大 map。

### 5.2 加载与配置

- 用 bpf2go 为每个 `.bpf.c` 生成 `loadXxx()`，得到 `CollectionSpec`。
- 过滤参数写进 `.rodata`：`spec.Variables["targ_tgid"].Set(...)`。校验器会把它们当常量处理，裁掉无用分支，过滤几乎零开销。
- 统一按名称访问：`coll.Maps["counts"|"stacks"|"errors"]` 和 `coll.Programs[...]`。

### 5.3 符号化（`internal/symbolize`）

```go
type Symbolizer interface {
    Kernel(ip uint64) profile.Frame
    User(tgid uint32, ip uint64) profile.Frame
}
```

| 来源 | 做法 |
|---|---|
| 内核 | 解析 `/proc/kallsyms`，排序后二分查找；包括模块符号 `[mod]` |
| 用户 ELF | 读 `/proc/<pid>/maps` 找到映射；通过 `/proc/<pid>/root/<path>` 打开 ELF，这样容器内的二进制也能读到；file offset 经 PT_LOAD 换算成 vaddr；在 `.symtab` 和 `.dynsym` 中二分查找；按 build-id 缓存 |
| 调试信息 | 文件没有 `.symtab`（被 strip）时查找单独的调试文件并合并其 `.symtab`，规则与 GDB 一致：先按 build-id 找 `<debug-dir>/.build-id/xx/yyyy.debug`（校验文件内 build-id），再按 `.gnu_debuglink` 找 `<二进制目录>/<名字>`、`<二进制目录>/.debug/<名字>`、`<debug-dir>/<二进制目录>/<名字>`（校验 CRC32）。每个路径先在 `/proc/<pid>/root` 下找，再在宿主机上找。`debug-dir` 默认 `/usr/lib/debug`，可用 `--debug-dir` 修改。Ubuntu 上装 `libc6-dbg` 等 `*-dbg`/`*-dbgsym` 包即可还原 libc 内部函数名 |
| 同址别名 | 同一地址常有多个名字（glibc 的 `read` / `__libc_read` / `__GI___libc_read`），按固定规则选一个，结果与符号读入顺序无关：有大小的优先 → 排除 glibc 内部别名 `__GI_`/`__EI_` → 开头下划线少的优先 → GLOBAL > WEAK > LOCAL → 名字短的优先 → 字典序。下划线规则先于绑定规则，因此显示 `read` 而非 `__libc_read`（perf 先比绑定，常显示后者） |
| JIT | 地址落在匿名映射（含 `[anon:…]`）时读取 perf map（Java 的 perf-map-agent、Node 的 `--perf-basic-prof`、.NET 的 `DOTNET_PerfMapEnabled` 等），帧类型为 JIT（folded 中 `_[j]`）。文件名用进程在自己 PID 命名空间中的 pid（`/proc/<pid>/status` 的 NSpid），先在 `/proc/<pid>/root/tmp/` 下找，再找宿主机 `/tmp/`。与 perf 一样只接受属于该进程用户或 root 的文件（`/tmp` 人人可写，可被他人伪造），并限制文件大小与名字长度。地址未命中且文件有更新时重新读取，因为 JIT 会持续追加；预取时一并读取 |
| C++/Rust | 用 `github.com/ianlancetaylor/demangle` 还原 Itanium C++（`_Z…`）和 Rust（旧式与 v0）符号，ELF 与 JIT 名字都适用。`--demangle short`（默认）去掉参数列表和 `[clone .cold]` 等后缀：火焰图方块通常放不下参数，同一函数的克隆体也应合并；`full` 保留完整签名，用于区分重载；`none` 保留原始符号。Rust 旧式符号末尾的哈希总会去掉 |
| 失败 | 输出 `[unknown]` 或 `module+0xoff` |

**进程提前退出**：采集期间每 200ms 预取一次活跃进程的 maps 与 ELF 符号，长期运行的服务（本工具的主要对象）因此不受影响，采集期间退出也无妨。仍有三个缺口：活不到一次预取的短命进程（构建、脚本、CI）用户栈为 `[unknown]`；进程原地 exec 后，exec 之前的栈可能按新映射解析；dlclose 后地址被复用。

路线图中的方案（2026-12-07 评估，因主要对象是长期服务而推迟）：像 perf 一样打开一个不采样的 perf 事件（`PERF_COUNT_SW_DUMMY`，开启 `mmap2`/`comm`/`task`），由内核推送 MMAP2 / FORK / EXEC / EXIT 记录，自己维护每个进程的映射表；收到可执行映射时立即加载 ELF（此时进程仍在，`/proc/<pid>/root` 可用），按事件里的设备号与 inode 复用符号缓存；事件丢失或内核不支持时退回 200ms 轮询。需要自己解析 perf 环形缓冲区（cilium/ebpf 的 perf reader 只处理 BPF 输出），约 300–400 行。不采用的做法：挂 `sched_process_exit`（此时 mm 已释放，maps 为空）；只在 exec 时通知预取（仍有竞争，exec 时库尚未加载）。

### 5.4 渲染（`internal/render`）

| 格式 | 说明 |
|---|---|
| `folded` | 见 §3.4 |
| `svg` | 自己实现 flamegraph.pl 的布局：子节点按字母序排列，宽度与 Total 成比例，宽度小于 0.1px 的节点裁掉；每个矩形带 `<title>` tooltip（名称、值、百分比）；内嵌少量 JS 实现点击缩放和搜索 |
| `html`（路线图） | 嵌入 JSON 树和一个 JS 视图，支持缩放、搜索、icicle/倒置切换、按 Role 和 Kind 高亮；面向 SVG 渲染吃力的超大图 |
| `pprof` | gzip 压缩的 profile.proto，`-o` 以 `.pb.gz` / `.pprof` / `.pb` 结尾时自动选用，见下文 |

**on-cpu 的数值**：数据始终是样本数（folded 输出因此与 flamegraph.pl / BCC / perf 兼容）；已知采样频率时，标题和 tooltip 同时显示估算的 CPU 时间（样本数 ÷ 频率），例如 `Total: 491 samples ≈ 4.96s CPU @ 99Hz`、`path_a_leaf (331 samples ≈ 3.34s CPU, 67.41%)`。时间比样本数直观，并且不同采样频率下可以直接比较（样本数不能）；它是估算值，样本少时误差大，多核上可超过墙钟时间。`ufg record` 自动带上频率；`ufg render` 渲染 folded 文件时用 `--freq 99` 提供，否则只显示样本数。

**pprof 导出**（`profile.WritePprof`）。protobuf 编码手写（varint、长度前缀、packed repeated 三种就够用），不为此引入 `github.com/google/pprof/profile` 及其依赖。映射规则：每个不同的帧（名字、类型、角色都相同）对应一个 Function 和一个 Location（各一行 Line，不带地址和 Mapping，因为符号已经解析好）；函数名与 folded 中的写法相同（`_[k]` / `_[j]` / `_[w]` 后缀），所以两种格式之间名字一一对应，栈根部的进程 / 线程名也作为帧保留，在 pprof 里可以 `-focus` 某个进程。相同的栈先合并，location_id 从叶子到根。样本类型：on-cpu 为 `samples/count`，已知采样频率时再加一列 `cpu/nanoseconds`（值 = 样本数 × 1e9 / 频率）并写 period_type / period，与 Go 自己的 CPU profile 一致，`-sample_index=cpu` 即按估算的 CPU 时间排序；耗时类为 `<类型>/nanoseconds`；其他为 `<类型>/<单位>`。`duration` 元数据写入 duration_nanos，类型标题写入 comment。验证：单元测试用 `go tool pprof -raw` 读回，逐项核对样本类型、period、duration、每个样本的值和 location 顺序；真实 arm64 采集（oncpu_demo，264:132 样本 @99Hz）转换后 `pprof -top -sample_index=cpu` 显示 path_a_leaf 2.67s、path_b_leaf 1.33s，与火焰图一致。

配色确定性：同一函数名在多次运行中保持同一颜色，颜色由「名称哈希 → 色系内偏移」得到，便于多张图对比。

| Palette | 用户帧 | 内核帧 | 唤醒者 | 合成帧 |
|---|---|---|---|---|
| hot | 红→黄 | 橙 | — | 灰 |
| io | 蓝 | 深蓝 | — | 灰 |
| wakeup | 青 | 深青 | — | 灰 |
| offwake | 蓝 | 深蓝 | 青 | 灰 |
| mem | 绿 | 深绿 | — | 灰 |

**差分火焰图**（`ufg diff BEFORE AFTER`，`render.DiffSVG`）。与 flamegraph.pl 的 difffolded 思路相同：形状取一份 profile（默认 after，`--shape before` 取 before，以便看到消失的路径），另一份沿相同的帧路径（名字、类型、角色都相同）匹配到每个节点，按节点总量（含子孙）之差着色：红色为 after 更多、蓝色为更少，深浅以变化最大的帧为满格（虚拟根节点 all 不参与，否则不缩放时它总是最大），没变的帧接近白色。默认先把 before 按总量缩放到与 after 相同（`--normalize`），比较占比而不是绝对值。悬停提示给出两边的值与变化百分比，只在一边出现的帧标为 new / gone。单位不同的两份 profile 拒绝比较。渲染复用 SVG 的布局与交互（缩放、搜索），只通过 `Options.FrameColor` / `FrameInfo` 换掉颜色与提示。验证：oncpu_demo（path_a:path_b = 2:1）与把 path_b 的计算量改为 3 倍的版本（实测 175:221）各采 4 秒，差分图中 path_a 一侧为蓝（-33.7%）、path_b 一侧为红（+67.4%），公共的 main 以下为白。

---

## 6. CLI

```
ufg list                                    # 列出内置火焰图类型
ufg record <type> [flags] -o out.svg        # 采集并渲染
ufg render -i in.folded --type offcpu -o out.svg   # 离线渲染（跨平台）
ufg render --type oncpu --freq 99 in.folded        # on-cpu：同时显示估算的 CPU 时间

通用 flags:
  -p, --pid N          只看某进程          -t, --tid N        只看某线程
  -d, --duration 10s   采集时长（Ctrl-C 可提前结束）
  -o, --output FILE    按扩展名推断格式（.svg/.folded），或用 --format 指定
  --user-only / --kernel-only / --include-idle
  --comm both|process|thread   栈根部用进程名、线程名或两者（默认 both，见 §3.3）
  --demangle short|full|none   C++/Rust 符号的显示方式（默认 short：不带参数）
  --debug-dir /usr/lib/debug   调试文件根目录，逗号分隔（build-id 与 .gnu_debuglink 查找）
  --title, --width 1200, --min-width 0.1, --inverted

oncpu:      -F, --freq 99
pagefault:  --fault all|major|minor   --period 1
offcpu/wakeup/offwake:
            --state R,S,D   --min-block 1us   --max-block 0(不限)
```

示例：

```bash
sudo ufg record oncpu   -p $(pgrep nginx) -d 30s -o nginx-cpu.svg
sudo ufg record offcpu  --state D -d 10s -o io-wait.svg
sudo ufg record offwake -p 1234 --min-block 1ms -o lock.svg
sudo ufg record pagefault -p 1234 -o mem.svg
ufg render -i offwaketime.folded --type offwake -o ow.svg     # 渲染 BCC 的输出
```

自定义探针与规划相关的命令见 §9.7。

---

## 7. 运行环境与约束

### 7.1 内核要求

| 能力 | 最低内核 |
|---|---|
| BTF（`/sys/kernel/btf/vmlinux`）+ CO-RE | 5.2，需要 `CONFIG_DEBUG_INFO_BTF=y` |
| `tp_btf` | 5.5 |
| `sched_waking` tracepoint | 4.3 |
| CAP_BPF / CAP_PERFMON 拆分 | 5.8 |
| `bpf_task_pt_regs`（补回无帧记录叶子函数的调用者，可选） | 5.15 |
| `bpf_loop`（`--unwind dwarf`，可选） | 5.17 |

**结论**：最低 5.5，推荐 5.8 及以上。主流发行版（Ubuntu 20.10+、RHEL 8.2+、Debian 11+）都满足。

**降级方案**（路线图）：没有 BTF 的内核用 `raw_tp/sched_switch` 配合外置 BTF（BTFHub）。

### 7.2 权限

需要 root，或者 `CAP_BPF + CAP_PERFMON`（pagefault 和 oncpu 还需要 perf_event 权限）。启动时检查并给出明确报错。

### 7.3 用户栈与帧指针

`bpf_get_stackid(BPF_F_USER_STACK)` 依赖帧指针。没有帧指针的程序，用户栈只剩一两层。

- Ubuntu 24.04 和 Fedora 38 起，发行版默认开启 `-fno-omit-frame-pointer`。
- Go 默认保留帧指针。
- Java 需要 `-XX:+PreserveFramePointer`；Node 需要 `--perf-basic-prof` 生成 JIT map。
- 叶子函数没有帧记录时，它的直接调用者只在 LR（arm64）或栈顶 `[sp]`（x86_64）中。ufg 记下它并在需要时补帧（§2.5）：x86_64 上只有当 `[sp]` 前面紧挨一条 call 指令时才采用；uprobe 入口那一刻 `[sp]` 一定是返回地址，不做这项检查（§9.3）。
- 没有帧指针的程序用 `--unwind dwarf`，见下。

**两种回溯方式的取舍**。帧指针回溯由内核完成（`bpf_get_stackid`），几乎没有开销、适用于全系统，但要求链上每个函数都保留帧指针；`.eh_frame` 展开不要求重新编译，代价是启动时解析目标进程的库（ufg 多约 25MB 内存、内核多约 20MB 的表），且只能用于指定的进程、需要 5.17+。默认是帧指针，`--unwind dwarf` 只在显式指定时使用，不改成默认、也不按条件自动切换（已决定）：Go 与 Ubuntu 24.04 / Fedora 38 起的系统库都保留了帧指针，此时 `.eh_frame` 展开拿不到更多，只多了开销；需要时由栈很浅的提示（见下）引导用户打开。

**栈很浅时的提示**（`profile.TruncatedUserStacks`）。按帧指针采集结束时，若按权重超过一半的用户栈不完整，提示改用 `--unwind dwarf`（没有 `-p` 时一并提示）。只看每条栈的第一段用户态帧，两种信号：最外层不是入口（`_start`、`__libc_start_main`、`thread_start` / `start_thread` / `clone3`、`runtime.goexit` 等）——x86_64 上没有帧指针时回溯在半路停下；或经过 `__libc_start_main` 后下一层不是 `main` / `__libc_start_call_main`——arm64 上叶子沿 x29 直接跳到 libc 保存的帧记录，最外层仍是 `_start`，只看最外层发现不了。最外层无法符号化的栈不参与判断，避免去掉符号的程序误报。在 arm64 VM 上：`-fomit-frame-pointer` 的 demo 提示 100%，帧指针构建的 oncpu / offcpu / mutex demo 与 `--unwind dwarf` 都不提示。

**`.eh_frame` 展开（`--unwind dwarf`）**。思路与 opentelemetry-ebpf-profiler、parca-agent 相同：用户态把调用帧信息解释成紧凑规则，BPF 在内核里逐帧展开，聚合仍在内核中完成。

- **规则生成**（`internal/unwind`）：解析 `.eh_frame` 的 CIE/FDE，执行 CFA 指令得到完整的行表（与 `llvm-dwarfdump --eh-frame` 逐行一致：arm64 与 x86_64 的 Ubuntu 22.04 libc 共约 5.4 万行），再按架构压缩成每行 16 字节的规则：CFA 以 SP 或 FP 为基准加偏移、返回地址与保存的 FP 相对 CFA 的位置，另有 x86_64 PLT 桩（CFA 表达式 `RSP+8+((RIP&15)>=11?8:0)`）与栈底（返回地址 undefined）两种特殊规则。表达不了的行（DWARF 表达式、以其他寄存器为基准，libc 中约 0.03%）记为「无规则」。
- **BPF 侧**（`bpf/unwind.h`）：`unwind_entries` 是所有文件规则首尾相接的数组；`unwind_procs` 按进程记可执行映射的地址范围、装载偏移和规则段位置。每一步先二分查找映射、再二分查找规则（帧 0 用 PC，之后用返回地址减 1，避免以 call 结尾的函数查到下一个函数），算出 CFA，读出返回地址和 FP；arm64 上返回地址仍在 x30 时只在最内层帧可用，并去掉指针认证位。没有规则时按帧指针走一步。调用者的 CFA 必须高于当前 SP（还没建立栈帧的 arm64 叶子例外），否则停止。步进用 `bpf_loop`（5.17+）。结果按整条栈的 64 位哈希存入 `ustacks`，`stack_key.user_stack_id` 记为 -2、`user_hash` 记哈希；最内层帧没有规则时同样记下 LR / 栈顶，交给 `insertLeafCaller`（JIT 叶子）。
- **用户态**：按 `/proc/<pid>/maps` 为每个可执行文件（按设备号与 inode 去重）生成规则，经 `/proc/<pid>/root` 打开（容器内的进程也适用）；装载偏移由与映射文件范围相交的可执行 PT_LOAD 段算出（lld 的代码段文件偏移不按页对齐）。规则数组预留与初始规则同样多（至少 256K 条）的空间，每秒检查映射变化，为新 `dlopen` 的库补规则。
- **验证**（arm64 VM，6.8）：`-fomit-frame-pointer` 编译的 oncpu_demo，帧指针回溯只得到 `__libc_start_main → path_a_middle → path_a_leaf`（中间一层靠 LR 补回），`--unwind dwarf` 得到完整的 `__libc_start_call_main → main → path_a_outer → path_a_middle → path_a_leaf`，比例 262:134。C demo 全套校验（oncpu、offcpu、wakeup、offwake、pagefault、mutex、无帧记录叶子、C++、JIT、uprobe、USDT）在 `UFG_FLAGS="--unwind dwarf"` 下全部通过。帧指针构建的程序经 libc `qsort` 回调时两种方式一致（Ubuntu 的 arm64 libc 保留帧记录）；BPF 平均每次运行约 165ns，与帧指针回溯相当。
  x86_64（AWS t3.nano，内核 7.0，Ubuntu 24.04）：同一 demo 帧指针回溯只得到 `path_a_middle → path_a_leaf`，`--unwind dwarf` 得到 `_start → __libc_start_main → [libc] → main → path_a_outer → path_a_middle → path_a_leaf`（260:134）；C demo 全套在 dwarf 下除计时比例（这台 2 核小机器上 perf 自己的比例也只有 1.67）外全部通过。Ubuntu 24.04 的 libc 已开启帧指针，经 `qsort` 回调的栈两种方式一致。
- **校验器开销**：最初的二分查找写成 if/else，每一步校验器都要分别探索两条路径，嵌在 `bpf_loop` 回调里的 24 步查找使 oncpu 程序的校验指令数达到 379,420 条（帧指针版本 218 条）；在 412MB 内存的 x86 机器上，校验器本身耗尽了内核内存（不可回收的 slab 约 270MB），ufg 被 OOM 杀掉。改成不带分支的算术更新（`search_step`，空 asm 防止编译器变回条件跳转）后降到 2,385 条。
- **停止原因**：`--unwind dwarf` 结束时打印每种停止原因的次数（`Unwind (dwarf): end=…`）：`end` 是正常到达栈底；`read_ra` / `read_fp` 是栈内容读不出来（例如内存紧张时栈页被换出，BPF 只能做不缺页的读取，帧指针回溯同样会截断）；`no_rule` 是按帧指针走的步数；`bad_cfa`、`fp_step`、`lr_not_leaf` 说明规则或栈内容不可信。x86 小机器上同时运行 perf stat 时，major 缺页的栈偶尔在 `read_ra` 处截断，帧指针回溯在同样条件下也有少量截断。
- **限制**：只展开 `-p` / `-t` 指定的进程；每进程至多 256 个可执行映射；没有 `.debug_frame`（只在调试文件里有的帧信息）与 vdso 的规则，这些代码按帧指针走。

---

## 8. 开销与正确性

| 风险 | 对策 |
|---|---|
| 栈表哈希冲突（`-EEXIST`） | 计入 `errors[ERR_STACK_COLLISION]`：只丢栈，权重照常计入；`--stack-storage` 可调，默认 16384 |
| counts map 已满 | 计入 `ERR_COUNTS_FULL`：样本整条丢失。容量随 `--stack-storage` 设为其 4 倍（默认 65536） |
| 内核栈叶子端混入跟踪框架帧 | tp_btf 程序抓到的内核栈末尾带有 `__bpf_trace_*`、`bpf_trace_run*`、`bpf_prog_*` 等采集器自身的帧。符号化后，在叶子端 8 帧内找到离根最近的框架帧，将其及之后的帧全部去掉（JIT 地址可能被解析成别的名字，所以不能只按名字剥离） |
| start map 满（线程很多） | 计入 `ERR_START_FULL`；`MAX_THREADS` 默认 65536 |
| sched_switch 高频 | 过滤放在 `.rodata` 中零开销；文档中给出预估：每次切换约 1–2µs |
| 采集窗口边界 | 采集开始前已经阻塞、在窗口内被唤醒的线程不会被统计，窗口结束时仍在阻塞的也不会。属于已知偏差，在 Meta 中注明 |
| PID 命名空间 | key 中是 init ns 的 pid，`-p` 也按 init ns 解释；容器场景后续支持 `--cgroup` |
| 多次运行间 key 复用 | 每次 record 都重新加载 BPF object，map 是新的 |

---

## 9. 自定义探针与智能规划

### 9.1 动机与分层

五种内置图解决的是通用问题。实际排障往往需要「把某个具体事件关联到栈」，例如「谁在触发 TCP 重传」「哪条路径的 fsync 慢」「谁在大量调用 malloc 申请大块内存」。

这类需求分两层处理：

| 层 | 职责 | 是否需要大模型 |
|---|---|---|
| **ProbeSpec + 通用采集器** | 把任意事件 → 栈 → 数值表达出来并执行 | 不需要，这是核心 |
| **规划器（Planner）** | 把自然语言描述翻译成 ProbeSpec | 可选：配方库覆盖常见场景，大模型覆盖开放式描述 |

**原则：核心永远不依赖大模型。** 大模型只是 ProbeSpec 的一个生成者，和用户手写、配方库处于同等地位。它的输出必须经过与手写 spec 相同的校验。

```
自然语言描述 ──► RecipePlanner ──命中──┐
          └───► LLMPlanner（+工具） ───┴──► ProbeSpec ──► Validator ──► 预探测 ──► 用户确认
                                          ▲                                       │
           ufg record -f spec.yaml ───────┘ (手写/复用)                           ▼
                                                              通用采集器 ──► Profile ──► 渲染
```

### 9.2 ProbeSpec

```yaml
apiVersion: ufg/v1
name: fsync-latency
title: "fsync latency by stack"
probes:                                 # 可以有多个，每个探针在图中有自己的合成根帧
  - name: fsync
    entry: kprobe:vfs_fsync_range       # 单点探针只写 entry
    exit:  kretprobe:vfs_fsync_range    # 有 exit 时才能用 latency 模式
    # match: [dev, sector]              # 可选：入口与出口按值配对（tracepoint 字段或 argN），默认按线程
value:
  mode: latency                         # count | latency | arg | retval | field
  # arg: 2                              # mode=arg：用第 N 个参数（从 1 开始）加权
  # field: bytes                        # mode=field：tracepoint 字段
unit: ns                                # 省略时按 mode 推断
stack: user+kernel                      # user | kernel | user+kernel
filter:
  pid: 0
  comm: ""
  min: 1ms                              # 小于该值的不计
sampling:
  every: 1                              # 每 N 次事件记录一次，热点函数可以调大；perf 探针为采样周期
  # freq: 99                            # 只用于 perf 探针：按频率采样（Hz），与 every 二选一
palette: io
```

**探针类型**

| 写法 | 例子 | 说明 | 状态 |
|---|---|---|---|
| `kprobe:FUNC` / `kretprobe:FUNC` | `kprobe:tcp_retransmit_skb` | 函数可能被内联，校验阶段会检查 | 已支持（M5） |
| `uprobe:PATH:SYM` / `uretprobe:PATH:SYM` | `uprobe:/lib/x86_64-linux-gnu/libc.so.6:malloc` | PATH 可以是绝对路径、库名（如 `libc`）或 `pid:1234`（该进程的主程序），见 §9.3 | 已支持（M5） |
| `tracepoint:CAT:NAME` | `tracepoint:block:block_rq_issue` | ABI 稳定，跨内核版本时优先选用 | 已支持（M5） |
| `perf:TYPE:EVENT` | `perf:sw:page-faults`、`perf:hw:cache-misses` | TYPE 为 sw / hw，事件见 `ufg probe ls perf`；只用于 count，由内核按周期（`sampling.every`）或频率（`sampling.freq`）采样 | 已支持（M6） |
| `builtin:NAME` | — | 不作为探针：五种内置图作为 builtin 配方使用（`ufg record --recipe offcpu`），它们的逻辑特殊，不与其他探针混在一个 spec 中 | — |
| `usdt:PATH:PROVIDER:NAME` | `usdt:/usr/sbin/mysqld:mysql:query__start` | 用户态静态探针（`.note.stapsdt`），PATH 写法同 uprobe | count / latency 已支持；参数（arg）在路线图 |

**取值模式**

| mode | 含义 | 适用探针 |
|---|---|---|
| `count` | 事件次数 × `sampling.every`；perf 探针按周期采样时 × 周期，按频率采样时为样本数 | 全部 |
| `latency` | 入口到返回的耗时，**栈在入口时抓取** | entry + exit 成对（见下表） |
| `arg` | 第 N 个参数的值（1–6，例如 malloc 的 size） | kprobe / uprobe |
| `retval` | 返回值（例如 read 读到的字节数）；负值（`-errno`）不计入 | kretprobe / uretprobe |
| `field` | tracepoint 字段（例如 `bytes`），只接受 1/2/4/8 字节的整数 | tracepoint |

`sampling.every > 1` 只用于 count（其他取值无法按跳过的次数补偿）；`filter.min/max` 不用于 count，latency 写时长，其他写整数。

**latency 的入口 / 出口配对**（按线程配对，入口与出口可以是不同类型）

| 入口 | 可用的出口 | 例子 |
|---|---|---|
| kprobe | kretprobe、kprobe、tracepoint | `vfs_fsync_range` → `kretprobe:vfs_fsync_range` |
| uprobe | uretprobe、uprobe、usdt | `uprobe:libc:fsync` → `uretprobe:libc:fsync` |
| usdt | usdt、uprobe、uretprobe | `usdt:mysqld:mysql:query__start` → `usdt:mysqld:mysql:query__done` |
| tracepoint | tracepoint、kprobe、kretprobe | `raw_syscalls:sys_enter` → `raw_syscalls:sys_exit` |

入口不能是返回探针。一行式写法中 kprobe / uprobe 省略 `--exit` 时，自动配上同一函数的 kretprobe / uretprobe；usdt 是函数中间的一个点，没有「对应的返回」，必须给出 `--exit`。入口和出口不在同一线程上时（如块设备请求：在进程里下发，在中断里完成），用 `match` 按值配对：一到两个键，每个是 tracepoint 字段名或 `argN`，入口和出口各自按同名读出，值相等的配成一对，例如 `match: [dev, sector]`。

**已验证的组合**（Ubuntu 22.04 / 内核 6.8 / arm64，数值与理论值一致，详见 §2.5）：

| 探针 | count | latency | arg | retval | field |
|---|---|---|---|---|---|
| kprobe / kretprobe | ✓ | ✓（kprobe → kretprobe） | ✓ | ✓ | — |
| uprobe / uretprobe | ✓ | ✓（uprobe → uretprobe） | ✓ | 未单独验证 | — |
| tracepoint | ✓ | ✓（tracepoint → tracepoint） | — | — | ✓ |
| usdt | ✓（有 / 无信号量，多位置） | ✓（usdt → usdt） | 未支持 | — | — |

跨类型的 latency 配对（如 tracepoint → kretprobe）由同一套程序实现，尚未单独验证。上表在 arm64（内核 6.8）与 x86_64（内核 7.0）上都已验证。

> **系统调用入口 tracepoint**：较新的内核（实测 7.0）中，`sys_enter_write`、`sys_enter_openat` 等带用户缓冲区或字符串参数的事件会把用户内存的内容一并记录（`__data_loc` 字段），挂在上面的 BPF 程序只能看到一小部分事件。环境检查对这类事件给出警告；需要完整计数时用 `sys_exit_*`、`raw_syscalls:sys_enter` 或对应的 kprobe。

### 9.3 通用 BPF 程序（`bpf/probe.bpf.c`）

用一组**预编译**的通用程序覆盖所有 ProbeSpec，不在目标机上编译，保住单二进制和 CO-RE。

| 程序 | 段 | 作用 |
|---|---|---|
| `kp_event` | `kprobe` | count / arg 模式：抓栈并累加 |
| `kp_entry` / `kp_exit` | `kprobe` / `kretprobe` | latency / retval：入口把 `{ts, stack_key}` 存入 `start[tid]`，返回时取出并累加 |
| `up_event` / `up_entry` / `up_exit` | `uprobe` / `uretprobe` | 同上，用于用户态 |
| `tp_event` | `tracepoint` | count / field 模式 |

关键实现点：

- **挂载位置在运行时决定**：同一个 kprobe 程序可以用 `link.Kprobe(sym, prog)` 挂到任意函数上；uprobe 用 `link.OpenExecutable(path).Uprobe(sym, prog)`。
- **多个探针**：每个探针单独加载一份 object，探针下标（`probe_id`）和取值参数写在各自的 `.rodata` 中；第一份之外的 object 用 cilium/ebpf 的 `MapReplacements` 共用第一份的 map（栈表、聚合表、入口表、丢失计数），结果都在同一个 `counts` 里。渲染时 `probe_id` 转成合成根帧 `[probe:fsync]`。（实现时放弃了原定的 attach cookie：cookie 需要 5.15+，旧内核仍要走「每探针一份」的路径；统一走这一条，各探针还能有不同的 tracepoint 字段偏移。程序本身很小，多加载几份的开销可以忽略。）
- **参数读取**：`arg_index` 写在 `.rodata`，程序内 `switch` 到第 n 个参数寄存器，用 `bpf_probe_read_kernel` 读取（直接解引用时 clang 会把 switch 合并成「ctx + 计算出的偏移」，校验器不允许）。寄存器位置与架构相关，bpf2go 按 `-target amd64,arm64` 分别生成；仓库里的 `vmlinux.h` 来自 arm64，x86_64 的 `struct pt_regs` 按内核布局自行声明。x86 的 `__x64_sys_*` 只有一个参数（指向用户态寄存器），按参数取值时应改用 `tracepoint:syscalls:sys_enter_*` 的字段，校验阶段会提示。
- **tracepoint 字段**：用户态解析 `/sys/kernel/tracing/events/CAT/NAME/format`，得到字段的偏移和大小，写进 `.rodata`；程序内用 `bpf_probe_read_kernel(ctx + off)` 读取，宽度限定为 1/2/4/8 字节。
- **采样**：`sampling.every > 1` 时用 per-CPU 计数器，每 N 次才抓一次栈，用来压低热点函数的开销。
- **key**：在 `stack_key` 基础上加一个 `__u32 probe_id`，Go 侧仍走统一的读取和符号化流程。
- **latency 配对**：入口表的键是 `{k[2], probe_id}`：默认 `k[0]` 是 tid；有 `match` 时是从入口 / 出口读出的值（各自一组 rodata 说明从哪个参数或字段读）。入口表是 LRU：按值配对时有的入口永远等不到出口（例如请求被合并），不能占满表。出口不做 pid / comm 过滤，只有被放行的入口才有记录。入口在抓栈之后才取时间戳，不把抓栈的开销算进耗时；先挂出口再挂入口。同一线程上递归或嵌套调用同一函数时，内层入口会覆盖外层。
- **perf 探针**：`pe_event`（perf_event 类型）挂在每个 CPU 上打开的 perf 事件上，每个样本记 `event_weight`（按周期采样时为周期，按频率采样时为 1）；采样在内核里完成，不用 `sample_every`。与 on-cpu 图一致，idle 默认不计入。只有一个 `perf:sw:cpu-clock` 探针且按频率采样时，记下频率，渲染时把样本数换算成 CPU 时间。
- **uprobe 入口的调用者**：uprobe 在函数第一条指令上触发，函数还没建立帧记录，它的调用者只在返回地址里。arm64 上就是已经记录的 LR；x86_64 上入口处的 `[sp]` 就是返回地址，BPF 读出后同样交给 `insertLeafCaller`（§7.3）。uretprobe 不做这一步。
- **中断上下文与自身**：事件常在中断上下文中触发，当前任务可能是 idle，因此不像调度类图那样默认丢弃 tid 0。全系统采集（未指定 pid/tid）时排除 ufg 自己：它在采集期间遍历 map、读 /proc 预取符号，会大量触发 vfs_read、rcu 等常见函数。
- **取值过滤**：`filter.min/max` 在内核侧比较（含边界）；retval 与有符号的 tracepoint 字段为负值（如 `-errno`）时不计入。

迁移：`pagefault` 等价于 `perf:sw:page-faults` + count 模式，`oncpu` 等价于 `perf:sw:cpu-clock` 按频率采样，曾作为配方 `page-faults`、`cpu` 提供，并在 C demo 上与内置图对比过结果一致；之后这两个配方改为直接指向内置图（§9.4）。内置图的命令（`ufg record oncpu|pagefault`）保留不变。

**USDT**：从 ELF 的 `.note.stapsdt` 读出每个探针的位置、信号量和参数描述（与 libbpf 相同：地址按 `.stapsdt.base` 校正，位置按可执行段换算成文件偏移，信号量按所在节换算），在每个位置上按文件偏移挂 uprobe，复用 `kp_*` 程序。同一 provider:name 展开在多处时每处一个 link。带信号量的探针把信号量的文件偏移交给内核（`ref_ctr_offset`，4.20+），内核在挂载期间把它加一，程序才会执行探针处的代码。USDT 位于函数中间，不做 uprobe 入口的补帧。参数（如 `-4@%edi`）需要按架构解码寄存器与内存操作数，尚未支持。

**uprobe 的目标（PATH）**：绝对路径；库名或程序名（如 `libc`，指定 `-p` 时在该进程的内存映射中找，否则在系统库目录和 PATH 中找，忽略单独的 `.debug` 文件）；或 `pid:N`（该进程的主程序）。uprobe 只认文件本身的符号表：被 strip 的文件只能挂导出符号，单独的调试文件帮不上忙。

### 9.4 配方库（`internal/recipe/recipes/*.yaml`，go:embed 内置）

配方是带元数据和参数的 ProbeSpec 模板。spec 写成文本模板，参数在解析前代入，因此整数、时长等参数可以直接出现在 YAML 的数值位置：

```yaml
apiVersion: ufg/v1
kind: Recipe
name: fsync-latency
summary: 哪条代码路径的 fsync 慢
description: |                  # 读图方法与局限，ufg recipes show 时显示
  fsync 与 fdatasync 系统调用从进入到返回的时间……
keywords: [fsync, fdatasync, 刷盘, 落盘, sync, 持久化, 写入慢, ...]
requires: {kernel: "5.5", note: "其他条件的说明"}   # 可选
params:
  min: {type: duration, default: "0", help: 只统计不短于它的调用，例如 1ms}
spec: |
  probes:
    - name: fsync
      entry: tracepoint:syscalls:sys_enter_fsync
      exit:  tracepoint:syscalls:sys_exit_fsync
    # 另有 fdatasync 一个探针
  value: {mode: latency}
  filter: {min: {{ .min }}}
  stack: user+kernel
  palette: io
```

或者 `builtin: offcpu`，指向内置火焰图（没有 spec 与参数）。

- **参数**：类型为 int、duration、string，先按类型校验再代入；string 只允许字母、数字和 `_ . / + @ : -`，不能借引号、换行、花括号改动 spec 的结构。代入后的 spec 走与手写 spec 完全相同的解析、校验与环境检查。pid / tid / comm、栈类型等由 record 的通用参数给出，不作为配方参数。
- **requires**：`kernel` 是最低内核版本，采集前与 `/proc/sys/kernel/osrelease` 比较，不满足时直接说明原因；tracepoint、内核函数是否存在由 spec 的环境检查负责；`note` 是其他条件的说明（如硬件计数器），采集时打印。
- **加载时校验**：每个配方在加载时用默认参数代入一次，模板或 spec 有错时单元测试失败。

首批配方（`ufg recipes`）：

| 配方 | 探针 | 取值 | 参数 |
|---|---|---|---|
| tcp-retransmit | `tracepoint:tcp:tcp_retransmit_skb` | count | — |
| syscall-latency | `raw_syscalls:sys_enter` → `sys_exit` | latency | min |
| fsync-latency | `syscalls:sys_enter_fsync` → `sys_exit_fsync`、`sys_enter_fdatasync` → `sys_exit_fdatasync` | latency | min |
| block-io-latency | `block:block_rq_issue` → `block_rq_complete`，`match: [dev, sector]` | latency | min |
| malloc-bytes | `uprobe:{{lib}}:malloc` | arg 1（字节） | lib（默认 libc） |
| mmap-growth | `syscalls:sys_enter_mmap` | field len（字节） | — |
| futex-wait | `kprobe:futex_wait` → kretprobe（5.16+） | latency | min |
| direct-reclaim | `vmscan:mm_vmscan_direct_reclaim_begin` → `end`（direct）、`mm_vmscan_memcg_reclaim_begin` → `end`（memcg，cgroup 达到内存上限） | latency | — |
| cache-misses | `perf:hw:cache-misses`（需要硬件计数器） | count | period |
| context-switches | `perf:sw:context-switches` | count | every |
| cpu / page-faults | 内置图 oncpu / pagefault | — | 内置图的参数（`-F`、`--include-idle`；`--fault`、`--period`） |
| offcpu / wakeup / offwake | 内置图 | — | 内置图的参数 |

cpu、page-faults 起初是等价的 spec（`perf:sw:cpu-clock` 按频率采样、`perf:sw:page-faults` 计数，参数 freq / every），后来改成指向内置图：两者采的是同一个东西，内置图还多了 idle 过滤、major / minor 之分，`ufg recipes` 里也应当显示为内置图。代价是 `--set freq=` / `--set every=` 不再可用，报错时指向内置图的参数。perf 软件事件的 spec 路径仍由 `TestPerfSpecCPU`、`TestPerfSpecPageFaults`（原来的两个配方 spec）覆盖。

> **block-io-latency 的局限**：栈是下发时（`block_rq_issue`）的栈。同步 I/O 多在发起的进程里下发，栈指向业务代码；缓冲写、预读与合并后的请求常由 kworker、jbd2 等内核线程下发，栈只到内核。准确的提交栈在 `block_bio_queue`，但 bio 会合并进 request，按扇区配对会有一部分对不上，因此先用 issue → complete。
>
> **futex-wait** 用 `futex_wait` 的 kprobe，而不是 `syscalls:sys_enter_futex`：后者混着 WAIT、WAKE 等操作，要区分就需要按字段等值过滤（`op == FUTEX_WAIT`），这是 spec 尚未提供的功能。`futex_wait` 在 5.16 拆分 futex 代码后成为独立的非 static 函数。

**RecipePlanner**（`recipe.PlanFor`，不依赖大模型）：按关键词给每个配方打分。中文关键词按子串匹配，分数是字数（越长越具体）；英文关键词按单词匹配，4 个字母以上的词允许词尾变化（retransmits 匹配 retransmit），每个词 2 分；配方名中的单词也算关键词。最高分明显领先（至少是第二名的 1.5 倍）时直接选中，否则列出最多 3 个候选；低于 2 分视为没有命中。单元测试是一组「描述 → 期望配方」的用例，包括应当给出多个候选（「内存一直在涨」）与应当不命中的描述。`recipe.Search`（`ufg recipes search` 与模型的 `search_recipes` 工具）用同样的打分，但没有 2 分的线：搜索是主动查找，单字「锁」也应当找到 futex-wait；分数线只决定 `ufg plan` 是否替用户选配方。

否定（`recipe/negation.go`）：描述先按标点和转折词（但、但是、却、but……）切成小句，否定的小句不参与匹配，`Plan.Ignored` 记下它们，`ufg plan` 会打印出来。「CPU 不高，怀疑在等磁盘」说的是 CPU 不是问题，此前却因 cpu、高两个词选中 cpu 配方。判定只覆盖常见说法：否定词（不、没）后面（跳过太、很、是、那么等程度词）紧跟评价词（高、慢、多、严重……），或否定词之后出现「问题 / 瓶颈」；英文是 not / no / isn't 等之后三个词内出现 high、slow、problem、bottleneck 等。否定词后面不是评价词的（「不动」「不可中断」「上不去」）和正反问句（「是不是锁的问题」「慢不慢」「有没有瓶颈」，否定词两侧是同一个字）都不算。这是规则而不是理解：更绕的说法（「CPU 倒还好」）仍会匹配错，`-i` 可以当场纠正。

### 9.5 大模型规划器（`LLMPlanner`，可选）

**大模型真正发挥作用的地方**：把模糊的症状映射到具体的内核或应用函数，例如「写文件偶尔卡 200ms」→ `vfs_fsync_range` / `jbd2` / `blk_mq`；判断该测计数、延迟还是参数；知道函数在不同内核版本中的名称变化。这些是规则覆盖不全的领域知识。

```go
type Planner interface {
    Plan(ctx context.Context, req PlanRequest) (*Plan, error)
}
type PlanRequest struct {
    Description string        // 用户的自然语言描述
    Target      TargetInfo    // pid、comm、主程序路径（可选）
    Env         EnvInfo       // 内核版本、架构、BTF 是否可用、权限
}
type Plan struct {
    Spec         spec.ProbeSpec
    Rationale    string        // 为什么选这些探针
    Alternatives []spec.ProbeSpec
    Source       string        // "recipe:tcp-retransmit" | "llm:<model>"
}
```

**约束大模型的四条硬规则**

1. **只输出 ProbeSpec**，用 JSON Schema 约束输出。**绝不生成 BPF C 代码**，执行能力完全由预编译的通用程序决定。
2. **通过工具查询真实环境，不凭记忆猜符号：**

   | 工具 | 数据来源 |
   |---|---|
   | `list_kernel_functions(pattern)` | `available_filter_functions` ∩ BTF |
   | `list_tracepoints(pattern)` | `/sys/kernel/tracing/events` |
   | `get_tracepoint_format(cat, name)` | format 文件 |
   | `get_function_signature(func)` | BTF（内核）或 DWARF（用户态） |
   | `list_binary_symbols(path or pid, pattern)` | ELF `.symtab` / `.dynsym` |
   | `list_process_libs(pid)` | `/proc/<pid>/maps` |
   | `search_recipes(query)` | 配方库，优先复用已有配方 |

   每个工具都有结果条数上限和模式匹配，避免把几万个符号塞进上下文。
3. **输出照常校验**：与手写 spec 走同一个 Validator（§9.6）。校验失败时，把错误信息回传给模型重试，最多 3 轮。
4. **人在回路**：默认展示 Plan（探针、取值模式、理由、预估开销），用户确认后才挂载。`--yes` 跳过确认。

**提供方与隐私**

- 实现（M7）：OpenAI 的 Chat Completions 接口（工具调用），直接用 `net/http`，不引入新依赖；遵循 `https_proxy`。
- `--llm=off|cloud`，默认 `off`，需显式开启。本地模型服务（Ollama、vLLM、llama.cpp、LM Studio）提供同一套接口，所以不另设 `local` 模式：`cloud` 连到 `OPENAI_BASE_URL`（默认 api.openai.com），指向本地服务就是用本地模型，与 OpenAI 官方 SDK 的约定一致（`planner.NewClientFromEnv`）：
  - 地址是 api.openai.com 时，`OPENAI_API_KEY` 必需，模型默认 `gpt-5`。
  - 其他地址：`OPENAI_API_KEY` 可选，设了就原样发送（用户自己把地址指向了这个服务；本地服务不需要时应 unset，README 有提示），没设就不带 Authorization 头（Ollama、本地 vLLM 默认不校验）。没有通用的默认模型：`--llm-model` 与 `UFG_LLM_MODEL` 都没给时 `GET /models`，恰好一个就用它，多个则报错并列出，零个或连不上也报错。
  - 本地模型的工具调用能力参差不齐，交出的方案同样要过校验（§9.6），所以小模型最多是多重试几次或失败，不会挂上非法的探针。
- 实际提供的工具：`search_recipes`、`get_recipe`、`list_kernel_functions`、`list_tracepoints`、`get_tracepoint_format`、`get_function_signature`（内核 BTF）、`list_binary_symbols`、`list_usdt_probes`、`list_process_libs`，以及提交方案的 `submit_plan`（spec 的 YAML + 理由）。列表工具默认返回 50 条、最多 200 条，并给出总数。模型调用最多 25 次，提交未通过校验最多 3 次；模型直接回答而不提交时提醒一次。
- 发送给模型的内容（描述、符号名、进程名、内核版本）先经过脱敏：主机名换成 `<host>`，`/home/<用户>/`、`/Users/<用户>/` 换成 `$USER`，模型提交的 spec 再换回真实值；进程的命令行参数从不发送（`list_process_libs` 只发可执行映射的文件路径）。`--show-prompt` 打印实际发送的每条消息。

**交互式规划**（`ufg plan --llm cloud -i`）：规划循环是一个可以继续的会话（`planner.Session`）：`Next` 让对话继续到模型交出一份通过校验的方案；`Revise` 把用户的修改意见作为新的 user 消息接在同一段对话后面；`Check` 在本地校验用户手工编辑的 YAML（不调用模型），`Edited` 记下编辑结果，在下一次 `Revise` 时一并告诉模型。一次性的 `Plan()` 就是 `Start().Next()`，不带 `-i` 时行为不变。

- 提问：交互模式下多提供一个 `ask_user` 工具（问题 + 可选的选项），系统提示词补充「描述有歧义且影响探针选择时才问，第一版方案前最多问两个，能用工具查到的不问；方案被采纳后用户可能要求修改，届时提交完整的新 spec」。模型直接用文字提问（不调用工具）时，也把文字交给用户回答，而不是像非交互模式那样提醒它提交。问题和选项里的占位符换回真实值再显示，用户的回答脱敏后再发送。
- 会话要继续，所以一轮回复中的**每个**工具调用都必须有对应的 tool 消息（否则下一次请求会被 API 拒绝）。原来的循环在 `submit_plan` 通过时立即返回，现在先处理完这一轮的全部调用：通过的提交回复 accepted，同一轮里多余的提交回复 ignored。
- 终端（`cmd/ufg/plan_interactive.go`）：方案列成表（每个探针的名字、类型、入口、出口、配对键，下面是取值、单位、栈、过滤条件），附理由、警告和累计 token；`y` 采用（`--run` 时不再二次确认）、`e` 用 `$VISUAL`/`$EDITOR` 编辑、`q` 放弃、其他输入作为修改意见。修改失败（网络、校验多次不过）时保留上一份方案，可以重试。Ctrl-C 保存最后一份通过校验的方案后退出（退出码 130），信号处理在进入采集前撤销，不影响 `record` 自己的 Ctrl-C。标准输入不是终端时拒绝 `-i`。
- 测试：用假的 OpenAI 服务覆盖「工具提问 → 文字提问 → 提交 → 修改意见 → 再提交」（核对修改请求中每个工具调用都有回复、用户消息已脱敏）、手工编辑（本地校验不调用模型，之后的修改意见带上编辑后的 spec）、非交互模式不提供 `ask_user`。实测（gpt-5，arm64 VM，用 Python pty 驱动终端）：「打开文件很慢……」得到 raw_syscalls 的延迟方案（4 次调用），提出修改意见后在同一对话中重新提交（第 5 次调用），`y` 后保存，共约 15k token。这次的修改意见（改为按耗时）与原方案相同，模型保留方案并说明。补测：同一描述，第一版仍是 raw_syscalls（统计所有系统调用，3 次调用），审阅时输入「只看 openat，不要所有系统调用」，模型在同一对话中改为 `syscalls:sys_enter_openat` / `sys_exit_openat` 的延迟（第 5 次调用），名字、标题、理由随之更新，共约 16.8k token；保存的方案用 `record -f` 实际采集（6.8 内核）：一个持续 9 秒的 cat 循环期间 4 秒采到 49,778 个事件，cat 的 openat 都在（短命进程的栈无法符号化，见路线图的退出前快照）。

**方案的三种形式**：模型交出的方案（`submit_plan` 的 `kind`）可以是内置火焰图（类型 + 参数）、配方（名字 + 参数）或自定义探针（ProbeSpec），提示词要求选能回答问题的最简单的一种，并列出每种内置火焰图回答什么问题、能设哪些参数（`planner.builtinReference`）。原来模型只能交 ProbeSpec：内置火焰图用专门的 BPF 程序，写不成 ProbeSpec，模型选不了；用配方时也只能把它展开成 spec，丢掉配方名与参数。

- 内置火焰图的参数表（`planner.builtinFlags`）只含与类型相关的 record 参数：oncpu 的 `-F`、`--include-idle`，offcpu / wakeup / offwake 的 `--state`、`--min-block`、`--max-block`，pagefault 的 `--fault`、`--period`，以及通用的 `--kernel-only` / `--user-only`；按类型检查取值。`-p`、`-d`、`-o` 等来自用户的命令行，模型不能设。`cmd/ufg` 的测试用每种类型的全部参数（合法取值）调用 `runRecord(... -h)`，核对这张表与 record 的实际参数一致。
- 配方：`recipe.Get`、内核版本（`requires.kernel`）、参数（类型、未知参数），基于探针的配方再对展开后的 spec 做运行环境检查；指向内置火焰图的配方按内置火焰图处理（没有参数）。
- 保存：自定义探针仍是 `plan-<时间>.yaml`（`ufg record -f`）；内置火焰图与配方一条命令就能复现，保存成 `plan-<时间>.sh`（`exec "${UFG:-ufg}" record … "$@"`，可执行；ufg 不在 PATH 上时用 `UFG=` 指定），追加的参数交给 record。`--run` 时用 `Plan.RecordArgs` 拼出 record 的参数。
- 交互模式下，关键词匹配命中配方时，配方作为第一版方案（`Session.CheckRecipe`，不调用模型），确认即可；提修改意见时才交给模型，`SeedRecipe` 让第一条修改意见带上「关键词匹配选了配方 X」。没有配置模型服务时用一个总是报错的 Chatter 代替，仍能确认配方。`e` 编辑配方时打开展开后的 spec，编辑后成为自定义探针；内置火焰图没有 YAML，提示改用修改意见。
- 兼容：没有 `kind` 但有 `spec_yaml` 的提交按自定义探针处理；`Kind` 为空的 Plan 也按自定义探针处理（`IsSpec`）。
- 实测（gpt-5，arm64 VM，pty 驱动）：「进程经常处于 D 状态，想知道它在等什么」（不命中配方）→ 模型直接交 `offcpu --state D`（2 次调用，约 6.3k token），理由说明了只看 D 状态的取舍；保存的 `.sh` 在 VM 上运行，一个跨越整个采集的 `dd oflag=direct` 的写入等待（`vfs_write → ext4_file_write_iter → …`）出现在图中。「服务偶尔很慢，CPU 不高，怀疑在等磁盘」被关键词匹配到 cpu 配方（见下），`-i` 先显示它（0 token），输入「CPU 不高，这个配方不对。改成内置的 offcpu，只看 D 状态」后模型改为 `offcpu --state D`（1 次调用，约 3.3k token）。不经模型的路径：「fsync 很慢」→ fsync-latency 配方 → `y` → 保存的脚本采到 Python 进程的 fsync 栈。实测中发现保存的脚本写死了 `ufg`，在 ufg 不在 PATH 上的 VM 上无法运行，因此改为 `${UFG:-ufg}`。
- 实测发现关键词匹配不理解否定，「CPU 不高」命中了 cpu 配方（匹配到 cpu、高）；已修，见 §9.4 的否定规则。修后这条描述不再选 cpu，而是列出 block-io-latency / fsync-latency 两个候选（加 `--llm cloud` 时交给模型）。

**可复现**：每次规划都保存方案：自定义探针是 `plan-<时间>.yaml`（`ufg record -f` 复用），内置图与配方是 `plan-<时间>.sh`。之后直接复用，不再经过模型。

**进度与推理强度**：用户报告 `ufg plan --llm cloud` 在「planning with gpt-5...」之后长时间没有任何输出，像卡住了。在 arm64 VM 上逐个计时规划工具：`list_kernel_functions` 约 0.1 秒（读 kallsyms），`get_function_signature` 约 0.03 秒（BTF），其余都在 1 毫秒左右，所以时间都花在模型上：gpt-5 是推理模型，每次调用常要十几秒到一分钟，规划又要好几轮。处理：

- `LLMPlanner.Progress` 回调报告每一轮的阶段（`waiting` / `reply` / `failed` / `tools`）、模型耗时、这一次的 token、模型调用的工具（名字与截断的参数，还原了脱敏占位符；`submit_plan` 只显示方案形式）。命令行在终端上每秒刷新「[n] waiting for MODEL… Ns」，回复后换成一行 `[n] MODEL 14.2s, 2310+812 tokens → search_recipes(…), …`；工具合计超过 0.5 秒时另报。不是终端时不刷新，只打印每轮的结果行。`ufg explain` 只有一次调用，同样显示等待秒数，最后报告耗时。
- `--llm-effort` / `UFG_LLM_EFFORT` 作为 `reasoning_effort` 发送（minimal、low、medium、high）。默认不发：一是不确定降低推理对方案质量的影响（应当用评测集比较，§12 第 7 条），二是有的自建服务不认这个字段。

**出方案之后：问是否采集**（`offerRecord`）。原先不带 `--run` 时只打印命令就退出，用户还得复制命令、补上 sudo 再运行；而规划的目的就是采集，出方案之后最自然的下一步是「现在就采吗」。现在的规则（内置图、配方、自定义探针，以及关键词匹配到的配方都一样）：

- 标准输入是终端且以 root 运行：显示 `Record now: ufg record …`，并用一句话说明范围（`recordScope`：哪个进程或线程，没写 `-p` / `-t` 就是整机；时长，默认 10s，`-d 0` 为直到 Ctrl-C；输出文件），问 `[y/N]`。默认是不采：挂探针有开销，整机采集尤其如此，需要明确同意。答 `y` 就用同一组参数调用 `runRecord`；其他回答不采，打印命令。
- 终端但不是 root：不问（问了也采不了），提示用 sudo 运行。
- 标准输入不是终端（脚本、管道）：不问，行为与原来相同。
- 命令总是打印到标准输出（询问、提示走标准错误），脚本可以照旧取用。
- `--run` 不变：配方直接采集，模型生成的方案先问 `[y/N]`，`--yes` 跳过。`-i` 中 `y` 是「采用方案」，之后同样问是否采集，两步分开：采用的方案总会保存，采不采是另一回事。

**解读火焰图**：`ufg explain [--type T] [--freq HZ] [-q 问题] [--lang L] [--dry-run] FILE.folded|FILE.svg`（`internal/explain`）。比生成探针风险更低：模型只输出文字，不挂任何东西。

- 发送的是摘要而不是原始栈：类型与含义（`Types[].Description`）、总量 / 频率 / 时长 / 丢失事件、按根部进程 / 线程帧拆分的占比、叶子的帧类型分布、self 与 total（一条栈里同一函数只算一次，避免递归重复计数）最高的各 20 个函数、最热的 12 条栈（合并相同的栈，占比 < 0.5% 不列，超过 19 帧时保留根部 4 帧、叶子一侧 14 帧，中间写 `…N…`），名字超过 160 字符截断。摘要大小有上限（几 KB），与 profile 的规模无关。
- 数据质量：`TruncatedUserStacks` 判定不完整的权重超过 20% 时写进摘要，让模型说明根部的调用者可能缺失、建议 `--unwind dwarf`。
- folded 不记录帧的类型，栈根部的进程 / 线程名读回来是普通帧，会被当成函数，也会让完整性判断全部误判（实测 oncpu_demo 的 folded 判为 100% 不完整）。`profile.InferProcessFrames` 推断：入口函数（`_start`、`start_thread`、`runtime.goexit` 等）之前的一两帧是进程 / 线程名，认出来的名字在不完整的栈根部出现时同样处理；profile 已有进程帧（来自 record）时不改动。
- 提示词：说明各类型数值的读法（off-CPU 是等待不是工作、多线程时可超过墙钟时间等），要求按「结论 / 热点 / 可能原因（区分数据与推测，给出验证办法）/ 下一步（代码或 ufg 命令、配方）/ 注意事项」作答，不编造摘要中没有的函数和数字，400 字以内；附上内置配方的名字与说明。单轮对话，不提供工具（请求里也不带 `tool_choice`，OpenAI 不接受没有工具的 `tool_choice`）。
- 输入也可以是 ufg 生成的 SVG（`render.ReadSVG`，按内容识别）。每个帧本来就带 `data-n/s/v/d`（名字、起始偏移、值、深度，供缩放用），按（深度, 起始偏移）排序后，每个帧的父节点是上一层中区间覆盖它的那个（二分查找），节点的 self = 值 − 子节点之和，self > 0 的节点生成一条样本。为此 SVG 补了数据属性：`<g id="frames">` 上的 `data-type`、`data-unit`、`data-freq`（差分图另有 `data-diff`），帧上的 `data-k`（非用户帧：k/j/p/s/u）与 `data-r="w"`（唤醒者）。往返测试：offwake（内核帧、JIT 帧、唤醒者、分隔符、进程帧）SVG → ReadSVG → folded 与原 folded 完全相同。限制：宽度不足 min-width 被裁掉的帧，其权重并入父帧的 self（总量不变）；较早的 SVG 没有这些属性时按标题认类型、从副标题读频率，内核 / JIT 帧无法区分（实测 VM 上旧版本生成的 offcpu SVG 能还原出 sleep_a:sleep_b ≈ 2:1）；差分图拒绝。
- 脱敏用规划器的 `Redactor`，回答里的占位符换回真实值；`--dry-run` 打印要发送的消息后退出（不需要密钥），`--show-prompt` 打印后照常调用。输出被截断（finish_reason=length）时在末尾注明。
- 实测（gpt-5，arm64 VM）：oncpu_demo 的 folded 带问题「path_a 为什么比 path_b 多一倍」，约 1.2k+1.9k token，回答给出 2:1 的样本数（264/132），区分了数据与推测（调用次数或单次工作量不同；也可能是 path_b 有阻塞，建议用 offcpu 确认）；offcpu_demo 的 SVG（不带任何参数）约 1.5k+2.1k token，认出全部时间是 nanosleep 的定时休眠（不是锁或 I/O），提到数据从 SVG 还原。建议的 8 个配方都存在。唯一的错误是第一次写了不存在的 `--duration 15s`，因此提示词加上了 `record` 的常用参数（-p、-d、-F、--set、--unwind、-o）和类型列表，重跑后建议的命令全部是合法参数。

### 9.6 Validator 与预探测

| 检查 | 处理 |
|---|---|
| Schema / 模式与探针组合是否合法 | 拒绝，例如 latency 缺少 exit |
| 符号是否存在 | kprobe 查 `available_filter_functions`；uprobe 查 ELF；tracepoint 查 events 目录 |
| 是否禁止挂探针 | `/sys/kernel/debug/kprobes/blacklist`、`notrace` 函数 → 拒绝 |
| 可能被内联 | 符号在 BTF 中但不在 `available_filter_functions` 中 → 警告，并建议改用调用方或 tracepoint |
| 剥离了符号的二进制 | uprobe 找不到符号 → 提示安装调试符号，或改用地址 |
| 参数类型 | `arg` 模式从 BTF/DWARF 检查第 N 个参数是否为整数 |
| 内核版本 | 配方的 `requires` 与 cookie 等特性 |
| **预探测** | 先用 count 模式、不抓栈挂 1 秒，测出事件频率 |
| **开销预估** | 频率 × 单次成本（kprobe 约 0.1–1µs，抓栈另计；uprobe 约 1–5µs，因为要陷入内核）。超过阈值（默认占单核 5%）时，警告并自动建议 `sampling.every` |

实现状态（M5）：Schema 与组合规则（`ProbeSpec.Validate`，多条错误一次报出；未知字段视为错误）、符号是否存在（kprobe 查 `/proc/kallsyms`，tracepoint 查 events 目录，uprobe 查 ELF 的 `.symtab`/`.dynsym`；找不到时给出「did you mean」，内核函数的 `.isra.0` 等后缀排在最前）、kprobe 黑名单、不在 `available_filter_functions` 中的警告、tracepoint 字段类型（只接受 1/2/4/8 字节的整数）、预探测与开销估算都已实现（`spec.Env.Check`、`collector.Precheck`）。`ufg record` 先做检查，有错误时停止；再预探测 `--precheck`（默认 1 秒，0 跳过），打印每个探针的事件频率和估算开销，过高时 count 模式建议 `--every N`，其他模式建议缩小范围。M6 加上了 `match` 字段的检查（入口、出口两边都要有该字段，且是整数）与配方的 `requires.kernel`。尚未实现：从 BTF/DWARF 检查参数类型；硬件 perf 事件是否可用（挂载时报错，并提示虚拟机里通常没有硬件计数器）。

### 9.7 CLI 扩展

```
ufg record -f spec.yaml [flags]                  # 执行 ProbeSpec
ufg record <探针点> [--value count|latency|argN|retval|field:NAME] [--exit 探针点] [--name N]
                                                 # 一行式，转换成同一个 ProbeSpec（latency 省略 --exit 时自动用对应的返回探针）
    自定义探针共用：--min/--max（取值区间）--every N（count 采样）--unit U --precheck 1s
    perf 探针另有 -F HZ（按频率采样）
ufg record --recipe NAME [--set K=V[,K=V...]] [flags]   # 按配方采集；-p/-t/-d/-o 等与其他图相同
ufg recipes                                       # 列出配方
ufg recipes search <描述或关键词>                    # 按 RecipePlanner 的打分列出命中的配方
ufg recipes show NAME [--set K=V]                 # 说明、参数、代入后的完整 spec（可另存后用 -f 修改）
ufg plan [--run] "<描述>" [record 参数...]           # 描述 → 配方；打印命令，--run 时直接采集
ufg probe ls kernel|tracepoint|perf [GLOB]        # 查探针（也是给大模型的工具），每行可直接用作探针点
ufg probe ls user TARGET [GLOB] [-p PID]
ufg probe ls usdt TARGET [GLOB] [-p PID]          # USDT 探针，按 PROVIDER:NAME 匹配；位置数与信号量写到 stderr
ufg plan --llm cloud [--pid N] [--llm-model M] [--show-prompt] [-o plan.yaml] [--run [--yes]] "<描述>" [record 参数...]
                                                 # M7：配方不命中时交给大模型（OpenAI）
ufg explain [--type T] [-q 问题] out.folded|out.svg  # 让模型解读火焰图（摘要经脱敏）
```

示例：

```bash
# 配方直接命中，不调用大模型
sudo ufg plan --run "看看是谁在触发 TCP 重传" -d 30s -o retrans.svg

# 开放式描述，交给大模型规划；确认后执行
sudo ufg plan --llm cloud --pid $(pgrep mysqld) -o binlog.yaml "mysqld 写 binlog 偶尔卡几百毫秒"
sudo ufg record -f binlog.yaml -p $(pgrep mysqld) -d 60s -o binlog.svg
```

---

## 10. 目录结构

```
universal-flame-graph/
├── DESIGN.md
├── Makefile                 # vmlinux.h 生成、go generate、在 Docker 中构建
├── go.mod
├── bpf/
│   ├── common.h             # stack_key、过滤配置、stacks/errors map、辅助函数
│   ├── sampler.bpf.c        # oncpu + pagefault
│   ├── offcpu.bpf.c
│   ├── wakeup.bpf.c
│   ├── offwake.bpf.c
│   ├── probe.bpf.c          # 通用 kprobe/uprobe/tracepoint 程序（§9.3）
│   └── vmlinux.h            # 生成，不入库
├── scripts/fetch-sysroot.sh # 下载 Ubuntu 22.04 glibc sysroot（arm64 / amd64），供在 macOS 上交叉编译 C 演示程序
├── scripts/vm/              # 在 Linux 机器上一键测试（make vm-test）；连接信息运行时读自 login.ex（或 UFG_VM_LOGIN 指定的文件）
├── test/cdemo/              # C 演示程序 + run.sh（采集）+ verify.py（逐条核对栈）
├── cmd/ufg/main.go          # CLI
└── internal/
    ├── profile/             # 数据模型、调用树、folded 读写（跨平台）
    ├── collector/           # Collector 接口、注册表；*_linux.go 为 BPF 实现
    ├── spec/                # ProbeSpec 定义、解析、校验、运行环境检查（预探测在 collector/probe_linux.go）
    ├── recipe/              # 配方加载、参数代入、RecipePlanner；recipes/*.yaml 为内置配方（go:embed）
    ├── planner/             # M7：LLMPlanner（OpenAI Chat Completions）、查询工具、脱敏、方案文件
    ├── explain/             # ufg explain：火焰图摘要与解读提示词
    ├── envprobe/            # 查询内核函数、tracepoint、ELF 符号（CLI 与大模型共用）
    ├── symbolize/           # kallsyms、ELF、perf-map
    └── render/              # svg、palettes（跨平台）
```

---

## 11. 里程碑

| 阶段 | 内容 | 验收 |
|---|---|---|
| **M1 骨架** | 数据模型、folded 读写、SVG 渲染、`ufg render`、内核符号化 | 能离线渲染 BCC/perf 的 folded 输出 |
| **M2 on-cpu / off-cpu** | sampler、offcpu、用户态 ELF 符号化 | 与 `perf record -g` 和 BCC offcputime 的结果趋势一致 |
| **M3 wakeup / offwake / pagefault** | 剩余三种类型、offwake 双色布局 | 用合成负载验证：管道读写、mutex 争用、mmap 大量触页 |
| **M4 体验**（已完成） | C++/Rust demangle、JIT perf map | `cpp_demo`、`jit_demo` 栈完整且名字正确 |
| **M5 ProbeSpec**（已完成） | `probe.bpf.c`、spec 解析与 Validator、预探测、`ufg probe ls`、`ufg record -f` | 手写 spec 能跑通 count / latency / arg 三种模式，覆盖 kprobe、uprobe、tracepoint |
| **M6 配方库**（已完成） | `perf:` 探针、`match` 按值配对、15 个配方、`ufg recipes`、`ufg plan`、RecipePlanner；pagefault 和 oncpu 有等价配方 | 常见描述无需大模型即可命中 |
| **M7 大模型规划器（可选）**（已完成，评测集待运行） | LLMPlanner（OpenAI）、工具集、脱敏、Plan 保存与确认流程 | 一组评测描述的规划成功率（符号真实且通过校验）达到目标 |
| **路线图** | 交互式 HTML（超大图）、进程退出前快照（perf mmap 事件，见 §5.3）、chain graph（多层唤醒）、cgroup 过滤、USDT 参数、按字段等值过滤（如 `op == FUTEX_WAIT`） | — |

---

## 12. 开放问题

1. ~~**wakeup 图的方向**~~：已定（2026-12-07）。保持「被唤醒者 → 唤醒者 → 唤醒者栈（根 → 叶）」，不改数据顺序；上下翻转的 icicle 视图用已有的 `--inverted`；想按唤醒机制看用 offwake。理由见 §4.3。
2. ~~**oncpu 的值是否换算成时间**~~：已定（2026-12-07）。数据仍存样本数，显示时附带估算的 CPU 时间，见 §5.4。（原先认为「时间在不同 freq 之间不能比较」是反的：不能直接比较的是样本数。）
3. ~~**线程名还是进程名**~~：已定（2026-12-07）。默认「进程名 → 线程名」两层，相同时省略线程层；`--comm process|thread|both`，见 §3.3。
4. **offwake 在无唤醒者时**：是否保留 `--` 分隔帧，让被抢占的那部分在图中可见？当前设计是保留。
5. ~~**ProbeSpec 格式**~~：已定（2026-12-07）。两种都支持：YAML 用于多探针和可复用的 spec，一行式（`ufg record 'uprobe:libc:malloc' --value arg1`）用于临时排查；一行式在内部转换成同一个 ProbeSpec，走同一套校验。
6. **大模型是否允许探针组合**：例如一次规划同时挂入口探针和「中间关键点」探针，生成多根火焰图。这样能力更强，但校验和开销预估更复杂。
7. **大模型规划成功率的评测集**：需要准备一批真实排障描述和期望探针，作为 M7 的验收依据。
