# ufg — 通用火焰图生成器

`ufg` 基于 eBPF 采集调用栈，一个命令生成五种火焰图：

| 类型 | 回答的问题 | 数值 |
|---|---|---|
| `oncpu` | CPU 时间花在哪 | 样本数（附估算的 CPU 时间） |
| `offcpu` | 线程在等什么（I/O、锁、睡眠……） | 阻塞时长 |
| `wakeup` | 谁、从哪条代码路径唤醒了它 | 被唤醒者的阻塞时长 |
| `offwake` | 在等什么 + 被谁解除等待（两段栈拼在一起） | 阻塞时长 |
| `pagefault` | 哪条代码路径在触碰新内存 / 导致内存增长 | 缺页次数 |

常见排查场景（TCP 重传、fsync 慢、块设备延迟、锁等待……）有现成的[配方](#配方)，可以按名字用，也可以用一句描述找到它。此外还可以把任意 kprobe、uprobe、tracepoint、USDT 或 perf 事件关联到栈，按次数、耗时、参数、返回值或 tracepoint 字段生成火焰图，见[自定义探针](#自定义探针)。

输出是可交互的 SVG（点击缩放、`Ctrl-F` 搜索），也可以输出 folded 文本，与 `flamegraph.pl`、BCC、perf 的格式互通。

![On-CPU 火焰图](docs/images/oncpu.svg)

![Off-Wake 火焰图：下半截是阻塞在 pthread_mutex_lock 的栈，-- 之上是倒置的唤醒者栈（pthread_mutex_unlock → futex_wake）](docs/images/offwake.svg)

上图由 `test/cdemo/` 中的演示程序生成：off-wake 图下半截（蓝色）是 `mx-waiter` 阻塞在 `pthread_mutex_lock → futex_wait` 的栈，灰色 `--` 之上（青色）是倒置的唤醒者栈：`mx-holder` 在 `holder_unlock_a → __pthread_mutex_unlock_usercnt → futex_wake` 中唤醒了它。

## 环境要求

| 项 | 要求 |
|---|---|
| 内核 | Linux 5.5+，开启 BTF（存在 `/sys/kernel/btf/vmlinux`）；推荐 5.8+。5.15+ 时还能补回无帧记录叶子函数的调用者 |
| 权限 | root，或 `CAP_BPF` + `CAP_PERFMON`（5.8+） |
| 架构 | arm64（Ubuntu 22.04，内核 6.8）与 amd64（Ubuntu 24.04，内核 7.0）都已完整验证 |
| 构建 | Go 1.27+。BPF 程序已预编译入库，普通构建不需要 clang |

`ufg render` 不依赖 eBPF，可以在 macOS 等任意平台上渲染 folded 文件。

## 构建

```bash
go build -o ufg ./cmd/ufg            # 本机
make build-linux                      # 交叉编译 Linux arm64：bin/ufg-linux-arm64
make build-linux GOARCH_LINUX=amd64   # Linux amd64
```

## 快速开始

```bash
sudo ufg record oncpu -p $(pgrep -o nginx) -d 30s -o cpu.svg   # 某进程的 CPU 热点
sudo ufg record offcpu --state D -d 10s -o io.svg              # 全系统的不可中断等待（多为磁盘 I/O）
sudo ufg record offwake -p 1234 --min-block 1ms -o lock.svg    # 锁 / 条件变量：在等什么、被谁唤醒
sudo ufg record wakeup -p 1234 -o wakeup.svg                   # 只看唤醒者
sudo ufg record pagefault -p 1234 --fault major -o pf.svg      # 触发磁盘读入的缺页
```

`-o` 的扩展名决定格式（`.svg` / `.folded` / `.pb.gz` 或 `.pprof`），也可以用 `--format` 指定；`-d 0` 表示一直采集到 Ctrl-C。

渲染已有的 folded 文件（包括 BCC、perf 生成的）：

```bash
ufg render --type offwake -o ow.svg offwaketime.folded
ufg render --type oncpu --freq 99 -o cpu.svg cpu.folded   # --freq：同时显示估算的 CPU 时间
ufg list                                                  # 列出内置类型
```

### 导出 pprof

`-o` 以 `.pb.gz` 或 `.pprof` 结尾时写出 pprof 格式（`record` 和 `render` 都可以），可以用 `go tool pprof`、Pyroscope、Grafana 等工具打开：

```bash
sudo ufg record oncpu -p 1234 -d 30s -o cpu.pb.gz
go tool pprof -top -sample_index=cpu cpu.pb.gz       # 按估算的 CPU 时间排序
go tool pprof -http=:8080 cpu.pb.gz                  # 浏览器里看火焰图、调用图、源码……
ufg render --type oncpu --freq 99 -o cpu.pb.gz cpu.folded   # 已有的 folded 文件也可以转换
```

- 帧名与 folded 相同（内核帧带 `_[k]`，唤醒者一侧带 `_[w]`），栈根部的进程 / 线程名也是帧，pprof 里可以按进程筛选（`-focus`）。
- 样本类型：on-cpu 是 `samples/count`，已知采样频率时再加一列 `cpu/nanoseconds`；耗时类（offcpu、offwake 等）是 `<类型>/nanoseconds`；其他按各自的单位，例如 `pagefault/faults`。
- 符号已经解析好，pprof 打开时提示「Main binary filename not available」是正常的。

## 常用参数

| 参数 | 说明 |
|---|---|
| `-p PID` / `-t TID` | 只采集某个进程 / 线程（默认全系统） |
| `-d 10s` | 采集时长 |
| `-F 99` | oncpu 与 perf 探针的采样频率 |
| `--state R,S,D` | offcpu / wakeup / offwake 统计哪些阻塞状态：R 被抢占、S 可中断睡眠、D 不可中断睡眠 |
| `--min-block 1us` / `--max-block` | 忽略过短 / 过长的阻塞 |
| `--fault all\|major\|minor`、`--period N` | pagefault 的缺页类型与采样间隔 |
| `--comm both\|process\|thread` | 栈根部的名字：默认先进程名、再线程名（相同时只保留一个） |
| `--demangle short\|full\|none` | C++ / Rust 符号：默认去掉参数列表 |
| `--user-only` / `--kernel-only` | 只要用户栈 / 内核栈 |
| `--debug-dir DIR` | 调试文件根目录（默认 `/usr/lib/debug`） |
| `--stack-storage N` | 栈表容量；提示丢失事件时调大 |
| `--inverted`、`--width`、`--title`、`--palette` | 渲染选项（`--inverted` 为根在上方的 icicle 图） |

完整列表见 `ufg record -h` / `ufg render -h`。

## 配方

配方是常见排查场景的现成采集方案：一组挂好的探针（或者一张内置火焰图）加上几个可调的参数，按名字使用，不需要自己写探针。配方编进了二进制，`ufg recipes` 只是查阅，不需要 root，也不采集。

```bash
ufg recipes                                     # 列出全部配方
ufg recipes search 刷盘 慢                       # 按关键词搜索
ufg recipes show fsync-latency                  # 说明、参数、展开后的 spec
ufg recipes show fsync-latency --set min=10ms   # 看代入参数后的 spec
ufg recipes -h                                  # 用法
sudo ufg record --recipe fsync-latency --set min=10ms -p 1234 -d 30s -o fsync.svg
```

### 有哪些配方

| 配方 | 回答的问题 | 数值 | 参数（默认值） |
|---|---|---|---|
| `cpu` | CPU 时间花在哪，即内置的 `oncpu` 图 | 样本数 | 无，用内置图的参数：`-F` 采样频率（99）、`--include-idle` |
| `cache-misses` | 缓存未命中（需要硬件计数器，虚拟机里通常没有） | 次数 | `period`：每 N 次未命中采一次（10000） |
| `context-switches` | 谁在频繁切换上下文 | 次数 | `every`：每 N 次切换记一次（1） |
| `offcpu` / `wakeup` / `offwake` | 同名的内置图：在哪阻塞、谁唤醒、阻塞接唤醒 | 耗时 | 无，用内置图的参数（见下） |
| `futex-wait` | 在锁（futex）上等了多久，按等待者的栈（5.16+） | 耗时 | `min`：只统计不短于它的等待（0） |
| `syscall-latency` | 系统调用耗时 | 耗时 | `min`（0） |
| `fsync-latency` | 哪条路径的 fsync / fdatasync 慢 | 耗时 | `min`（0） |
| `block-io-latency` | 块设备 I/O 从下发到完成的延迟（按下发时的栈） | 耗时 | `min`（0） |
| `malloc-bytes` | 谁在申请内存 | 字节数 | `lib`：提供 malloc 的库，库名或路径（libc） |
| `mmap-growth` | 谁在映射新内存（虚拟内存增长） | 字节数 | 无 |
| `page-faults` | 缺页（实际内存增长），即内置的 `pagefault` 图 | 次数 | 无，用内置图的参数：`--fault major\|minor`、`--period N` |
| `direct-reclaim` | 内存回收造成的停顿：整机直接回收，以及 cgroup 达到内存上限（容器里常见） | 耗时 | 无 |
| `tcp-retransmit` | 谁在触发 TCP 重传（4.16+） | 次数 | 无 |

`ufg recipes` 列出的就是这张表的前两列和参数名；以它的输出为准（新版本可能增加配方）。

### 查看：`ufg recipes show NAME [--set NAME=VALUE,...]`

依次打印：

1. 名字和一句话摘要；
2. 详细说明：探针挂在哪、为什么这样挂、有什么局限（例如 fsync-latency 不统计 msync）；
3. 参数：名字、类型（`duration` / `int` / `string`）、默认值、含义；
4. 展开后的 ProbeSpec。带 `--set` 时是代入参数后的结果，可以先用它检查参数写得对不对。

指向内置火焰图的配方（`cpu`、`page-faults`、`offcpu`、`wakeup`、`offwake`）没有 spec，`show` 只提示对应的命令 `ufg record offcpu [flags]`；对它们加 `--set` 会报错（与 `record` 一致）。

### 运行：`ufg record --recipe NAME`

```bash
sudo ufg record --recipe futex-wait --set min=100us -p 1234 -d 30s -o lock.svg
sudo ufg record --recipe malloc-bytes --set lib=libjemalloc -p 1234 -o malloc.svg
sudo ufg record --recipe syscall-latency --set min=1ms -d 10s -o sys.folded   # 不加 -p：整机
```

- **通用参数**与其他图相同：`-p` / `-t` 指定进程或线程，`-d` 时长，`-o` 输出（`.svg` / `.folded` / `.pb.gz`），`--kernel-only` / `--user-only` 等，见[常用参数](#常用参数)。进程、线程、栈类型不是配方参数。
- **配方参数**用 `--set`：多个参数写成 `--set a=1,b=2`，也可以重复写 `--set`。值按类型检查：`duration` 写成 `5ms`、`100us`、`1s`；`int` 是整数；`string` 原样代入。
- **内置图配方**（`--recipe cpu` 等价于 `ufg record oncpu`，`--recipe offcpu` 等价于 `ufg record offcpu`）不接受 `--set`，直接用内置图的参数：`--recipe cpu -F 199`、`--recipe page-faults --fault major`、`--recipe offcpu --state D --min-block 1ms` 等。
- **运行前的检查**：配方声明的最低内核版本（如 futex-wait 需要 5.16）不满足时直接报错；展开后的探针还会按本机环境检查（函数、tracepoint 是否存在），不通过时说明原因，不会挂上一半；之后先预探测一小段时间，估算事件频率和开销，过高时给出建议（`--precheck 0` 跳过）。

常见报错：

```
ufg: no recipe "nope" (see 'ufg recipes')                        # 名字写错
ufg: recipe fsync-latency has no param "mn" (params: min)        # 参数名写错
ufg: param min: "abc" is not a duration (e.g. 5ms)               # 参数值类型不对
```

### 在配方的基础上修改

配方覆盖不到的细节（多挂一个探针、换一个过滤条件），把 `show` 打印的 spec 存下来改：

```bash
ufg recipes show fsync-latency --set min=10ms | sed -n '/^---$/,$p' > my-fsync.yaml
vi my-fsync.yaml                                         # 字段见「自定义探针」
sudo ufg record -f my-fsync.yaml -p 1234 -d 30s -o fsync.svg
```

### 搜索：`ufg recipes search WORDS...`

按关键词给每个配方打分，列出命中任何关键词的全部配方，分数高的在前，行末方括号里是命中的关键词。打分规则与 `ufg plan` 选配方相同：

- 每个配方的关键词是它的 `keywords`，加上配方名按 `-` 拆开的各段（`tcp-retransmit` → `tcp`、`retransmit`）。
- 中文关键词按子串匹配，得分是字数：越长越具体（「锁竞争」3 分，「锁」1 分）。
- 英文关键词按单词匹配，每个词 2 分；多词关键词（`page fault`）要求连续出现；4 个字母以上的关键词允许词尾多出不超过 4 个字母（`retransmits`、`faults` 都能命中）。
- 「慢」「卡顿」「延迟」「高」「等待」「slow」「wait」这类泛泛的词只算一半分。
- 搜索没有分数线：单字（`锁`）、泛泛的词（`慢`）也能列出配方，只是排序靠分数，泛泛的词会列出一长串。`ufg plan` 则要求至少 2 分、并且明显领先才替你选，见下一节。
- 否定的小句不参与匹配：`search cpu 不高` 搜不到 cpu 配方。

### 按描述选配方：`ufg plan`

不知道用哪个时，直接写一句描述（按关键词匹配，不需要大模型）：

```bash
sudo ufg plan "谁在触发 TCP 重传"                        # 显示方案，问要不要现在采集
sudo ufg plan --run "数据库刷盘慢" -p 1234 -d 30s -o fsync.svg   # 不问，直接采集；描述之后的参数交给 record
ufg plan --llm cloud -i                                  # 不写描述（或写 "" / -）：在提示符下输入
cat issue.txt | ufg plan --llm cloud --pid 1234 -        # 从标准输入读：把工单、报警的文字整段交给它
```

不带 `--run` 时，显示方案后会问要不要现在采集，并说明采哪个进程、多久、写到哪里（没写 `-p` 就是整机，默认 10 秒）：

```
Record now: ufg record --recipe page-faults -d 2s -o /tmp/pf.folded
  (the whole system, 2s, output /tmp/pf.folded)
[y/N]
```

答 `y` 就开始采集；其他回答不采集，打印命令供以后运行。内置图、配方和模型生成的自定义探针都一样。标准输入不是终端时（脚本、管道）不问，只把命令打印到标准输出；不是 root 时提示用 sudo 运行。

不写描述、描述为空（`""`）或写成 `-` 时，终端上会提示输入一行；标准输入不是终端时读入全部内容（最多 8 KiB，只放症状，不要整份日志）。读到的仍然为空就报错退出，不会把空描述发给模型。

描述有多种可能时（例如「内存一直在涨」），`ufg plan` 列出候选让你选；完全没命中时会明说。只命中「卡顿」「慢」「延迟」这类泛泛的词时不会替你选配方。否定的说法不参与匹配：「CPU 不高，怀疑在等磁盘」不会选 cpu 配方，`ufg plan` 会提示忽略了哪一句。

配方覆盖不到的描述，可以交给大模型规划，见[用大模型规划](#用大模型规划)。

### 添加配方（开发者）

配方是 `internal/recipe/recipes/` 下的 YAML 文件，编进二进制，加了之后需要重新构建：

```yaml
apiVersion: ufg/v1
kind: Recipe
name: fsync-latency
summary: 哪条代码路径的 fsync 慢          # ufg recipes 列表里的一句话
description: |                          # show 时打印：怎么挂的、为什么、局限
  ...
keywords: [fsync, 刷盘, 落盘, ...]       # search 与 ufg plan 用；越具体越好
requires: {kernel: "5.5"}                # 可选：最低内核版本；或 {note: ...} 只作说明
params:
  min: {type: duration, default: "0", help: 只统计不短于它的调用，例如 1ms}
spec: |                                  # ProbeSpec 模板，{{ .min }} 在解析前代入
  probes:
    - name: fsync
      entry: tracepoint:syscalls:sys_enter_fsync
      exit:  tracepoint:syscalls:sys_exit_fsync
  value: {mode: latency}
  filter: {min: {{ .min }}}
  stack: user+kernel
```

指向内置图的配方不写 `spec` 和 `params`，只写 `builtin: offcpu`（可以写 `description` 说明该用内置图的哪些参数）。与某张内置图采的是同一个东西时，就指向内置图，不要再写一份等价的 spec。加完后在 `internal/recipe/plan_test.go` 里加几条「描述 → 期望配方」的用例，确认关键词不会抢走别的配方的描述。

## 大模型功能概览

ufg 有两个功能会用到大模型，都是可选的：不加对应的参数就不会联网，其余功能完全离线。

| 功能 | 命令 | 做什么 | 模型能做的事 | 每次用量 |
|---|---|---|---|---|
| 规划采集方案 | `ufg plan --llm cloud "描述"` | 配方库匹配不上时，把一句问题描述变成采集方案（ProbeSpec），可确认后直接采集 | 用只读工具查询本机环境，提交方案；方案必须通过校验，不能生成或加载 BPF 代码 | 几次调用，几千到一万多 token |
| 解读火焰图 | `ufg explain FILE` | 读 folded 或 ufg 生成的 SVG，说明时间 / 事件花在哪、可能的原因、下一步怎么查 | 只输出文字，不挂任何东西 | 一次调用，约 3–4k token |

详见下面的[用大模型规划](#用大模型规划)与[让大模型解读火焰图](#让大模型解读火焰图)。

### 连接哪个模型服务

两个功能共用同一个客户端，用 OpenAI 的 Chat Completions 接口。本地或自建的模型服务（Ollama、vLLM、llama.cpp 的 `llama-server`、LM Studio 等）提供的是同一套接口，所以把 `OPENAI_BASE_URL` 指过去，就能用本地模型，和 OpenAI 官方 SDK 的用法一样：

| 环境变量 | OpenAI（默认） | 本地 / 自建服务 |
|---|---|---|
| `OPENAI_BASE_URL` | 不设，即 `https://api.openai.com/v1` | 服务地址，写到 `/v1`，例如 `http://127.0.0.1:11434/v1`（Ollama）、`http://gpu-box:8000/v1`（vLLM） |
| `OPENAI_API_KEY` | 必需 | 服务不校验就不用设（会原样发给这个服务） |
| `UFG_LLM_MODEL` 或 `--llm-model` | 可选，默认 `gpt-5` | 可选；不设时 ufg 向服务查询模型列表，只有一个就用它，有多个就报错并列出来 |
| `UFG_LLM_EFFORT` 或 `--llm-effort` | 可选：`minimal` / `low` / `medium` / `high`，作为 `reasoning_effort` 发送；不设时用服务的默认值（gpt-5 是 medium） | 一般不设（不设就不发这个字段，有的服务不认它） |

- 规划依赖工具调用（function calling），本地模型要选支持工具调用的，例如 Qwen3、Llama 3.1+；模型越小，越容易交出通不过校验的方案（会被拒绝并重试，最多 3 次）。解读只是一轮文字对话，对模型要求低一些。
- Claude：Anthropic 也提供 OpenAI 兼容接口，理论上设 `OPENAI_BASE_URL=https://api.anthropic.com/v1`、`OPENAI_API_KEY=<Anthropic 的 key>`、`UFG_LLM_MODEL=<Claude 模型名>` 即可使用；**尚未实测**。这个兼容层不支持 Anthropic API 的全部功能，规划用到的工具调用尤其可能有差异。
- 经过代理时设置 `https_proxy`；用 `sudo` 运行时加 `-E` 保留这些环境变量。
- **速度**：gpt-5 这类推理模型每次调用要先「思考」，常要十几秒到一分钟，规划又要来回好几轮（查配方、查探针、交方案）。ufg 在等待时显示已等的秒数，每轮结束后打印这一轮的耗时、token 和模型调用了哪些工具：

  ```
  No recipe fits; planning with gpt-5 (OpenAI API)...
    [1] gpt-5 14.2s, 2310+812 tokens → search_recipes(nginx 写文件), list_tracepoints(syscalls:*write*)
    [2] gpt-5 21.7s, 3022+1405 tokens → submit_plan(builtin offcpu)
    [3] waiting for gpt-5… 6s
  ```

  ufg 这边执行工具的时间都在 0.1 秒左右，慢在模型。想快一些，用 `--llm-effort low`（或 `minimal`）减少推理，回复更快、token 更少，代价是方案可能不如默认周到；也可以换一个非推理模型。

### 隐私

- 发出去之前，主机名换成 `<host>`，`/home/<用户>/`、`/Users/<用户>/` 换成 `$USER`；模型的输出（方案、解读）中再换回真实值。进程的命令行参数从不发送。
- `--show-prompt` 打印实际发送的每条消息；`ufg explain --dry-run` 只打印、不联网。
- 解读发送的是几 KB 的摘要（热点函数、最热的栈、数据质量提示），不是原始数据。
- 数据不能出内网时，用本地或自建的模型服务。

### 实测情况

| | 结果 |
|---|---|
| 规划（OpenAI） | 假的 OpenAI 服务上端到端走通「没有配方 → 模型三轮调用 → 校验 → 保存 → 采集」；真实 OpenAI 一次：3 次调用，约 8.4k token |
| 解读（gpt-5） | 3 次：数字与数据一致，区分数据与推测，建议的配方都存在；提示词补上 `record` 的参数后，建议的命令都是合法参数 |
| 本地模型 | 用模拟的兼容服务做过单元测试，尚未接真实的本地模型 |
| Claude（Anthropic 兼容接口） | 尚未实测 |

## 用大模型规划

配方库匹配不上时，`ufg plan --llm cloud` 把描述交给大模型，由它决定怎么采集。默认关闭（`--llm off`），只有显式打开才会调用模型。模型服务的配置见[连接哪个模型服务](#连接哪个模型服务)。

模型交出的方案是下面三种之一，它被要求选能回答问题的最简单的一种：

| 形式 | 例子 | 保存成 | 复现 |
|---|---|---|---|
| 内置火焰图 + 参数 | `offcpu --state D --min-block 1ms`、`oncpu -F 199` | `plan-<时间>.sh` | `sh plan-….sh -p 1234 -d 30s -o out.svg` |
| 配方 + 参数 | `--recipe block-io-latency --set min=5ms` | `plan-<时间>.sh` | 同上 |
| 自定义探针（ProbeSpec） | 挂哪些 kprobe / tracepoint / uprobe……、取什么值 | `plan-<时间>.yaml` | `ufg record -f plan-….yaml -p 1234 …` |

内置火焰图的参数只能是与类型相关的那些（`-F`、`--state`、`--min-block`、`--max-block`、`--fault`、`--period`、`--kernel-only` 等）；进程、时长、输出由你的命令行给出（`--pid`、描述之后的 `-d`、`-o`），不在方案里。

### 准备

```bash
# OpenAI
export OPENAI_API_KEY=sk-...
export UFG_LLM_MODEL=gpt-5           # 可选

# 或者本地 / 自建的模型服务（这里以 Ollama 为例）：数据不出内网，也不按 token 计费
ollama pull qwen3:8b && ollama serve
export OPENAI_BASE_URL=http://127.0.0.1:11434/v1
unset OPENAI_API_KEY                 # 本地服务不需要；设着的话会发给这个服务
```

### 只生成方案

```bash
ufg plan --llm cloud --pid 1234 "交易接口偶尔要等很久才返回"
```

流程：

1. 先按关键词匹配配方库；命中就用配方，不调用模型。
2. 没命中时交给模型。模型用只读工具查询本机的真实环境，不凭记忆猜符号：配方库、内核函数、tracepoint 列表与格式、BTF 中的函数签名、程序符号、USDT 探针、`--pid` 进程加载的库。
3. 模型提交方案（内置火焰图、配方或 ProbeSpec）。内置火焰图检查类型和参数；配方检查名字、参数和内核版本，展开后的探针再按本机环境检查；ProbeSpec 与手写的一样要通过校验和运行环境检查。不通过时把错误回传给模型重写，最多 3 次。
4. 通过后保存（见上表），并在终端打印理由、方案、警告、调用次数和 token 用量，然后问要不要现在采集（见[配方](#配方)一节；脚本、管道里不问）。

`--pid` 可以不写；写了，模型能看到这个进程加载了哪些库，`--run` 时也只采集这个进程。

### 规划后直接采集

```bash
sudo -E ufg plan --llm cloud --pid 1234 --run "进程频繁打开文件，是哪段代码在打开" -d 30s -o open.svg
```

- 挂载前会展示方案并询问 `[y/N]`；`--yes` 跳过询问。
- **plan 自己的参数写在描述前面**，描述之后的参数（`-d`、`-o`、`-F` 等）原样交给 `record`。描述之后出现 plan 的参数会报错。
- 用 `sudo -E` 保留环境变量，否则 root 下看不到 `OPENAI_API_KEY`、`UFG_LLM_MODEL` 等。

### 交互式规划（`-i`）

想先确认探针的类型和名字、再决定要不要用时，加 `-i`：

```bash
ufg plan --llm cloud -i --pid 1234 "打开文件很慢，想知道是哪段代码在打开、慢在哪"
```

- 描述命中配方时，配方就是第一版方案，直接显示，不调用模型（也不花 token）；按 `y` 就用它，输入修改意见时才交给模型，模型知道起点是哪个配方。没有配置模型服务时也能确认配方，只是不能提修改意见。
- 描述有歧义时（哪个进程、哪种操作、哪种延迟），模型会先问你，并给出选项；输入序号或直接回答。最多问两个问题，能用工具查到的不会问。
- 内置火焰图显示类型、说明和对应的命令；配方显示名字、说明、参数（没设的标出默认值）、展开后的探针和命令；自定义探针列成表，每个探针一行：名字、类型（kprobe / tracepoint / uprobe……）、入口、出口、配对键，下面是取值方式和过滤条件。都附上模型的理由：

  ```
    #  NAME     TYPE        ENTRY                              EXIT                              MATCH
    1  syscall  tracepoint  tracepoint:raw_syscalls:sys_enter  tracepoint:raw_syscalls:sys_exit  -
    value: latency, unit ns, stack user+kernel
  [y] 采用  [e] 编辑 YAML  [q] 放弃  或直接输入修改意见
  ```

- 直接输入修改意见，例如「只看 openat，不要所有系统调用」「第 2 个探针换成 uprobe libc:fsync」「只看大于 10ms 的」：意见接在同一段对话后面发给模型，它改好后重新提交、重新校验，再回到这个表。
- 修改意见也可以换形式，例如「用内置的 offcpu，只看 D 状态」「改用 fsync-latency 配方，只看大于 10ms 的」。
- `e` 用 `$VISUAL` / `$EDITOR`（默认 vi）打开 YAML（配方打开的是展开后的 spec，改完就成了自定义探针；内置火焰图没有 YAML，用修改意见调整参数），保存后在本地校验，不调用模型；不合格时保留原方案并显示错误。之后再提修改意见，模型会在你改过的版本上改。
- `y` 采用并保存（`plan-<时间>.yaml` 或 `.sh`），然后问要不要现在采集；带 `--run` 时直接开始采集（不再问 `[y/N]`）。`q` 放弃。中途按 Ctrl-C 会保存最后一份通过校验的方案。
- 每轮修改都把整段对话重新发给模型，token 随轮数增加；表头显示累计的调用次数和 token。
- `-i` 需要在终端里运行（标准输入是终端），只在模型规划时生效：描述命中配方时直接用配方，不调用模型。

### 复用方案

方案文件开头的注释记下了描述、来源模型和理由。之后直接运行，不再调用模型；也可以修改后提交到仓库：

```bash
sudo ufg record -f plan-20261207-150405.yaml -p 1234 -d 30s -o out.svg   # 自定义探针：正文就是 ProbeSpec
sudo sh plan-20261207-150405.sh -p 1234 -d 30s -o out.svg                # 内置火焰图 / 配方：一行 exec ufg record …，追加的参数交给 record
sudo UFG=/opt/bin/ufg sh plan-20261207-150405.sh -p 1234                  # ufg 不在 PATH 上时
```

### 参数

| 参数 | 作用 |
|---|---|
| `--llm off\|cloud` | `off`（默认）只用配方；`cloud` 没命中配方时调用模型（OpenAI，或 `OPENAI_BASE_URL` 指向的服务） |
| `--llm-model NAME` | 指定模型，默认 `$UFG_LLM_MODEL`；再没有时 OpenAI 用 `gpt-5`，自建服务用它唯一的模型 |
| `--llm-effort E` | 推理强度 `minimal` / `low` / `medium` / `high`，默认 `$UFG_LLM_EFFORT`，再没有时用服务的默认值；越低越快、越省 token |
| `--pid N` | 问题所在的进程 |
| `--run` | 规划后直接采集（不带时在终端上会问要不要现在采集） |
| `--yes` | 与 `--run` 一起用，不询问直接挂载 |
| `-i` | 交互式：模型可以先提问；方案列成表供确认，可以提修改意见或手工编辑，`y` 采用 |
| `--show-prompt` | 打印发给模型的每条消息（脱敏后），便于审查 |
| `-o FILE`（写在描述前） | 方案文件的保存位置，默认 `plan-<时间>.yaml` |

### 边界与隐私

- 模型只能输出 ProbeSpec，不能生成或加载 BPF 代码；能挂什么由 ufg 自己的校验决定。
- 脱敏见[隐私](#隐私)；用 `--show-prompt` 可以看到实际发送的全部内容。
- 每次规划通常调用模型几次，消耗几千到一万多 token（实测一次：3 次调用，约 8.4k token）。
- 模型调用 25 次仍未提交方案、或 3 次提交都不合格时，命令失败并说明原因，不会挂载任何探针。

## 让大模型解读火焰图

`ufg explain` 把一张火焰图交给大模型，让它说明时间 / 事件花在哪、可能的原因和下一步怎么查。模型服务的配置见[连接哪个模型服务](#连接哪个模型服务)（本地模型也可以）；不需要 root，也不需要 Linux：

```bash
sudo ufg record oncpu -p 1234 -d 30s -o cpu.folded
ufg explain --type oncpu --freq 99 cpu.folded
ufg explain --type offcpu -q "为什么请求会卡几百毫秒" off.folded   # 带着问题问
ufg explain cpu.svg                                              # 也可以直接给 ufg 生成的 SVG
ufg explain --dry-run --type oncpu cpu.folded                    # 只打印要发送的内容，不联网
```

- 输入可以是 folded，也可以是 ufg 生成的 SVG（按内容识别）。SVG 里每个方块都记着名字、起始位置、数值和深度，ufg 据此还原出调用树；类型、单位、采样频率也记在 SVG 里，所以不用再给 `--type`、`--freq`。渲染时太窄（不到 0.1 像素）的方块被裁掉了，它们的权重算在父帧上，对解读影响很小。较早版本生成的 SVG 也能读：类型和频率从标题、副标题认出，但分不出内核帧和 JIT 帧。差分火焰图的 SVG 不能读（宽度只是其中一份的形状，变化在颜色里），请解读两份 folded。

- 发给模型的是一段**摘要**，不是原始数据：按进程拆分的占比、叶子的类型（用户 / 内核 / JIT）、self 与 total 最高的各 20 个函数、最热的 12 条栈（占比不到 0.5% 的不列，太深的栈省略中间的帧），以及栈是否完整等数据质量提示。大小通常几 KB，一次调用；内置配方的名字也在里面，便于模型建议下一步用哪个配方。
- 脱敏见[隐私](#隐私)。`--dry-run` 或 `--show-prompt` 可以看到发送的全部内容。
- `--type` 告诉模型数值的含义（CPU 样本、阻塞时长、缺页次数……），`--freq` 让它能换算出 CPU 时间；自定义探针的图用 `--unit` 说明单位。`--lang` 指定回答的语言，默认中文。`--llm-effort` 与 `plan` 相同。
- 模型只看到摘要，回答里的判断要对照火焰图核实；它被要求区分「数据显示的」和「推测的」，并给出验证的办法。

## 自定义探针

内置的五种图之外，可以把任意事件关联到栈。临时排查用一行式：

```bash
sudo ufg record 'uprobe:libc:malloc' --value arg1 --unit bytes -p 1234 -o malloc.svg   # 谁在申请内存，按字节数
sudo ufg record kprobe:vfs_read --value latency --min 1ms -o read.svg                    # 哪条路径的 read 慢
sudo ufg record tracepoint:tcp:tcp_retransmit_skb -o retrans.svg                         # 谁在触发 TCP 重传
sudo ufg record tracepoint:syscalls:sys_enter_write --value field:count -p 1234 -o w.svg # 按写入字节数
sudo ufg record perf:sw:context-switches -p 1234 -o cs.svg                               # 谁在频繁切换上下文
```

| `--value` | 含义 | 探针 |
|---|---|---|
| `count`（默认） | 事件次数 | 全部 |
| `latency` | 入口到返回的耗时，栈在入口抓取；kprobe/uprobe 省略 `--exit` 时自动配对返回探针 | 入口 + 出口 |
| `argN` | 第 N 个参数（1–6） | kprobe / uprobe |
| `retval` | 返回值（负值不计入） | kretprobe / uretprobe |
| `field:NAME` | tracepoint 字段 | tracepoint |

支持的探针点：

| 写法 | 例子 | 位置 |
|---|---|---|
| `kprobe:FUNC` | `kprobe:vfs_fsync_range` | 内核函数入口 |
| `kretprobe:FUNC` | `kretprobe:vfs_write` | 内核函数返回 |
| `uprobe:PATH:SYM` | `uprobe:libc:malloc` | 用户态函数入口 |
| `uretprobe:PATH:SYM` | `uretprobe:pid:1234:handle_request` | 用户态函数返回 |
| `tracepoint:CAT:NAME` | `tracepoint:block:block_rq_issue` | 内核静态跟踪点，跨内核版本时最稳定 |
| `usdt:PATH:PROVIDER:NAME` | `usdt:/usr/sbin/mysqld:mysql:query__start` | 用户态静态探针（`<sys/sdt.h>`、DTrace 风格），只支持 count / latency |
| `perf:sw:EVENT` / `perf:hw:EVENT` | `perf:sw:page-faults`、`perf:hw:cache-misses` | perf 软件 / 硬件事件，只支持 count；按周期（`--every N`）或频率（`-F HZ`）采样 |

uprobe 和 usdt 的 PATH 可以是绝对路径、库名（如 `libc`，配合 `-p` 时在该进程的映射中找）或 `pid:N`（该进程的主程序）。latency 的入口和出口按线程配对：kprobe 入口可配 kretprobe / kprobe / tracepoint，uprobe 和 usdt 入口可配 uretprobe / uprobe / usdt，tracepoint 入口可配 tracepoint / kprobe / kretprobe；usdt 入口必须写 `--exit`（例如 `query__done`）。带信号量的 USDT 探针（程序只在被跟踪时才执行它）由内核在挂载期间自动打开。

入口和出口不在同一线程上时（如块设备请求：在进程里下发，在中断里完成），在 spec 里用 `match` 按值配对：一到两个 tracepoint 字段名或 `argN`，入口和出口各自读出，值相等的配成一对，例如 `match: [dev, sector]`。

perf 硬件事件（`perf:hw:*`）需要 CPU 的性能计数器，虚拟机和容器里通常没有。尚不支持：USDT 的参数（arg 模式）、按字段等值过滤（如只看 `op == FUTEX_WAIT`）。各组合的验证情况见 [DESIGN.md §9.2](DESIGN.md)。

多个探针、复用的配置写成 YAML，每个探针在图中有自己的根 `[probe:<名字>]`：

```yaml
apiVersion: ufg/v1
name: fsync-latency
probes:
  - name: fsync
    entry: kprobe:vfs_fsync_range
    exit:  kretprobe:vfs_fsync_range
    # match: [dev, sector]    # 可选：入口与出口按值配对，默认按线程
value: { mode: latency }      # count | latency | arg | retval | field
stack: user+kernel            # user | kernel | user+kernel
filter: { pid: 0, comm: "", min: 1ms }
sampling: { every: 1 }        # count 模式下每 N 次记录一次（perf 探针：采样周期；或 freq: 99 按频率）
```

```bash
sudo ufg record -f fsync.yaml -d 30s -o fsync.svg
```

采集前，ufg 会先检查探针点是否存在、能否挂载（拼错时给出相近的名字），再用 1 秒测出事件频率、估算开销，过高时建议 `--every N`（`--precheck 0` 跳过）。查找可用的探针点：

```bash
ufg probe ls kernel 'vfs_fsync*'            # kprobe:vfs_fsync, kprobe:vfs_fsync_range
ufg probe ls tracepoint 'block:*'
ufg probe ls perf                           # perf:sw:page-faults, perf:hw:cache-misses …
ufg probe ls user libc 'mallo*'             # uprobe:/lib/aarch64-linux-gnu/libc.so.6:malloc …
ufg probe ls usdt /usr/sbin/mysqld 'mysql:query*'   # usdt:/usr/sbin/mysqld:mysql:query__start …
ufg render --unit ns -o fsync.svg fsync.folded   # 重新渲染时用 --unit 指定单位
```

完整格式见 [DESIGN.md §9](DESIGN.md)。

## 怎么读图

- 每个方块是一个函数，宽度代表权重（时间或次数），自下而上是调用方向；顶端是叶子。
- 栈根部是进程名，多线程程序其上是线程名。
- 颜色区分帧的来源：用户态、内核（`_[k]`）、JIT（`_[j]`）；off-wake 图中唤醒者一侧（`_[w]`）用另一色系，与阻塞侧以灰色 `--` 分隔。
- on-cpu 图的悬停提示形如 `path_a_leaf (331 samples ≈ 3.34s CPU, 67.41%)`；CPU 时间由样本数 ÷ 采样频率估算，多核上可以超过墙钟时间。

各种图的样子和容易误解之处，见 [DESIGN.md §4.7](DESIGN.md)。

## 差分火焰图

比较两次采集（例如发布前后、调参前后），看哪些路径变多、哪些变少：

```bash
sudo ufg record oncpu -p 1234 -d 30s -o before.folded
# ……升级、改配置……
sudo ufg record oncpu -p 1234 -d 30s -o after.folded
ufg diff before.folded after.folded -o diff.svg              # 红色：after 中更多；蓝色：更少；白色：没变
ufg diff --shape before before.folded after.folded -o gone.svg  # 按 before 的形状画，看消失的路径
```

- 形状（帧宽）默认取 after，after 中新出现的路径可见；`--shape before` 取 before，消失的路径可见。
- 颜色按帧的总量（含子孙）之差，深浅以变化最大的帧为满格。悬停提示形如 `path_b_leaf (before 132 samples, after 221 samples, +67.4%)`，只在一边出现的帧标为 `new` / `gone`。
- 默认先把 before 按总量缩放到与 after 相同（`--normalize`），两次采集时长或负载不同时比较的是占比；要比较绝对值用 `--normalize=false`。
- 两份文件的单位必须相同（都是样本数、都是耗时……）；`--type` 指定类型后标题与单位随之设置。离线运行，不需要 Linux。

## 让栈更完整

eBPF 沿帧指针回溯用户栈，栈的质量取决于被观测的程序：

| 情况 | 做法 |
|---|---|
| C / C++ / Rust 程序栈很浅 | 加 `--unwind dwarf`（见下）；或用 `-fno-omit-frame-pointer` 重新编译（Ubuntu 24.04、Fedora 38 起发行版默认开启）。Go 默认保留帧指针 |
| 系统库显示为 `[libc.so.6]` | 安装调试符号包，例如 `apt install libc6-dbg`；ufg 按 build-id / `.gnu_debuglink` 自动查找 |
| Java | 启动参数加 `-XX:+PreserveFramePointer`；JDK 17+ 用 `jcmd <pid> Compiler.perfmap` 导出 `/tmp/perf-<pid>.map`，ufg 会读取 JIT 方法名 |
| Node.js | `--perf-basic-prof` |
| 提示 `Lost events` | 加大 `--stack-storage` |

### 帧指针回溯与 `.eh_frame` 展开

用户栈有两种回溯方式，用 `--unwind` 选择：

| | 帧指针（`--unwind fp`，默认） | `.eh_frame` 展开（`--unwind dwarf`） |
|---|---|---|
| 原理 | 每个函数开头把上一层的帧指针和返回地址压栈，形成一条链表，沿链表往上走 | 编译器为每段代码记下「此处的栈怎样还原」（如「调用前的栈顶 = 当前 SP+16，返回地址在其下 8 字节」），按规则逐层计算 |
| 前提 | 程序和它用到的库都要用 `-fno-omit-frame-pointer` 编译 | 几乎所有 ELF 都带 `.eh_frame`（C++ 异常处理需要），不必重新编译 |
| 断在哪里 | 链上任何一个没有帧指针的函数都会让回溯丢层或停止 | 没有规则的代码（JIT、手写汇编）按帧指针走一步 |
| 开销 | 内核自带，几乎为零 | 启动时解析目标进程的库、生成规则表（ufg 多约 25MB 内存，内核多约 20MB）；每帧多两次二分查找，单次 BPF 运行时间与帧指针相当 |
| 范围 | 全系统 | 只限 `-p` / `-t` 指定的进程；Linux 5.17+（`bpf_loop`） |

默认用帧指针：Go 程序、Ubuntu 24.04 / Fedora 38 起的系统库都保留了帧指针，这时 `.eh_frame` 展开得不到更完整的栈，只多了开销。没有帧指针的程序（发行版的旧库、`-O2` 默认编译的 C/C++）用 `--unwind dwarf`：

```bash
sudo ufg record oncpu -p 1234 --unwind dwarf -o cpu.svg
```

ufg 读取目标进程映射的每个 ELF 的 `.eh_frame`，生成规则表交给 BPF，在内核里逐帧展开；之后 `dlopen` 的库每秒补一次。目标进程之外的栈（如 offwake 中别的进程的唤醒者）仍按帧指针回溯。结束时打印展开停在哪里（`Unwind (dwarf): end=…`），`end` 是正常到达栈底，`read_ra` 等说明栈内容读不出来。

按帧指针采集时，若多数用户栈不完整，ufg 会在结束时提示改用 `--unwind dwarf`：

```
Hint: 100% of user stacks look incomplete (they stop before _start or a thread start, or skip main);
  the program or its libraries may be built without frame pointers. Try --unwind dwarf.
```

判断依据有两条：最外层不是 `_start`、线程入口或 Go 的 goroutine 入口（x86_64 上常见：回溯在半路断掉）；或经过 `__libc_start_main` 后下一层不是 `main`（arm64 上常见：叶子沿 x29 直接跳到 libc 保存的帧记录，最外层仍是 `_start`，中间的 `main` 等却不见了）。最外层无法符号化的栈（去掉符号的程序、JIT）不参与判断。

已知限制：
- 不加 `--unwind dwarf` 时，没有帧指针的程序用户栈只有一两层。
- 活不到 200ms 的短命进程可能无法符号化，显示为 `[unknown]`；长期运行的服务不受影响。
- 叶子函数没有帧记录时，靠返回地址补回其调用者（arm64 取 LR，amd64 取栈顶，且要求它前面紧挨一条 call 指令）；不满足条件时这一层会缺失。
- 较新的内核（实测 7.0）上，`syscalls:sys_enter_write` 这类带用户缓冲区的系统调用入口事件，BPF 只能看到一小部分；ufg 检查时会警告，改用 `sys_exit_*`、`raw_syscalls:sys_enter` 或 kprobe。
- `kprobe:` 依赖内核内部函数，可能因内联而不触发（例如 7.0 上 fsync 不再经过 `vfs_fsync_range` 的入口）；跨内核版本时优先用 tracepoint。

## 开发

```bash
make check      # gofmt + vet + 单元测试（任意平台）
make generate   # 重新编译 BPF 程序：需要支持 BPF 目标的 clang（macOS 用 Homebrew llvm）和 bpf/vmlinux.h
make vmlinux    # 在 Linux 上用 bpftool 生成 bpf/vmlinux.h
```

CI（`.github/workflows/check.yml`）在 Linux 与 macOS 上运行 `make check`，并在 Linux（x86_64）上以 root 运行 eBPF 集成测试和 C 演示程序的栈校验；设置 `UFG_REQUIRE_ROOT_TESTS=1` 时，这些测试在非 root 下判失败而不是跳过。

Linux 集成测试与栈正确性验证（需要 root）：

```bash
make test-linux-bin              # 交叉编译测试二进制到 bin/linux/
sudo ./collector.test -test.v    # 在 Linux 上运行；symbolize.test 需要同目录下的 testdata/

make build cdemo                 # 在 Linux 上：用本机 clang 编译 C 演示程序（USDT 演示需要 systemtap-sdt-dev）
sudo bin/cdemo/run.sh bin/ufg 5  # 采集全部演示并逐条核对栈（每项 5 秒）

make cdemo build-linux                                    # 在 macOS 上交叉编译 arm64 版（需要 Homebrew 的 llvm 与 lld，
make cdemo build-linux CDEMO_ARCH=amd64 GOARCH_LINUX=amd64  # 首次会下载 Ubuntu 22.04 sysroot），拷到 Linux 上运行
```

`test/cdemo/` 的每个演示程序都有固定的调用链和已知的比例（如 2:1），`verify.py` 检查每条栈是否完整、有序、归属正确，并与 perf 交叉核对。

### 在虚拟机上一键测试

在 macOS 上开发时，用 `make vm-test` 在 Linux 虚拟机上跑完上面全部步骤（按虚拟机的架构交叉编译 arm64 或 amd64）：交叉编译 → 推送 → Go 集成测试（root 与普通用户各一遍）→ C 演示程序栈校验，任一步失败即返回非零。

```bash
make vm-test                  # 每项演示采集 5 秒
make vm-test VM_SECONDS=3     # 更快
scripts/vm/vm.sh sudo 'uname -r'                      # 在虚拟机上以 root 执行任意命令
scripts/vm/vm.sh push bin/ufg-linux-arm64 ufg/        # 推送文件
```

连接信息放在仓库根目录的 `login.ex`（已在 `.gitignore` 中，**不要提交**；也可用 `UFG_VM_LOGIN` 指向别处），格式为：

```
set user "<用户名>"
set host "127.0.0.1"
set port "<SSH 端口>"
set ssh_password "<SSH 密码>"      # 可选，不设置时使用 SSH 密钥
set sudo_password "<sudo 密码>"    # 可选，不设置时要求免密 sudo
```

也可以用简单写法（`ssh USER@HOST [-p PORT]` 一行，加 `pass: <密码>` 一行；sudo 先试免密，不行时用同一个密码），例如在另一台 x86 机器上测试：`UFG_VM_LOGIN=x86.txt make vm-test`（`x86.txt` 同样不入库）。每个登录文件的连接状态分开存放。

密码只在运行时读取：SSH 密码由 expect 应答提示符，sudo 密码经标准输入交给 `sudo -S`，都不出现在命令行参数中。首次连接时记录主机密钥（`bin/.vm/known_hosts`），之后密钥变化会拒绝连接。需要本机安装 `expect` 和 `rsync`；虚拟机需要 `python3`，on-cpu 与 pagefault 的对照还需要 `perf`（没有时跳过）。

## 目录

```
cmd/ufg/              命令行
bpf/                  BPF 程序（CO-RE），生成物位于 internal/collector/*_bpfel.*
internal/collector/   加载 BPF、读取 map、组装栈；probe 采集器与预探测
internal/spec/        ProbeSpec：解析、校验、运行环境检查、探针列表
internal/recipe/      配方库（recipes/*.yaml）、参数代入、按描述匹配配方
internal/symbolize/   内核 / ELF / 调试文件 / JIT 符号化，demangle
internal/profile/     统一数据模型与 folded 读写
internal/render/      SVG 渲染与配色、差分火焰图
internal/planner/     大模型规划器：OpenAI 兼容的客户端、查询工具、脱敏
internal/explain/     大模型解读火焰图：摘要与提示词
test/cdemo/           C 演示程序与栈正确性校验
DESIGN.md             设计文档：架构、数据模型、验证结果、路线图
```

## 状态

M1–M7 已完成：五种火焰图、用户态符号化（含调试文件、JIT、demangle）、栈正确性验证、自定义探针（ProbeSpec、USDT、perf 事件、按值配对）、配方库与按描述匹配配方，以及可选的大模型规划器（OpenAI）。之后加入了 `.eh_frame` 展开（`--unwind dwarf`）、栈很浅时的提示、差分火焰图（`ufg diff`）、pprof 导出、本地模型（`OPENAI_BASE_URL`）和大模型解读火焰图（`ufg explain`）。arm64 与 x86_64 都已验证。其余计划见 [DESIGN.md §11](DESIGN.md)。
