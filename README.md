# ufg — a universal flame graph generator

`ufg` records call stacks with eBPF and draws five kinds of flame graphs from one command:

| Type | Question it answers | Value |
|---|---|---|
| `oncpu` | Where does the CPU time go | samples (with estimated CPU time) |
| `offcpu` | What are threads waiting for (I/O, locks, sleep, ...) | blocked time |
| `wakeup` | Who woke them, from which code path | the wakee's blocked time |
| `offwake` | What they wait for + who ends the wait (both stacks joined) | blocked time |
| `pagefault` | Which code paths touch new memory / make memory grow | page faults |

Common troubleshooting scenarios (TCP retransmits, slow fsync, block device latency, lock waits, ...) have ready-made [recipes](#recipes), used by name or found from a one-line description. Beyond that, any kprobe, uprobe, tracepoint, USDT probe or perf event can be tied to stacks, with counts, latency, arguments, return values or tracepoint fields as the value; see [Custom probes](#custom-probes).

The output is an interactive SVG (click to zoom, `Ctrl-F` to search), or folded text compatible with `flamegraph.pl`, BCC and perf.

![On-CPU flame graph](docs/images/oncpu.svg)

![Off-wake flame graph: the bottom half is the stack blocked in pthread_mutex_lock; above the -- is the inverted waker stack (pthread_mutex_unlock → futex_wake)](docs/images/offwake.svg)

These come from the demos in `test/cdemo/`: the bottom half of the off-wake graph (blue) is `mx-waiter` blocked in `pthread_mutex_lock → futex_wait`, and above the gray `--` (cyan) is the inverted waker stack: `mx-holder` woke it in `holder_unlock_a → __pthread_mutex_unlock_usercnt → futex_wake`.

## Contents

- [Requirements](#requirements)
- [Building](#building)
- [Quick start](#quick-start)
  - [pprof export](#pprof-export)
- [Common flags](#common-flags)
- [Recipes](#recipes)
  - [The recipes](#the-recipes)
  - [Showing: `ufg recipes show NAME [--set NAME=VALUE,...]`](#showing-ufg-recipes-show-name---set-namevalue)
  - [Running: `ufg record --recipe NAME`](#running-ufg-record---recipe-name)
  - [Building on a recipe](#building-on-a-recipe)
  - [Searching: `ufg recipes search WORDS...`](#searching-ufg-recipes-search-words)
  - [Picking a recipe from a description: `ufg plan`](#picking-a-recipe-from-a-description-ufg-plan)
  - [Adding a recipe (developers)](#adding-a-recipe-developers)
- [Model features at a glance](#model-features-at-a-glance)
  - [Which model service](#which-model-service)
  - [Privacy](#privacy)
  - [Tested so far](#tested-so-far)
- [Planning with a model](#planning-with-a-model)
  - [Setup](#setup)
  - [Planning only](#planning-only)
  - [Planning and recording](#planning-and-recording)
  - [Reviewing and changing the plan](#reviewing-and-changing-the-plan)
  - [Reusing plans](#reusing-plans)
  - [Flags](#flags)
  - [Boundaries and privacy](#boundaries-and-privacy)
- [Explaining a flame graph with a model](#explaining-a-flame-graph-with-a-model)
- [Custom probes](#custom-probes)
- [Reading the graphs](#reading-the-graphs)
- [Differential flame graphs](#differential-flame-graphs)
- [More complete stacks](#more-complete-stacks)
  - [Frame pointers and `.eh_frame` unwinding](#frame-pointers-and-eh_frame-unwinding)
  - [Symbols and debug files](#symbols-and-debug-files)
- [Development](#development)
  - [One-step testing on a VM](#one-step-testing-on-a-vm)
- [Layout](#layout)
- [Status](#status)

## Requirements

| | |
|---|---|
| Kernel | Linux 5.5+ with BTF (`/sys/kernel/btf/vmlinux` exists); 5.8+ recommended. 5.15+ also restores the callers of leaf functions without frame records |
| Privileges | root, or `CAP_BPF` + `CAP_PERFMON` (5.8+) |
| Architectures | arm64 (Ubuntu 22.04, kernel 6.8) and amd64 (Ubuntu 24.04, kernel 7.0) are both fully verified |
| Build | Go 1.27+. The BPF programs are precompiled and committed, so normal builds need no clang |

`ufg render` needs no eBPF and renders folded files on any platform, macOS included.

## Building

```bash
go build -o ufg ./cmd/ufg            # this machine
make build-linux                      # cross-compile for Linux arm64: bin/ufg-linux-arm64
make build-linux GOARCH_LINUX=amd64   # Linux amd64
```

## Quick start

```bash
sudo ufg record oncpu -p $(pgrep -o nginx) -d 30s -o cpu.svg   # CPU hot spots of a process
sudo ufg record offcpu --state D -d 10s -o io.svg              # uninterruptible waits system-wide (mostly disk I/O)
sudo ufg record offwake -p 1234 --min-block 1ms -o lock.svg    # locks / condition variables: what they wait for, who wakes them
sudo ufg record wakeup -p 1234 -o wakeup.svg                   # wakers only
sudo ufg record pagefault -p 1234 --fault major -o pf.svg      # page faults that read from disk
```

The extension of `-o` picks the format (`.svg` / `.folded` / `.pb.gz` or `.pprof`), or use `--format`; `-d 0` records until Ctrl-C.

Rendering existing folded files (including ones from BCC and perf):

```bash
ufg render --type offwake -o ow.svg offwaketime.folded
ufg render --type oncpu --freq 99 -o cpu.svg cpu.folded   # --freq: also show estimated CPU time
ufg list                                                  # list the builtin types
```

### pprof export

When `-o` ends in `.pb.gz` or `.pprof`, the output is pprof (for both `record` and `render`), which `go tool pprof`, Pyroscope, Grafana and others can open:

```bash
sudo ufg record oncpu -p 1234 -d 30s -o cpu.pb.gz
go tool pprof -top -sample_index=cpu cpu.pb.gz       # sorted by estimated CPU time
go tool pprof -http=:8080 cpu.pb.gz                  # flame graph, call graph, source... in a browser
ufg render --type oncpu --freq 99 -o cpu.pb.gz cpu.folded   # existing folded files convert too
```

- Frame names are the same as in folded output (kernel frames end in `_[k]`, the waker side in `_[w]`). The process / thread names at the root are frames too, so pprof can filter by process (`-focus`).
- Sample types: on-CPU is `samples/count`, plus `cpu/nanoseconds` when the sampling frequency is known; time-based graphs (offcpu, offwake, ...) are `<type>/nanoseconds`; others use their own unit, such as `pagefault/faults`.
- Symbols are already resolved, so pprof's "Main binary filename not available" is expected.

## Common flags

| Flag | Meaning |
|---|---|
| `-p PID` / `-t TID` | only this process / thread (default: the whole system). `-p PID,PID,...` takes several processes, e.g. a parent and the children it forked (`-p $(pgrep -d, -f myapp)`); custom probes, recipes and `--unwind dwarf` take one |
| `-d 10s` | recording time |
| `-F 99` | sampling frequency of oncpu and perf probes |
| `--state R,S,D` | which blocked states offcpu / wakeup / offwake count: R preempted, S interruptible sleep, D uninterruptible sleep |
| `--min-block 1us` / `--max-block` | ignore blocks that are too short / too long |
| `--fault all\|major\|minor`, `--period N` | pagefault: fault kind and sampling interval |
| `--comm both\|process\|thread` | names at the root of stacks: by default the process name, then the thread name (only one when they are equal) |
| `--demangle short\|full\|none` | C++ / Rust symbols: parameter lists dropped by default |
| `--user-only` / `--kernel-only` | only user / kernel stacks |
| `--debug-dir DIR` | root of debug files (default `/usr/lib/debug`) |
| `--stack-storage N` | stack table size; raise it when lost events are reported |
| `--inverted`, `--width`, `--title`, `--palette` | rendering (`--inverted` draws an icicle graph with the root on top) |

See `ufg record -h` / `ufg render -h` for the full list.

## Recipes

Recipes are ready-made recordings for common troubleshooting scenarios: a set of probes (or a builtin flame graph) plus a few tunable params, used by name without writing probes yourself. They are built into the binary; `ufg recipes` only browses them, needs no root and records nothing.

```bash
ufg recipes                                     # list all recipes
ufg recipes search slow fsync                   # search by keyword
ufg recipes show fsync-latency                  # description, params, expanded spec
ufg recipes show fsync-latency --set min=10ms   # the spec with params filled in
ufg recipes -h                                  # usage
sudo ufg record --recipe fsync-latency --set min=10ms -p 1234 -d 30s -o fsync.svg
```

### The recipes

| Recipe | Question it answers | Value | Params (default) |
|---|---|---|---|
| `cpu` | Where the CPU time goes: the builtin `oncpu` graph | samples | none; the builtin's flags: `-F` frequency (99), `--include-idle` |
| `cache-misses` | Cache misses (needs hardware counters, usually missing in VMs) | count | `period`: sample once every N misses (10000) |
| `context-switches` | Who switches context a lot | count | `every`: record once every N switches (1) |
| `offcpu` / `wakeup` / `offwake` | The builtin graphs of the same name: where threads block, who wakes them, both joined | time | none; the builtin's flags (below) |
| `futex-wait` | How long threads wait on locks (futex), by the waiter's stack (5.16+) | time | `min`: count only waits at least this long (0) |
| `syscall-latency` | Syscall time | time | `min` (0) |
| `fsync-latency` | Which paths have slow fsync / fdatasync | time | `min` (0) |
| `block-io-latency` | Block device I/O latency from issue to completion (by the stack at issue) | time | `min` (0) |
| `malloc-bytes` | Who allocates memory | bytes | `lib`: the library providing malloc, name or path (libc) |
| `mmap-growth` | Who maps new memory (virtual memory growth) | bytes | none |
| `page-faults` | Page faults (real memory growth): the builtin `pagefault` graph | count | none; the builtin's flags: `--fault major\|minor`, `--period N` |
| `direct-reclaim` | Stalls from memory reclaim: direct reclaim of the whole machine, and cgroups hitting their memory limit (common in containers) | time | none |
| `tcp-retransmit` | Who triggers TCP retransmits (4.16+) | count | none |

`ufg recipes` lists the first two columns and the param names; its output is authoritative (newer versions may add recipes).

### Showing: `ufg recipes show NAME [--set NAME=VALUE,...]`

It prints, in order:

1. the name and a one-line summary;
2. the description: where the probes attach, why, and the limits (fsync-latency does not count msync, for example);
3. the params: name, type (`duration` / `int` / `string`), default and meaning;
4. the expanded ProbeSpec. With `--set` it is the result with params filled in, handy for checking params before recording.

Recipes that are builtin graphs (`cpu`, `page-faults`, `offcpu`, `wakeup`, `offwake`) have no spec; `show` prints the matching command `ufg record offcpu [flags]`, and `--set` on them is an error (as with `record`).

### Running: `ufg record --recipe NAME`

```bash
sudo ufg record --recipe futex-wait --set min=100us -p 1234 -d 30s -o lock.svg
sudo ufg record --recipe malloc-bytes --set lib=libjemalloc -p 1234 -o malloc.svg
sudo ufg record --recipe syscall-latency --set min=1ms -d 10s -o sys.folded   # no -p: the whole machine
```

- **Common flags** work as for the other graphs: `-p` / `-t` for a process or thread, `-d` time, `-o` output (`.svg` / `.folded` / `.pb.gz`), `--kernel-only` / `--user-only` and so on; see [Common flags](#common-flags). Processes, threads and stack kinds are not recipe params.
- **Recipe params** go in `--set`: several as `--set a=1,b=2`, or repeat `--set`. Values are checked by type: `duration` as `5ms`, `100us`, `1s`; `int` an integer; `string` is used as is.
- **Builtin graph recipes** (`--recipe cpu` is `ufg record oncpu`, `--recipe offcpu` is `ufg record offcpu`) take no `--set`; use the builtin's flags directly: `--recipe cpu -F 199`, `--recipe page-faults --fault major`, `--recipe offcpu --state D --min-block 1ms` and so on.
- **Checks before running**: a recipe's minimum kernel version (futex-wait needs 5.16) fails right away when not met; the expanded probes are checked against this machine (do the functions and tracepoints exist), with the reason when they fail, so nothing is half-attached; then a short precheck measures event rates and overhead and suggests what to do when it is too high (`--precheck 0` skips it).

Common errors:

```
ufg: no recipe "nope" (see 'ufg recipes')                        # misspelled name
ufg: recipe fsync-latency has no param "mn" (params: min)        # misspelled param
ufg: param min: "abc" is not a duration (e.g. 5ms)               # wrong value type
```

### Building on a recipe

For what a recipe does not cover (one more probe, another filter), save the spec `show` prints and edit it:

```bash
ufg recipes show fsync-latency --set min=10ms | sed -n '/^---$/,$p' > my-fsync.yaml
vi my-fsync.yaml                                         # fields: see "Custom probes"
sudo ufg record -f my-fsync.yaml -p 1234 -d 30s -o fsync.svg
```

### Searching: `ufg recipes search WORDS...`

Every recipe is scored by keyword, and all recipes that match any keyword are listed best first, with the matched keywords in brackets at the end of the line. The scoring is the same as when `ufg plan` picks a recipe:

- A recipe's keywords are its `keywords` plus the parts of its name split at `-` (`tcp-retransmit` → `tcp`, `retransmit`).
- English keywords match whole words, 2 points each; multi-word keywords (`page fault`) must appear in sequence; keywords of 4+ letters allow up to 4 extra letters at the end (`retransmits` and `faults` both match).
- Chinese keywords match as substrings and score their length in characters: longer is more specific (锁竞争 "lock contention" scores 3, 锁 "lock" 1).
- Generic words such as "slow", "wait", 慢, 卡顿, 延迟, 高 and 等待 score half.
- Search has no threshold: a single word (`lock`) or a generic one (`slow`) still lists recipes, sorted by score, and generic words list many. `ufg plan` instead needs at least 2 points and a clear lead to pick a recipe for you; see the next section.
- Negated clauses take no part: `search cpu is not high` does not find the cpu recipe.

### Picking a recipe from a description: `ufg plan`

When you do not know which to use, write one sentence (keyword matching, no model needed):

```bash
sudo ufg plan "who triggers TCP retransmits"                    # shows the plan to accept or change, then asks whether to record
sudo ufg plan --run "slow fsync in the database" -p 1234 -d 30s -o fsync.svg   # records without asking; flags after the description go to record
ufg plan --llm cloud                                            # no description (or "" / -): type it at the prompt
cat issue.txt | ufg plan --llm cloud --pid 1234 -               # read stdin: hand it the text of a ticket or alert
```

Without `--run`, after showing the plan it asks whether to record now, and says which process, for how long, and where the output goes (no `-p` means the whole machine, 10 seconds by default):

```
Record now: ufg record --recipe page-faults -d 2s -o /tmp/pf.folded
  (the whole system, 2s, output /tmp/pf.folded)
[y/N]
```

Answer `y` to start recording; any other answer records nothing and prints the command to run later. This is the same for builtin graphs, recipes and custom probes from the model. When stdin is not a terminal (scripts, pipes) it does not ask and only prints the command to stdout; when not root it says to run it with sudo.

With no description, an empty one (`""`) or `-`, it prompts for a line on a terminal; when stdin is not a terminal it reads all of it (up to 8 KiB: symptoms, not whole logs). If what it reads is still empty it fails, and never sends an empty description to a model.

When a description fits several recipes (such as "memory keeps growing"), `ufg plan` lists the candidates for you to choose; when nothing matches it says so. It never picks a recipe from generic words alone ("stall", "slow", "latency"). Negations take no part: "CPU is not high, suspect it waits on disk" does not pick the cpu recipe, and `ufg plan` says which clause it ignored. Descriptions may be in English or Chinese.

Descriptions no recipe covers can go to a model; see [Planning with a model](#planning-with-a-model).

### Adding a recipe (developers)

Recipes are YAML files in `internal/recipe/recipes/`, built into the binary, so adding one needs a rebuild:

```yaml
apiVersion: ufg/v1
kind: Recipe
name: fsync-latency
summary: which code paths have slow fsyncs   # the line in the ufg recipes list
description: |                          # printed by show: how it attaches, why, the limits
  ...
keywords: [fsync, flush, 刷盘, ...]      # for search and ufg plan; the more specific the better
requires: {kernel: "5.5"}                # optional: minimum kernel version; or {note: ...} as a remark only
params:
  min: {type: duration, default: "0", help: "count only calls at least this long, e.g. 1ms"}
spec: |                                  # ProbeSpec template; {{ .min }} is filled in before parsing
  probes:
    - name: fsync
      entry: tracepoint:syscalls:sys_enter_fsync
      exit:  tracepoint:syscalls:sys_exit_fsync
  value: {mode: latency}
  filter: {min: {{ .min }}}
  stack: user+kernel
```

Recipes that are builtin graphs have no `spec` or `params`, only `builtin: offcpu` (a `description` can say which of the builtin's flags to use). When a recipe records the same thing as a builtin graph, point at the builtin instead of writing an equivalent spec. After adding one, add a few "description → expected recipe" cases to `internal/recipe/plan_test.go` to make sure its keywords do not steal other recipes' descriptions.

## Model features at a glance

Two ufg features use a large language model, both optional: without their flags nothing goes over the network, and everything else works fully offline.

| Feature | Command | What it does | What the model can do | Usage per run |
|---|---|---|---|---|
| Planning a recording | `ufg plan --llm cloud "description"` | When no recipe matches, turns a problem description into a recording plan, which can be recorded after you confirm | look up this machine with read-only tools and submit a plan; plans must pass the checks; it cannot write or load BPF code | a few calls, a few thousand to over ten thousand tokens |
| Explaining a flame graph | `ufg explain FILE` | Reads a folded file or an SVG made by ufg and explains where the time / events go, likely causes, and what to check next | write text only; it attaches nothing | one call, about 3-4k tokens |

See [Planning with a model](#planning-with-a-model) and [Explaining a flame graph with a model](#explaining-a-flame-graph-with-a-model).

### Which model service

Both features share one client using OpenAI's Chat Completions API. Local or self-hosted model servers (Ollama, vLLM, llama.cpp's `llama-server`, LM Studio, ...) offer the same API, so pointing `OPENAI_BASE_URL` at them uses a local model, as with the official OpenAI SDKs:

| Variable | OpenAI (default) | Local / self-hosted |
|---|---|---|
| `OPENAI_BASE_URL` | unset, i.e. `https://api.openai.com/v1` | the server address up to `/v1`, e.g. `http://127.0.0.1:11434/v1` (Ollama), `http://gpu-box:8000/v1` (vLLM) |
| `OPENAI_API_KEY` | required | not needed if the server does not check (it is sent to the server as is) |
| `UFG_LLM_MODEL` or `--llm-model` | optional, `gpt-5` by default | optional; when unset ufg asks the server for its models and uses the only one, or fails listing them when there are several |
| `UFG_LLM_EFFORT` or `--llm-effort` | optional: `minimal` / `low` / `medium` / `high`, sent as `reasoning_effort`; the server's default when unset (medium for gpt-5) | usually unset (then the field is not sent; some servers reject it) |

- Planning relies on tool calling (function calling), so pick a local model that supports it, such as Qwen3 or Llama 3.1+; smaller models more often submit plans that fail the checks (they are rejected and retried, up to 3 times). Explaining is a single text exchange and asks less of the model.
- Claude: Anthropic also offers an OpenAI-compatible endpoint, so `OPENAI_BASE_URL=https://api.anthropic.com/v1`, `OPENAI_API_KEY=<an Anthropic key>` and `UFG_LLM_MODEL=<a Claude model>` should work in principle; **not tested yet**. The compatibility layer does not support every Anthropic API feature, and the tool calling planning uses may differ.
- Behind a proxy, set `https_proxy`; with `sudo`, add `-E` to keep these variables.
- **Speed**: reasoning models such as gpt-5 "think" before every call, often for ten seconds to a minute, and planning takes several rounds (look up recipes, look up probes, submit). While waiting ufg shows the seconds elapsed, and after each round it prints the round's time, tokens, and which tools the model called:

  ```
  No recipe fits; planning with gpt-5 (OpenAI API)...
    [1] gpt-5 14.2s, 2310+812 tokens → search_recipes(nginx writes files), list_tracepoints(syscalls:*write*)
    [2] gpt-5 21.7s, 3022+1405 tokens → submit_plan(builtin offcpu)
    [3] waiting for gpt-5… 6s
  ```

  ufg's own tools take about 0.1s each; the model is the slow part. For more speed use `--llm-effort low` (or `minimal`) to reduce reasoning: faster replies and fewer tokens, possibly at the cost of a less careful plan. A non-reasoning model is another option.

### Privacy

- Before anything is sent, the host name becomes `<host>` and `/home/<user>/` and `/Users/<user>/` become `$USER`; the real values are restored in the model's output (plans, explanations). Process command lines are never sent.
- `--show-prompt` prints every message actually sent; `ufg explain --dry-run` only prints and does not connect.
- Explaining sends a summary of a few KB (hot functions, hottest stacks, data quality notes), not the raw data.
- When data must not leave your network, use a local or self-hosted model server.

### Tested so far

| | Result |
|---|---|
| Planning (OpenAI) | End to end on a fake OpenAI server: "no recipe → three model calls → checks → save → record"; once against real OpenAI: 3 calls, about 8.4k tokens |
| Explaining (gpt-5) | 3 runs: numbers matched the data, data was kept apart from guesses, every suggested recipe existed; after adding `record`'s flags to the prompt, every suggested command used valid flags |
| Local models | Unit tests against a simulated compatible server; no real local model yet |
| Claude (Anthropic compatibility endpoint) | Not tested yet |

## Planning with a model

When no recipe matches, `ufg plan --llm cloud` hands the description to a model, which decides how to record. It is off by default (`--llm off`) and only calls a model when turned on explicitly. For the model service, see [Which model service](#which-model-service).

The model's plan is one of three kinds, and it is asked to choose the simplest that answers the question:

| Kind | Example | Saved as | Rerun |
|---|---|---|---|
| A builtin flame graph + flags | `offcpu --state D --min-block 1ms`, `oncpu -F 199` | `plan-<time>.sh` | `sh plan-….sh -p 1234 -d 30s -o out.svg` |
| A recipe + params | `--recipe block-io-latency --set min=5ms` | `plan-<time>.sh` | as above |
| Custom probes (ProbeSpec) | which kprobes / tracepoints / uprobes... and what value | `plan-<time>.yaml` | `ufg record -f plan-….yaml -p 1234 …` |

A builtin graph's flags can only be the type-specific ones (`-F`, `--state`, `--min-block`, `--max-block`, `--fault`, `--period`, `--kernel-only` and so on); the duration and output come from your command line (`-d`, `-o` after the description), not the plan. The process comes from `--pid`. Without it, a pid named in the description ("oncpu for pid 1", `pid=1234`) is taken as `--pid`, for a recipe matched by keyword as well as for the model; ufg stops if that process does not exist or the description names two different pids. In a review, a pid named in a change request ("now only pid 1") reaches the command too: the model sets it, and the command gets `-p`. Once the target is fixed by `--pid` or the description, the model can't pick another process.

### Setup

```bash
# OpenAI
export OPENAI_API_KEY=sk-...
export UFG_LLM_MODEL=gpt-5           # optional

# or a local / self-hosted model server (Ollama here): data stays on your network, no per-token billing
ollama pull qwen3:8b && ollama serve
export OPENAI_BASE_URL=http://127.0.0.1:11434/v1
unset OPENAI_API_KEY                 # not needed locally; if set, it is sent to that server
```

### Planning only

```bash
ufg plan --llm cloud --pid 1234 "the order API sometimes takes a long time to return"
```

How it works:

1. Keyword matching against the recipes comes first; a match uses the recipe without calling the model.
2. Otherwise the model takes over. It looks up the real environment of this machine with read-only tools instead of guessing symbols from memory: the recipes, kernel functions, tracepoint lists and formats, function signatures from BTF, program symbols, USDT probes, and the libraries the `--pid` process loaded.
3. The model submits a plan (a builtin graph, a recipe or a ProbeSpec). Builtin graphs get their type and flags checked; recipes their name, params and kernel version, with the expanded probes checked against this machine; a ProbeSpec goes through the same validation and environment checks as a hand-written one. Failures go back to the model to rewrite, up to 3 times.
4. Once it passes it is saved (see the table above), and the rationale, plan, warnings, calls and tokens are printed; then it asks whether to record now (see [Recipes](#recipes); not in scripts or pipes).

`--pid` is optional; with it the model sees which libraries the process loaded, and `--run` records only that process. Without it, naming a pid in the description or a change request has the same effect for that plan.

### Planning and recording

```bash
sudo -E ufg plan --llm cloud --pid 1234 --run "the process keeps opening files; which code opens them" -d 30s -o open.svg
```

- The plan is shown with a `[y/N]` prompt before anything is attached; `--yes` skips the prompt.
- **plan's own flags go before the description**; flags after it (`-d`, `-o`, `-F`, ...) go to `record` as is. plan's flags after the description are an error.
- Use `sudo -E` to keep the environment, or root will not see `OPENAI_API_KEY`, `UFG_LLM_MODEL` and the rest.

### Reviewing and changing the plan

At a terminal, `ufg plan` shows the plan first, whether a recipe matched or the model made it, and records nothing until you accept it. Until then you can ask for changes over several rounds:

```bash
ufg plan --llm cloud --pid 1234 "opening files is slow; which code opens them and what is slow"
```

- When the description matches a recipe, that recipe is the first plan, shown without calling the model (and without tokens); `y` takes it, and only typing changes hands it to the model, which knows which recipe it started from. Without a model service you can still confirm the recipe, but not ask for changes.
- When the description is ambiguous (which process, which operation, which latency), the model asks first, with options; type a number or answer directly. It asks at most two questions, and nothing its tools can look up.
- A builtin graph shows its type, description and command; a recipe its name, description, params (defaults marked), expanded probes and command; custom probes are a table with one probe per row: name, type (kprobe / tracepoint / uprobe...), entry, exit and match keys, followed by the value and filters. The model's rationale comes with each:

  ```
    #  NAME     TYPE        ENTRY                              EXIT                              MATCH
    1  syscall  tracepoint  tracepoint:raw_syscalls:sys_enter  tracepoint:raw_syscalls:sys_exit  -
    value: latency, unit ns, stack user+kernel
  [y] accept  [e] edit the YAML  [q] quit  or type the changes you want
  ```

- Type changes directly, such as "only openat, not every syscall", "make probe 2 a uprobe on libc:fsync" or "only those over 10ms": they go to the model in the same conversation, and it resubmits, the plan is checked again, and you are back at the table.
- Changes can switch kinds too, such as "use the builtin offcpu, state D only" or "use the fsync-latency recipe, only over 10ms".
- `e` opens the YAML in `$VISUAL` / `$EDITOR` (vi by default). For a recipe it opens the expanded spec, which becomes custom probes once edited; a builtin graph has no YAML, so adjust its flags by typing changes. The saved file is checked locally without the model; if it fails, the previous plan stays and the errors are shown. Changes you type afterwards build on your edited version.
- `y` accepts and saves (`plan-<time>.yaml` or `.sh`), then asks whether to record now; with `--run` it starts recording (without another `[y/N]`). Accepting does not end the session: afterwards you can change the plan further or describe another problem, and accept again; each accepted plan is saved to its own file (with `-o p.yaml`: `p.yaml`, `p-2.yaml`, ...), whose header records everything asked so far. The record question shows the graph's file name (`-o offwake.svg`), and a later recording to the same name in the session gets a numbered one (`offwake-2.svg`) instead of overwriting it. `q` quits. Ctrl-C saves the last plan that passed the checks.
- Every round of changes sends the whole conversation again, so tokens grow with rounds; the header shows the calls and tokens so far.
- Without `--llm cloud` a matched recipe can still be accepted, edited (`e`) or dropped; typed text is matched against the recipes again (so you can go on to another recipe), while changes in words need the model.
- Off a terminal (scripts, pipes) there is no review: the command is printed, or recorded with `--run`. `-i=false` skips the review at a terminal too; `-i` on a non-terminal is an error.

### Reusing plans

The comments at the top of a plan file record the description, the model and the rationale. Run it later without the model, or edit it and commit it to a repository:

```bash
sudo ufg record -f plan-20261207-150405.yaml -p 1234 -d 30s -o out.svg   # custom probes: the body is the ProbeSpec
sudo sh plan-20261207-150405.sh -p 1234 -d 30s -o out.svg                # builtin graph / recipe: one exec ufg record … line; extra flags go to record
sudo UFG=/opt/bin/ufg sh plan-20261207-150405.sh -p 1234                  # when ufg is not on PATH
```

### Flags

| Flag | Effect |
|---|---|
| `--llm off\|cloud` | `off` (default) uses recipes only; `cloud` calls the model when no recipe matches (OpenAI, or the server at `OPENAI_BASE_URL`) |
| `--llm-model NAME` | the model; `$UFG_LLM_MODEL` by default, else `gpt-5` on OpenAI, or the only model of a self-hosted server |
| `--llm-effort E` | reasoning effort `minimal` / `low` / `medium` / `high`; `$UFG_LLM_EFFORT` by default, else the server's default; lower is faster and uses fewer tokens |
| `--pid N` | the process with the problem |
| `--run` | record right after planning (without it, a terminal asks whether to record now) |
| `--yes` | with `--run`, attach without asking |
| `-i=false` | skip the review at a terminal (the review is on by default there: the model may ask first; the plan is shown to accept, change by typing, or edit by hand) |
| `--show-prompt` | print every message sent to the model (redacted), for review |
| `-o FILE` (before the description) | where to save the plan file, `plan-<time>.yaml` by default |

### Boundaries and privacy

- The model can only submit plans; it cannot write or load BPF code, and ufg's own checks decide what can be attached.
- For redaction see [Privacy](#privacy); `--show-prompt` shows everything actually sent.
- One planning run usually takes a few model calls and a few thousand to over ten thousand tokens (one measured run: 3 calls, about 8.4k tokens).
- When the model has not submitted a plan after 25 calls, or 3 submissions fail the checks, the command fails with the reason and attaches nothing.

## Explaining a flame graph with a model

`ufg explain` hands a flame graph to a model to explain where the time / events go, the likely causes, and what to check next. For the model service see [Which model service](#which-model-service) (local models work too); it needs neither root nor Linux:

```bash
sudo ufg record oncpu -p 1234 -d 30s -o cpu.folded
ufg explain --type oncpu --freq 99 cpu.folded
ufg explain --type offcpu -q "why do requests stall for hundreds of ms" off.folded   # with a question
ufg explain cpu.svg                                              # or an SVG made by ufg
ufg explain --dry-run --type oncpu cpu.folded                    # only print what would be sent; no network
```

- Input may be folded or an SVG made by ufg (detected by content). Every box in the SVG records its name, start, value and depth, from which ufg rebuilds the call tree; the type, unit and sampling frequency are in the SVG too, so `--type` and `--freq` are not needed. Boxes too narrow to draw (under 0.1 pixels) were dropped at render time, and their weight counts toward the parent, which matters little for the explanation. SVGs from older versions can be read too: the type and frequency come from the title and subtitle, but kernel and JIT frames cannot be told apart. Differential flame graph SVGs cannot be read (the widths are the shape of one side, the change is in the colors); explain the two folded files instead.

- The model gets a **summary**, not the raw data: shares by process, the kinds of leaves (user / kernel / JIT), the top 20 functions by self and by total, the 12 hottest stacks (none under 0.5%; very deep stacks elide middle frames), and data quality notes such as whether stacks are complete. It is usually a few KB in a single call; the builtin recipe names are included too, so the model can suggest which recipe to use next.
- For redaction see [Privacy](#privacy). `--dry-run` or `--show-prompt` shows everything sent.
- `--type` tells the model what the values mean (CPU samples, blocked time, page faults, ...), and `--freq` lets it work out CPU time; for custom-probe graphs, give the unit with `--unit`. `--lang` sets the language of the answer, English by default. `--llm-effort` works as for `plan`.
- The model only sees the summary, so check its claims against the graph; it is asked to keep what the data shows apart from guesses, and to say how to verify them.

## Custom probes

Beyond the five builtin graphs, any event can be tied to stacks. For quick investigations, the one-line form:

```bash
sudo ufg record 'uprobe:libc:malloc' --value arg1 --unit bytes -p 1234 -o malloc.svg   # who allocates memory, by bytes
sudo ufg record kprobe:vfs_read --value latency --min 1ms -o read.svg                    # which paths have slow reads
sudo ufg record tracepoint:tcp:tcp_retransmit_skb -o retrans.svg                         # who triggers TCP retransmits
sudo ufg record tracepoint:syscalls:sys_enter_write --value field:count -p 1234 -o w.svg # by bytes written
sudo ufg record perf:sw:context-switches -p 1234 -o cs.svg                               # who switches context a lot
```

| `--value` | Meaning | Probes |
|---|---|---|
| `count` (default) | number of events | all |
| `latency` | time from entry to return, stack taken at entry; kprobes/uprobes without `--exit` get the matching return probe | entry + exit |
| `argN` | argument N (1-6) | kprobe / uprobe |
| `retval` | the return value (negative values are not counted) | kretprobe / uretprobe |
| `field:NAME` | a tracepoint field | tracepoint |

Supported probe points:

| Form | Example | Where |
|---|---|---|
| `kprobe:FUNC` | `kprobe:vfs_fsync_range` | kernel function entry |
| `kretprobe:FUNC` | `kretprobe:vfs_write` | kernel function return |
| `uprobe:PATH:SYM` | `uprobe:libc:malloc` | user function entry |
| `uretprobe:PATH:SYM` | `uretprobe:pid:1234:handle_request` | user function return |
| `tracepoint:CAT:NAME` | `tracepoint:block:block_rq_issue` | kernel static tracepoints, the most stable across kernel versions |
| `usdt:PATH:PROVIDER:NAME` | `usdt:/usr/sbin/mysqld:mysql:query__start` | user static probes (`<sys/sdt.h>`, DTrace style); count / latency only |
| `perf:sw:EVENT` / `perf:hw:EVENT` | `perf:sw:page-faults`, `perf:hw:cache-misses` | perf software / hardware events; count only, sampled by period (`--every N`) or frequency (`-F HZ`) |

The PATH of uprobes and usdt probes may be an absolute path, a library name (such as `libc`, looked up in the process's mappings with `-p`), or `pid:N` (that process's main program). Latency entries and exits pair by thread: a kprobe entry can pair with a kretprobe / kprobe / tracepoint, a uprobe or usdt entry with a uretprobe / uprobe / usdt, a tracepoint entry with a tracepoint / kprobe / kretprobe; usdt entries need `--exit` (such as `query__done`). USDT probes with semaphores (which the program only runs while traced) are switched on by the kernel while attached.

When the entry and exit are not on the same thread (block requests: issued in a process, completed in an interrupt), pair them by value with `match` in the spec: one or two tracepoint field names or `argN`, read at entry and exit each, with equal values forming a pair, e.g. `match: [dev, sector]`.

Perf hardware events (`perf:hw:*`) need CPU performance counters, usually missing in VMs and containers. Not supported yet: USDT arguments (arg mode), and filtering by field value (such as only `op == FUTEX_WAIT`). For which combinations have been verified, see [DESIGN.md §9.2](DESIGN.md).

Several probes, or configurations to reuse, go in YAML; each probe gets its own root `[probe:<name>]` in the graph:

```yaml
apiVersion: ufg/v1
name: fsync-latency
probes:
  - name: fsync
    entry: kprobe:vfs_fsync_range
    exit:  kretprobe:vfs_fsync_range
    # match: [dev, sector]    # optional: pair entry and exit by value; by thread by default
value: { mode: latency }      # count | latency | arg | retval | field
stack: user+kernel            # user | kernel | user+kernel
filter: { pid: 0, comm: "", min: 1ms }
sampling: { every: 1 }        # count mode: record one event in N (perf probes: the period; or freq: 99)
```

```bash
sudo ufg record -f fsync.yaml -d 30s -o fsync.svg
```

Before recording, ufg checks that the probe points exist and can be attached (suggesting similar names for typos), then measures event rates for 1 second to estimate the overhead, suggesting `--every N` when it is too high (`--precheck 0` skips this). Finding probe points:

```bash
ufg probe ls kernel 'vfs_fsync*'            # kprobe:vfs_fsync, kprobe:vfs_fsync_range
ufg probe ls tracepoint 'block:*'
ufg probe ls perf                           # perf:sw:page-faults, perf:hw:cache-misses …
ufg probe ls user libc 'mallo*'             # uprobe:/lib/aarch64-linux-gnu/libc.so.6:malloc …
ufg probe ls usdt /usr/sbin/mysqld 'mysql:query*'   # usdt:/usr/sbin/mysqld:mysql:query__start …
ufg render --unit ns -o fsync.svg fsync.folded   # give the unit with --unit when rendering again
```

The full format is in [DESIGN.md §9](DESIGN.md).

## Reading the graphs

- Each box is a function, its width the weight (time or count); calls go upward, and the top is the leaf.
- The root of a stack is the process name, with the thread name above it for multi-threaded programs.
- Colors tell where frames come from: user space, kernel (`_[k]`), JIT (`_[j]`); in the off-wake graph the waker side (`_[w]`) uses another palette, separated from the blocked side by a gray `--`.
- On-CPU tooltips look like `path_a_leaf (331 samples ≈ 3.34s CPU, 67.41%)`; CPU time is estimated as samples ÷ frequency, and can exceed wall-clock time on several cores.

What each graph looks like and how it is easily misread: [DESIGN.md §4.7](DESIGN.md).

## Differential flame graphs

Compare two recordings (before and after a release, a tuning change, ...) to see which paths grew and which shrank:

```bash
sudo ufg record oncpu -p 1234 -d 30s -o before.folded
# ...upgrade, change the configuration...
sudo ufg record oncpu -p 1234 -d 30s -o after.folded
ufg diff before.folded after.folded -o diff.svg              # red: more in after; blue: less; white: unchanged
ufg diff --shape before before.folded after.folded -o gone.svg  # drawn in before's shape, to see paths that went away
```

- The shape (frame widths) is after's by default, so paths new in after are visible; `--shape before` uses before's, so paths that went away are visible.
- Colors follow the difference of each frame's total (including descendants), with the largest change at full intensity. Tooltips look like `path_b_leaf (before 132 samples, after 221 samples, +67.4%)`; frames on one side only are marked `new` / `gone`.
- By default before is scaled to after's total first (`--normalize`), so recordings of different lengths or loads compare shares; to compare absolute values, use `--normalize=false`.
- Both files must have the same unit (both samples, both time, ...); `--type` sets the title and unit. It runs offline and does not need Linux.

## More complete stacks

eBPF walks user stacks by frame pointer, so stack quality depends on the program observed:

| Situation | What to do |
|---|---|
| C / C++ / Rust stacks are shallow | add `--unwind dwarf` (below), or rebuild with `-fno-omit-frame-pointer` (the distribution default since Ubuntu 24.04 and Fedora 38). Go keeps frame pointers by default |
| Gray boxes such as `[libc.so.6]` or `[nginx]` | install the debug symbols of that file; ufg finds them by itself (see [Symbols and debug files](#symbols-and-debug-files)) |
| Java | start with `-XX:+PreserveFramePointer`; on JDK 17+ `jcmd <pid> Compiler.perfmap` writes `/tmp/perf-<pid>.map`, from which ufg reads JIT method names |
| Node.js | `--perf-basic-prof` |
| Python 3.12+ | `python -X perf` (see `test/pydemo`) |
| .NET | `DOTNET_PerfMapEnabled=1` writes the perf map; `DOTNET_ReadyToRun=0` also names framework methods. On x86_64 optimized methods may have no frame pointer, so callers go missing; `DOTNET_JITMinOpts=1` keeps every frame, at the cost of unoptimized code (see `test/csharpdemo`) |
| Lua 5.4 | nothing to set: ufg reads the interpreter's call list and shows Lua functions as `lua::name:file:line` (Linux 5.17+). The interpreter needs its symbol table: Ubuntu's `lua5.4` is stripped, so build Lua from source (see `test/luademo`) |
| `Lost events` reported | raise `--stack-storage` |

### Frame pointers and `.eh_frame` unwinding

There are two ways to walk user stacks, chosen with `--unwind`:

| | Frame pointers (`--unwind fp`, default) | `.eh_frame` unwinding (`--unwind dwarf`) |
|---|---|---|
| How | each function pushes the previous frame pointer and the return address on entry, forming a linked list to walk up | the compiler records how to restore the stack at each point in the code (such as "the stack pointer before the call = SP+16, the return address 8 bytes below it"), and the rules are applied frame by frame |
| Needs | the program and its libraries built with `-fno-omit-frame-pointer` | almost every ELF file has `.eh_frame` (C++ exceptions need it), no rebuild |
| Breaks at | any function on the chain without a frame pointer loses frames or stops the walk | code without rules (JIT, hand-written assembly) takes one frame-pointer step |
| Cost | built into the kernel, close to zero | at start, parses the target's libraries into rule tables (about 25MB more memory in ufg and 20MB in the kernel); two more binary searches per frame, with BPF run time per event similar to frame pointers |
| Scope | the whole system | only the `-p` / `-t` process; Linux 5.17+ (`bpf_loop`) |

Frame pointers are the default: Go programs and system libraries since Ubuntu 24.04 / Fedora 38 keep them, and then `.eh_frame` unwinding gives no better stacks, only more overhead. For programs without frame pointers (older distribution libraries, C/C++ built with plain `-O2`), use `--unwind dwarf`:

```bash
sudo ufg record oncpu -p 1234 --unwind dwarf -o cpu.svg
```

ufg reads the `.eh_frame` of every ELF file the target maps, builds rule tables for BPF, and unwinds frame by frame in the kernel; libraries `dlopen`ed later are added every second. Stacks outside the target (such as wakers in other processes in offwake) still use frame pointers. At the end it prints where unwinding stopped (`Unwind (dwarf): end=…`): `end` means it reached the bottom normally, and `read_ra` and the like mean stack contents could not be read.

When recording with frame pointers and most user stacks are incomplete, ufg suggests `--unwind dwarf` at the end:

```
Hint: 100% of user stacks look incomplete (they stop before _start or a thread start, or skip main);
  the program or its libraries may be built without frame pointers. Try --unwind dwarf.
```

There are two signs: the outermost frame is not `_start`, a thread entry or Go's goroutine entry (common on x86_64: the walk broke off halfway); or the frame after `__libc_start_main` is not `main` (common on arm64: the leaf jumps along x29 straight to the frame record libc saved, so the outermost is still `_start` but `main` and the rest are missing). Stacks whose outermost frame cannot be symbolized (stripped programs, JIT) are left out.

Missing frame pointers are not the only cause. BPF cannot fault pages in, so on a machine short of memory a walk also stops at the first stack page that was swapped out, and `--unwind dwarf` stops at the same place. Long-running threads are prone to this: the bottom of their stack is written at startup and never touched again. ufg tells this case apart and says so instead of suggesting `--unwind dwarf`:
- with `-p`/`-t` and frame pointers, when the process has 1MB or more in swap (`VmSwap`) at the end of the recording;
- with `--unwind dwarf`, when most walks stopped at memory that could not be read (`read_ra` / `read_fp`).

```
Hint: 100% of user stacks look incomplete (they stop before _start or a thread start, or skip main);
  most walks (495 of 495) stopped at stack memory that could not be read (read_ra/read_fp).
  BPF cannot fault pages in; the stack pages were most likely swapped out (process 29050 has 49 MB in swap).
  Free memory, then record again.
```

Known limits:
- Without `--unwind dwarf`, programs without frame pointers get only one or two user frames.
- Short-lived processes that live under 200ms may not be symbolized and show as `[unknown]`; long-running services are not affected.
- When a leaf function has no frame record, its caller is restored from the return address (the LR on arm64, the top of the stack on amd64, which must directly follow a call instruction); otherwise that frame is missing.
- On newer kernels (seen on 7.0), BPF only sees a small part of syscall entry events with user buffers such as `syscalls:sys_enter_write`; ufg warns about this in its checks; use `sys_exit_*`, `raw_syscalls:sys_enter` or a kprobe instead.
- `kprobe:` depends on internal kernel functions, which may not fire when inlined (on 7.0 fsync no longer passes the entry of `vfs_fsync_range`, for example); prefer tracepoints across kernel versions.

### Symbols and debug files

A gray box named after a file, such as `[nginx]` or `[libc.so.6]`, is a frame whose address ufg found
in that file but could not name. `[unknown]` means the address was in no known mapping at all (for
example, the process exited before ufg read its mappings; see the limits above). Unnamed frames are usually functions missing from a stripped
binary: distribution packages keep only `.dynsym`, the functions exported for dynamic linking, and
drop `.symtab`. Exported functions keep their names; `static` functions and internal ones lose them.
In nginx from Ubuntu's package, for example, `ngx_process_events_and_timers` has a name but
`ngx_worker_process_cycle` (static) shows as `[nginx]`.

**What ufg looks up by itself.** When a file mapped by the process has no `.symtab`, ufg looks for
its separate debug file, with the same rules as GDB, and merges the debug file's symbol table:

1. By build-id: `/usr/lib/debug/.build-id/<first 2 hex digits>/<the rest>.debug`. The build-id inside
   the debug file must match.
2. By `.gnu_debuglink` (a file name and a CRC32 stored in the binary), in turn at `<binary
   dir>/<name>`, `<binary dir>/.debug/<name>` and `/usr/lib/debug/<binary dir>/<name>`. The CRC32 must
   match.

Each path is tried inside the process's own filesystem first (`/proc/<pid>/root`, so a program in a
container uses debug files installed in the container), then on the host. `--debug-dir a,b` replaces
`/usr/lib/debug` with other roots. Nothing needs to be turned on: install the debug files and record
again. A debug file from another build of the same package is rejected (wrong build-id or CRC), and
the frames stay gray.

**What it does not do.** ufg never downloads anything: it does not query debuginfod servers and does
not install packages. The debug files must already be on the machine.

**Installing debug files.**

| Where the binary comes from | Install |
|---|---|
| Ubuntu | add the ddebs repository (`apt install ubuntu-dbgsym-keyring`, then `deb http://ddebs.ubuntu.com <codename> main universe` and `<codename>-updates` in `/etc/apt/sources.list.d/ddebs.list`), then `apt install <package>-dbgsym`, e.g. `nginx-core-dbgsym`, `wrk-dbgsym`. libc: `libc6-dbg` |
| Ubuntu, a security update | ddebs has no `-security` pocket, so it may offer only an older version, whose build-id does not match. Compare `dpkg -l <package>` with `apt-cache policy <package>-dbgsym`. If they differ, download the exact version from Launchpad: `https://launchpad.net/ubuntu/+archive/primary/+files/<package>-dbgsym_<version>_<arch>.ddeb`, then `dpkg -i` it |
| Debian | add `deb http://deb.debian.org/debian-debug <codename>-debug main`, then `apt install <package>-dbgsym` |
| Fedora / RHEL | `dnf debuginfo-install <package>` |
| Your own build | build with `-g` and don't strip; or keep the symbols in a separate file (`objcopy --only-keep-debug`, then `objcopy --add-gnu-debuglink`) next to the binary or under `/usr/lib/debug` |

To check that a debug file will be used, compare the binary's build-id (`file /usr/sbin/nginx`
prints `BuildID[sha1]=…`) with the files under `/usr/lib/debug/.build-id/`. On Debian and Ubuntu,
`dpkg-deb -f <file>.ddeb Build-Ids` shows the build-ids a debug package covers before you install
it.

## Development

```bash
make check      # gofmt + vet + unit tests (any platform)
make generate   # recompile the BPF programs: needs a clang with the BPF target (Homebrew llvm on macOS) and bpf/vmlinux.h
make vmlinux    # generate bpf/vmlinux.h with bpftool on Linux
```

CI (`.github/workflows/check.yml`, started by hand from the Actions page for now; it no longer runs on every push) runs `make check` on Linux and macOS, plus the eBPF integration tests and the C demo stack checks as root on Linux (x86_64); with `UFG_REQUIRE_ROOT_TESTS=1` those tests fail instead of skipping when not root.

Linux integration tests and stack verification (need root):

```bash
make test-linux-bin              # cross-compile the test binaries into bin/linux/
sudo ./collector.test -test.v    # run on Linux; symbolize.test needs testdata/ next to it

make build cdemo                 # on Linux: build the C demos with the local clang (the USDT demo needs systemtap-sdt-dev)
sudo bin/cdemo/run.sh bin/ufg 5  # record all demos and check every stack (5 seconds each)

make cdemo build-linux                                    # on macOS, cross-compile for arm64 (needs Homebrew's llvm and lld;
make cdemo build-linux CDEMO_ARCH=amd64 GOARCH_LINUX=amd64  # the first run downloads an Ubuntu 22.04 sysroot), then copy to Linux
```

Each demo in `test/cdemo/` has fixed call chains with known ratios (such as 2:1), and `verify.py` checks that every stack is complete, in order and attributed correctly, and cross-checks against perf.

### One-step testing on a VM

When developing on macOS, `make vm-test` runs all of the above on a Linux VM (cross-compiling for the VM's architecture, arm64 or amd64): cross-compile → push → Go integration tests (once as root, once as a normal user) → C demo stack checks, returning non-zero if any step fails.

```bash
make vm-test                  # 5 seconds per demo
make vm-test VM_SECONDS=3     # faster
scripts/vm/vm.sh sudo 'uname -r'                      # run any command as root on the VM
scripts/vm/vm.sh push bin/ufg-linux-arm64 ufg/        # push files
```

Connection details go in `login.ex` at the repository root (in `.gitignore`; **do not commit it**; or point `UFG_VM_LOGIN` elsewhere), in this format:

```
set user "<user>"
set host "127.0.0.1"
set port "<SSH port>"
set ssh_password "<SSH password>"      # optional; SSH keys when unset
set sudo_password "<sudo password>"    # optional; passwordless sudo when unset
```

There is also a simple form (an `ssh USER@HOST [-p PORT]` line plus a `pass: <password>` line; sudo tries passwordless first, then the same password), e.g. to test on another x86 machine: `UFG_VM_LOGIN=x86.txt make vm-test` (`x86.txt` is not committed either). Connection state is kept per login file.

Passwords are only read at run time: expect answers the SSH prompt and the sudo password goes to `sudo -S` on standard input, so neither appears in command-line arguments. The host key is recorded on first connection (`bin/.vm/known_hosts`), and a changed key is refused later. This needs `expect` and `rsync` locally; the VM needs `python3`, and `perf` for the on-CPU and pagefault comparisons (skipped without it).

## Layout

```
cmd/ufg/              command line
bpf/                  BPF programs (CO-RE); generated files in internal/collector/*_bpfel.*
internal/collector/   loading BPF, reading maps, assembling stacks; the probe collector and precheck
internal/spec/        ProbeSpec: parsing, validation, environment checks, probe listings
internal/recipe/      the recipe library (recipes/*.yaml), params, matching descriptions to recipes
internal/symbolize/   kernel / ELF / debug file / JIT symbolization, demangling
internal/lua/         Lua 5.4: finding the interpreter, naming and merging Lua frames
internal/profile/     the common data model and folded I/O
internal/render/      SVG rendering and palettes, differential flame graphs
internal/planner/     the model planner: OpenAI-compatible client, lookup tools, redaction
internal/explain/     explaining flame graphs with a model: summary and prompt
test/cdemo/           C demos and stack verification
test/*demo/           the same graphs for Go, Java, Python, TypeScript, Lua and C#, each with run.sh and verify.py
DESIGN.md             design: architecture, data model, verification results, roadmap
```

## Status

M1-M7 are done: five flame graph types, user symbolization (with debug files, JIT and demangling), stack verification, custom probes (ProbeSpec, USDT, perf events, pairing by value), the recipe library with description matching, and the optional model planner (OpenAI). Added since: `.eh_frame` unwinding (`--unwind dwarf`), hints for shallow stacks, differential flame graphs (`ufg diff`), pprof export, local models (`OPENAI_BASE_URL`), and explaining flame graphs with a model (`ufg explain`). Both arm64 and x86_64 are verified. Further plans: [DESIGN.md §11](DESIGN.md).
