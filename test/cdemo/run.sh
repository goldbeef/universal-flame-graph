#!/bin/bash
# 运行 C 演示程序，用 ufg 采集各类火焰图，并用 verify.py 校验栈的正确性。
# on-cpu 同时用 perf record -g、pagefault 同时用 perf stat 采集一份作为对照。
#
# 用法（Linux，root）：run.sh <ufg 二进制> [每项采集秒数，默认 5]
# 环境变量 UFG_FLAGS 追加到每次 ufg record 的参数中，例如 UFG_FLAGS="--unwind dwarf"。
set -euo pipefail
UFG=$(realpath "$1") # 在切换目录之前解析，相对路径才按调用者的当前目录计算
cd "$(dirname "$0")"
cleanup() {
	for d in oncpu_demo offcpu_demo wake_demo wakepair_demo pagefault_demo mutex_demo leaf_demo cpp_demo jit_demo probe_demo usdt_demo oncpu_demo_stri; do
		pkill -x "$d" || true
	done
	if [ -d .debug.off ]; then mv .debug.off .debug; fi
}
trap cleanup EXIT
D=${2:-5}
OUT=out
rm -rf "$OUT" && mkdir -p "$OUT"

# record <demo> <type> <name> [ufg 参数...]：启动演示程序，等它进入稳态后按 pid 采集到 $OUT/<name>.folded。
record() {
	local demo=$1 type=$2 name=$3 pid perf_pid=
	shift 3
	./"$demo" & pid=$!
	sleep 0.5
	if command -v perf >/dev/null; then
		case $name in
		oncpu)
			perf record -q -F 99 -g -p "$pid" -o "$OUT/perf.data" -- sleep "$D" 2>>"$OUT/perf.log" &
			perf_pid=$! ;;
		pagefault-*) # 用 perf 的计数器作为缺页总数的参照
			perf stat -x, -e major-faults,minor-faults -o "$OUT/$name.stat" -p "$pid" -- sleep "$D" 2>>"$OUT/perf.log" &
			perf_pid=$! ;;
		esac
	fi
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage 65536 -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
	# 只等待 perf；演示程序无限运行，绝不能用不带参数的 wait。
	[ -n "$perf_pid" ] && { wait "$perf_pid" 2>/dev/null || true; }
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
}

record oncpu_demo     oncpu     oncpu
record offcpu_demo    offcpu    offcpu
record wake_demo      wakeup    wakeup
record wake_demo      offwake   offwake
record wakepair_demo  wakeup    wakepair-wakeup
record wakepair_demo  offwake   wakepair-offwake
record wakepair_demo  wakeup    wakepair-wakeup-thread  --comm thread
record wakepair_demo  wakeup    wakepair-wakeup-process --comm process
record pagefault_demo pagefault pagefault-minor --fault minor
record pagefault_demo pagefault pagefault-major --fault major
record mutex_demo     wakeup    mutex-wakeup
record mutex_demo     offwake   mutex-offwake
record leaf_demo      oncpu     leaf-oncpu
record leaf_demo      offcpu    leaf-offcpu
record cpp_demo       oncpu     cpp
record cpp_demo       oncpu     cpp-full --demangle full
record jit_demo       oncpu     jit
# 自定义探针：一行式 uprobe（count 与 arg），以及 YAML spec 中成对的 uprobe / uretprobe（latency）
record probe_demo     uprobe:libc:malloc probe-malloc-count
# 配方 malloc-bytes 等同于 uprobe:libc:malloc --value arg1
record probe_demo     --recipe=malloc-bytes probe-malloc-bytes
record probe_demo     -f=probe_latency.yaml probe-latency
# USDT：带信号量的 req__start（两处）、不带信号量的 tick 计数，以及 req__start → req__done 的 latency
record usdt_demo      usdt:usdt_demo:ufgdemo:req__start usdt-req-count
record usdt_demo      usdt:usdt_demo:ufgdemo_plain:tick usdt-tick-count
record usdt_demo      -f=usdt_latency.yaml usdt-latency
# 调试文件：符号只在 .debug/oncpu_demo_stripped.debug 中；再把它移走做一次对照
record oncpu_demo_stripped oncpu oncpu-stripped
mv .debug .debug.off
record oncpu_demo_stripped oncpu oncpu-stripped-nodebug
mv .debug.off .debug
[ -f "$OUT/perf.data" ] && perf script -i "$OUT/perf.data" > "$OUT/perf.txt" 2>>"$OUT/perf.log"

python3 verify.py "$OUT" "$D"
