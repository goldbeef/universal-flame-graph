#!/bin/bash
# 运行 C 演示程序，用 ufg 采集四种火焰图，并用 verify.py 校验栈的正确性。
# on-cpu 同时用 perf record -g 采集一份作为对照。
#
# 用法（Linux，root）：./run.sh <ufg 二进制> [每项采集秒数，默认 5]
set -euo pipefail
cd "$(dirname "$0")"
trap 'for d in oncpu_demo offcpu_demo wake_demo wakepair_demo pagefault_demo; do pkill -x "$d"; done; true' EXIT
UFG=$(realpath "$1")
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
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage 65536 -o "$OUT/$name.folded" "$@" 2>>"$OUT/ufg.log"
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
record pagefault_demo pagefault pagefault-minor --fault minor
record pagefault_demo pagefault pagefault-major --fault major
[ -f "$OUT/perf.data" ] && perf script -i "$OUT/perf.data" > "$OUT/perf.txt" 2>>"$OUT/perf.log"

python3 verify.py "$OUT" "$D"
