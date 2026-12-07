#!/bin/bash
# Runs the C demos, records each kind of flame graph with ufg, and checks the stacks with verify.py.
# on-cpu is also recorded with perf record -g, and pagefault with perf stat, for comparison.
#
# Usage (Linux, root): run.sh <ufg binary> [seconds per recording, default 5]
# UFG_FLAGS is appended to every ufg record, e.g. UFG_FLAGS="--unwind dwarf".
set -euo pipefail
UFG=$(realpath "$1") # resolve before changing directory, so relative paths follow the caller's cwd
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

# record <demo> <type> <name> [ufg flags...]: start the demo, wait for it to settle, record it by pid into $OUT/<name>.folded.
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
		pagefault-*) # perf's counter is the reference for the total number of faults
			perf stat -x, -e major-faults,minor-faults -o "$OUT/$name.stat" -p "$pid" -- sleep "$D" 2>>"$OUT/perf.log" &
			perf_pid=$! ;;
		esac
	fi
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage 65536 -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
	# wait only for perf; demos run forever, so never a bare wait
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
# custom probes: one-liner uprobes (count and arg), and uprobe / uretprobe pairs in a YAML spec (latency)
record probe_demo     uprobe:libc:malloc probe-malloc-count
# the malloc-bytes recipe equals uprobe:libc:malloc --value arg1
record probe_demo     --recipe=malloc-bytes probe-malloc-bytes
record probe_demo     -f=probe_latency.yaml probe-latency
# USDT: req__start with a semaphore (two places), tick without one, and the latency req__start → req__done
record usdt_demo      usdt:usdt_demo:ufgdemo:req__start usdt-req-count
record usdt_demo      usdt:usdt_demo:ufgdemo_plain:tick usdt-tick-count
record usdt_demo      -f=usdt_latency.yaml usdt-latency
# debug files: the symbols are only in .debug/oncpu_demo_stripped.debug; then move it away for comparison
record oncpu_demo_stripped oncpu oncpu-stripped
mv .debug .debug.off
record oncpu_demo_stripped oncpu oncpu-stripped-nodebug
mv .debug.off .debug
[ -f "$OUT/perf.data" ] && perf script -i "$OUT/perf.data" > "$OUT/perf.txt" 2>>"$OUT/perf.log"

python3 verify.py "$OUT" "$D"
