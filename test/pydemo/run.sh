#!/bin/bash
# Runs the Python demos, records each kind of flame graph with ufg, and checks the stacks with verify.py.
#
# Usage (Linux, root): run.sh <ufg binary> [seconds per recording, default 5]
# PY is the Python to run (3.12 or newer, for -X perf); by default the first python3.1[2-9] on PATH
# or one installed by uv. UFG_FLAGS is appended to every ufg record.
# STACK_STORAGE (default 65536) sizes ufg's stack maps, about 1KB of locked kernel memory per entry:
# use 16384 on a machine with little memory.
set -euo pipefail
UFG=$(realpath "$1") # resolve before changing directory, so relative paths follow the caller's cwd
cd "$(dirname "$0")"
D=${2:-5}
OUT=out
find_python() {
	local p
	for p in python3.14 python3.13 python3.12; do
		command -v "$p" && return
	done
	for p in /home/*/.local/share/uv/python/cpython-3.1[2-9]*/bin/python3 "$HOME"/.local/share/uv/python/cpython-3.1[2-9]*/bin/python3; do
		[ -x "$p" ] && { echo "$p"; return; }
	done
	echo "no Python 3.12+ found; set PY" >&2
	exit 1
}
PY=${PY:-$(find_python)}
cleanup() { pkill -f 'pydemo.py [a-z]*$' || true; }
trap cleanup EXIT
rm -rf "$OUT" && mkdir -p "$OUT"
echo "Python: $("$PY" -VV)" >"$OUT/python.txt"

# record <demo> <type> <name> [ufg flags...]: start the demo, let it settle, record it by pid into $OUT/<name>.folded.
record() {
	local demo=$1 type=$2 name=$3 pid
	shift 3
	"$PY" -X perf pydemo.py "$demo" & pid=$!
	sleep 1
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage "${STACK_STORAGE:-65536}" -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm -f "/tmp/perf-$pid.map"
}

record oncpu     oncpu     oncpu
record offcpu    offcpu    offcpu
record wake      wakeup    wakeup
record wake      offwake   offwake
record lock      wakeup    lock-wakeup
record lock      offwake   lock-offwake
record pagefault pagefault pagefault --fault minor

python3 verify.py "$OUT" "$D"
