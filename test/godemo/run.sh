#!/bin/bash
# Runs the Go demos, records each kind of flame graph with ufg, and checks the stacks with verify.py.
#
# Usage (Linux, root): run.sh <ufg binary> [seconds per recording, default 5]
# The godemo binary is expected next to this script (make godemo puts both in bin/godemo);
# GODEMO overrides its path. UFG_FLAGS is appended to every ufg record.
# STACK_STORAGE (default 65536) sizes ufg's stack maps, about 1KB of locked kernel memory per entry:
# use 16384 on a machine with little memory.
set -euo pipefail
UFG=$(realpath "$1") # resolve before changing directory, so relative paths follow the caller's cwd
GODEMO=$(realpath "${GODEMO:-$(dirname "$0")/godemo}")
cd "$(dirname "$0")"
D=${2:-5}
OUT=out
cleanup() { pkill -x godemo || true; }
trap cleanup EXIT
rm -rf "$OUT" && mkdir -p "$OUT"

# record <demo> <type> <name> [ufg flags...]: start the demo, let it settle, record it by pid into $OUT/<name>.folded.
record() {
	local demo=$1 type=$2 name=$3 pid
	shift 3
	"$GODEMO" "$demo" & pid=$!
	sleep 0.5
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage "${STACK_STORAGE:-65536}" -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
}

record oncpu     oncpu     oncpu
record offcpu    offcpu    offcpu
record wake      wakeup    wakeup
record wake      offwake   offwake
record lock      wakeup    lock-wakeup
record lock      offwake   lock-offwake
record pagefault pagefault pagefault --fault minor
record chan      offcpu    chan-offcpu

python3 verify.py "$OUT" "$D"
