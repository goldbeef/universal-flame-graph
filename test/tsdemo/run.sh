#!/bin/bash
# Runs the TypeScript demos, records each kind of flame graph with ufg, and checks the stacks with verify.py.
#
# Usage (Linux, root): run.sh <ufg binary> [seconds per recording, default 5]
# NODE is the Node.js to run (23.6 or newer, which runs .ts files directly); by default node on PATH
# if new enough, else one unpacked under ~/.local/node-*. UFG_FLAGS is appended to every ufg record.
# STACK_STORAGE (default 65536) sizes ufg's stack maps, about 1KB of locked kernel memory per entry:
# use 16384 on a machine with little memory.
set -euo pipefail
UFG=$(realpath "$1") # resolve before changing directory, so relative paths follow the caller's cwd
cd "$(dirname "$0")"
D=${2:-5}
OUT=out
new_enough() { "$1" -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 23 || (a === 23 && b >= 6) ? 0 : 1)' 2>/dev/null; }
find_node() {
	local n
	for n in "$(command -v node || true)" /home/*/.local/node-*/bin/node "$HOME"/.local/node-*/bin/node; do
		[ -n "$n" ] && [ -x "$n" ] && new_enough "$n" && { echo "$n"; return; }
	done
	echo "no Node.js 23.6+ found; set NODE" >&2
	exit 1
}
NODE=${NODE:-$(find_node)}
# --perf-basic-prof: write /tmp/perf-<pid>.map; --interpreted-frames-native-stack: a frame of its own
# for every interpreted function; no inlining, so each demo function stays a frame
NODE_FLAGS=(--perf-basic-prof --interpreted-frames-native-stack --no-turbo-inlining --no-maglev-inlining)
WARM=${WARM:-2} # seconds for the workers to start and the code to be compiled
cleanup() { pkill -f 'tsdemo.ts [a-z]*$' || true; }
trap cleanup EXIT
rm -rf "$OUT" && mkdir -p "$OUT"
echo "Node.js $("$NODE" --version)" >"$OUT/node.txt"

# record <demo> <type> <name> [ufg flags...]: start the demo, let it warm up, record it by pid into $OUT/<name>.folded.
record() {
	local demo=$1 type=$2 name=$3 pid
	shift 3
	"$NODE" "${NODE_FLAGS[@]}" tsdemo.ts "$demo" & pid=$!
	sleep "$WARM"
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
