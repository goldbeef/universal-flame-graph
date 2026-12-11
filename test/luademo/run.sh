#!/bin/bash
# Builds the ufgsys module, runs the Lua demos, records each kind of flame graph with ufg, and checks
# the stacks with verify.py.
#
# Usage (Linux, root): run.sh <ufg binary> [seconds per recording, default 5]
# LUA is the Lua 5.4 interpreter, built with its symbol table (see README.md); by default the first
# of ~/.local/lua-5.4*/bin/lua (also under /home/*) and lua5.4 / lua on PATH. UFG_FLAGS is appended
# to every ufg record.
# STACK_STORAGE (default 65536) sizes ufg's stack maps, about 1KB of locked kernel memory per entry:
# use 16384 on a machine with little memory.
set -euo pipefail
UFG=$(realpath "$1") # resolve before changing directory, so relative paths follow the caller's cwd
cd "$(dirname "$0")"
D=${2:-5}
OUT=out
find_lua() {
	local p
	for p in "$HOME"/.local/lua-5.4*/bin/lua /home/*/.local/lua-5.4*/bin/lua; do
		[ -x "$p" ] && { echo "$p"; return; }
	done
	for p in lua5.4 lua; do
		command -v "$p" && return
	done
	echo "no Lua 5.4 found; set LUA" >&2
	exit 1
}
LUA=${LUA:-$(find_lua)}
INC=${LUA_INC:-$(dirname "$(dirname "$LUA")")/include}
cc -O2 -g -fno-omit-frame-pointer -shared -fPIC -I"$INC" -o ufgsys.so ufgsys.c
cleanup() { pkill -f 'luademo.lua [a-z]*$' || true; }
trap cleanup EXIT
rm -rf "$OUT" && mkdir -p "$OUT"
echo "Lua: $("$LUA" -v)" >"$OUT/lua.txt"

# record <demo> <type> <name> [ufg flags...]: start the demo, let it settle, record it into
# $OUT/<name>.folded, recording only the demo's processes: its pid, and for the forking demos (wake,
# lock) also its children's.
record() {
	local demo=$1 type=$2 name=$3 pid pids
	shift 3
	"$LUA" luademo.lua "$demo" & pid=$!
	sleep 1
	pids=$pid
	case $demo in wake | lock) pids+=$(pgrep -P "$pid" | sed 's/^/,/' | tr -d '\n') ;; esac
	"$UFG" record "$type" -p "$pids" -d "${D}s" --stack-storage "${STACK_STORAGE:-65536}" -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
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

python3 verify.py "$OUT" "$D"
