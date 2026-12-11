#!/bin/bash
# Builds and runs the C# demos, records each kind of flame graph with ufg, and checks the stacks with
# verify.py.
#
# Usage (Linux, root, a .NET 8 SDK with dotnet on PATH): run.sh <ufg binary> [seconds per recording, default 5]
# With only the .NET 8 runtime (dotnet-runtime-8.0), copy build/ from a machine that built it: the
# .dll runs on any architecture, and run.sh builds only when build/csharpdemo.dll is missing or older
# than Program.cs.
# UFG_FLAGS is appended to every ufg record. STACK_STORAGE (default 65536) sizes ufg's stack maps,
# about 1KB of locked kernel memory per entry: use 16384 on a machine with little memory.
#
# .NET needs one thing for named stacks, set here:
#   DOTNET_PerfMapEnabled=1  the runtime writes /tmp/perf-<pid>.map, the names of the code it compiles.
# DOTNET_ReadyToRun=0 makes the runtime compile the framework's methods too, instead of running their
# precompiled (ReadyToRun) code, which the perf map does not name. It makes the demo graphs easy to
# read; ufg needs neither it nor anything else.
set -euo pipefail
UFG=$(realpath "$1")
cd "$(dirname "$0")"
D=${2:-5}
WARM=${WARM:-2} # seconds for the runtime to start and compile the demo's methods
OUT=out
export DOTNET_PerfMapEnabled=1 DOTNET_ReadyToRun=0 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
# On x86_64 the optimizing JIT leaves the frame pointer out of simple methods, and a frame-pointer
# walk skips them (see README.md). JITMinOpts=1 compiles everything unoptimized, with frames, so the
# demo's chains are complete. The arm64 JIT always keeps frames.
if [ "$(uname -m)" = x86_64 ]; then
	export DOTNET_JITMinOpts=${DOTNET_JITMinOpts:-1}
fi

cleanup() { pkill -f 'build/csharpdemo.dll [a-z]*$' || true; }
trap cleanup EXIT
rm -rf "$OUT" && mkdir -p "$OUT"
# build once (as the user who owns the directory, so dotnet's caches stay in their home)
if [ ! -f build/csharpdemo.dll ] || [ Program.cs -nt build/csharpdemo.dll ]; then
	owner=$(stat -c %U .)
	if [ "$(id -u)" = 0 ] && [ "$owner" != root ]; then
		sudo -u "$owner" env DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet build -c Release -o build >"$OUT/build.log" 2>&1
	else
		dotnet build -c Release -o build >"$OUT/build.log" 2>&1
	fi || { cat "$OUT/build.log"; exit 1; }
fi
echo ".NET: $(dotnet --list-runtimes | grep Microsoft.NETCore.App)" >"$OUT/dotnet.txt"

# record <demo> <type> <name> [ufg flags...]: start the demo, let it warm up, record it by pid into
# $OUT/<name>.folded.
record() {
	local demo=$1 type=$2 name=$3 pid
	shift 3
	dotnet build/csharpdemo.dll "$demo" & pid=$!
	sleep "$WARM"
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage "${STACK_STORAGE:-65536}" -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm -f "/tmp/perf-$pid.map" "/tmp/perfinfo-$pid.map"
}

record oncpu     oncpu     oncpu
record offcpu    offcpu    offcpu
record wake      wakeup    wakeup
record wake      offwake   offwake
record lock      wakeup    lock-wakeup
record lock      offwake   lock-offwake
record pagefault pagefault pagefault --fault minor

python3 verify.py "$OUT" "$D"
