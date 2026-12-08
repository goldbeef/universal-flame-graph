#!/bin/bash
# Runs the Java demos, records each kind of flame graph with ufg, and checks the stacks with verify.py.
#
# Usage (Linux, root, a JDK 17+ with javac and jcmd on PATH): run.sh <ufg binary> [seconds per recording, default 5]
# UFG_FLAGS is appended to every ufg record. STACK_STORAGE (default 65536) sizes ufg's stack maps,
# about 1KB of locked kernel memory per entry: use 16384 on a machine with little memory.
#
# Java needs two things for useful stacks, both set here:
#   -XX:+PreserveFramePointer   JIT-compiled code keeps frame pointers, so the stack walk gets through it;
#   jcmd <pid> Compiler.perfmap  writes /tmp/perf-<pid>.map, the names of JIT-compiled methods, which ufg reads.
# -Xcomp compiles every method before its first call, so methods that run only once (the thread loops)
# get names too; without it they show as "Interpreter". Inlining of the demo methods is off, so each
# one stays a frame. None of this is needed for ufg itself; it makes the demo graphs easy to read.
set -euo pipefail
UFG=$(realpath "$1")
cd "$(dirname "$0")"
D=${2:-5}
WARM=${WARM:-6} # seconds for the JVM to start and compile with -Xcomp
OUT=out
JAVA_OPTS=(-Xcomp -XX:+PreserveFramePointer -XX:CompileCommand=quiet "-XX:CompileCommand=dontinline,*Demo*::*"
	-XX:+UseSerialGC -Xmx128m -cp classes)

cleanup() { pkill -f 'classes [A-Za-z]*Demo$' || true; }
trap cleanup EXIT
rm -rf "$OUT" classes && mkdir -p "$OUT"
# (PageFaultDemo uses sun.misc.Unsafe, which javac warns about; the log is shown only if compiling fails)
javac -d classes ./*.java >"$OUT/javac.log" 2>&1 || { cat "$OUT/javac.log"; exit 1; }

# record <class> <type> <name> [ufg flags...]: start the demo, let it warm up, write its perf map,
# record it by pid into $OUT/<name>.folded.
record() {
	local cls=$1 type=$2 name=$3 pid refresher
	shift 3
	java "${JAVA_OPTS[@]}" "$cls" & pid=$!
	sleep "$WARM"
	jcmd "$pid" Compiler.perfmap >/dev/null
	# keep the map current while recording: code compiled later is found when ufg symbolizes at the end
	(while sleep 1; do jcmd "$pid" Compiler.perfmap >/dev/null 2>&1 || exit 0; done) & refresher=$!
	"$UFG" record "$type" -p "$pid" -d "${D}s" --stack-storage "${STACK_STORAGE:-65536}" -o "$OUT/$name.folded" ${UFG_FLAGS:-} "$@" 2>>"$OUT/ufg.log"
	kill "$refresher" 2>/dev/null || true
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm -f "/tmp/perf-$pid.map"
}

record OnCpuDemo     oncpu     oncpu
record OffCpuDemo    offcpu    offcpu
record WakeDemo      wakeup    wakeup
record WakeDemo      offwake   offwake
record LockDemo      wakeup    lock-wakeup
record LockDemo      offwake   lock-offwake
record PageFaultDemo pagefault pagefault --fault minor

python3 verify.py "$OUT" "$D"
