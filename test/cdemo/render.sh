#!/bin/bash
# Renders the folded files recorded by run.sh as SVG flame graphs (any platform).
#
# Usage: render.sh <ufg binary> [folded dir, default out] [svg dir, default .]
set -euo pipefail
UFG=$1
IN=${2:-out}
SVG=${3:-.}
mkdir -p "$SVG"
r() {
	local name=$1
	shift
	"$UFG" render -i "$IN/$name.folded" -o "$SVG/$name.svg" "$@"
}
for n in oncpu leaf-oncpu cpp cpp-full jit oncpu-stripped oncpu-stripped-nodebug; do r "$n" --type oncpu --freq 99; done
for n in offcpu leaf-offcpu; do r "$n" --type offcpu; done
for n in wakeup wakepair-wakeup wakepair-wakeup-thread wakepair-wakeup-process mutex-wakeup; do r "$n" --type wakeup; done
for n in offwake wakepair-offwake mutex-offwake; do r "$n" --type offwake; done
r pagefault-minor --type pagefault --title "Page faults (minor): pagefault_demo"
r pagefault-major --type pagefault --title "Page faults (major): pagefault_demo"
r probe-malloc-count --unit calls --palette mem --title "malloc calls by stack (uprobe:libc:malloc)"
r probe-malloc-bytes --unit bytes --palette mem --title "malloc bytes by stack (recipe malloc-bytes)"
r probe-latency --unit ns --palette io --title "slow_op / fast_op latency (uprobe + uretprobe)"
r usdt-req-count --unit events --title "USDT ufgdemo:req__start by stack"
r usdt-tick-count --unit events --title "USDT ufgdemo_plain:tick by stack"
r usdt-latency --unit ns --palette io --title "USDT req__start → req__done latency"
