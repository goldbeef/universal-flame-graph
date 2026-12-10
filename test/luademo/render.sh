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
r oncpu --type oncpu --freq 99 --title "On-CPU: luademo.lua oncpu"
r offcpu --type offcpu --title "Off-CPU: luademo.lua offcpu"
r wakeup --type wakeup --title "Wakeup: luademo.lua wake"
r offwake --type offwake --title "Off-Wake: luademo.lua wake"
r lock-wakeup --type wakeup --title "Wakeup: luademo.lua lock (flock contention)"
r lock-offwake --type offwake --title "Off-Wake: luademo.lua lock (flock contention)"
r pagefault --type pagefault --title "Page faults (minor): luademo.lua pagefault"
