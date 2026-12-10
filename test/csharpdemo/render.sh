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
r oncpu --type oncpu --freq 99 --title "On-CPU: csharpdemo oncpu"
r offcpu --type offcpu --title "Off-CPU: csharpdemo offcpu"
r wakeup --type wakeup --title "Wakeup: csharpdemo wake"
r offwake --type offwake --title "Off-Wake: csharpdemo wake"
r lock-wakeup --type wakeup --title "Wakeup: csharpdemo lock (Monitor contention)"
r lock-offwake --type offwake --title "Off-Wake: csharpdemo lock (Monitor contention)"
r pagefault --type pagefault --title "Page faults (minor): csharpdemo pagefault"
