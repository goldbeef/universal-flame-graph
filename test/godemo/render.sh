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
r oncpu --type oncpu --freq 99 --title "On-CPU: godemo oncpu"
r offcpu --type offcpu --title "Off-CPU: godemo offcpu"
r wakeup --type wakeup --title "Wakeup: godemo wake (pipes)"
r offwake --type offwake --title "Off-Wake: godemo wake (pipes)"
r lock-wakeup --type wakeup --title "Wakeup: godemo lock (flock contention)"
r lock-offwake --type offwake --title "Off-Wake: godemo lock (flock contention)"
r pagefault --type pagefault --title "Page faults (minor): godemo pagefault"
r chan-offcpu --type offcpu --title "Off-CPU: godemo chan (goroutines blocked in the Go scheduler)"
