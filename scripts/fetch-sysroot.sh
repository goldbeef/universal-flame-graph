#!/bin/bash
# Downloads the glibc / libgcc development packages of Ubuntu 22.04 (jammy) and unpacks them into a
# sysroot for cross builds: the C demos of test/cdemo are built with it on macOS and run on Ubuntu
# 22.04 and later.
#
# Usage: scripts/fetch-sysroot.sh <output dir> [arm64|amd64, default arm64]
set -euo pipefail
out=${1:?usage: fetch-sysroot.sh <dir> [arm64|amd64]}
arch=${2:-arm64}
case $arch in
arm64) mirror=http://ports.ubuntu.com/ubuntu-ports triple=aarch64-linux-gnu ;;
amd64) mirror=http://archive.ubuntu.com/ubuntu triple=x86_64-linux-gnu ;;
*) echo "unsupported architecture: $arch" >&2; exit 2 ;;
esac
debs=(
	pool/main/g/glibc/libc6_2.35-0ubuntu3.18_$arch.deb
	pool/main/g/glibc/libc6-dev_2.35-0ubuntu3.18_$arch.deb
	pool/main/l/linux/linux-libc-dev_5.15.0-208.218_$arch.deb
	"pool/main/g/gcc-11/libgcc-11-dev_11.4.0-1ubuntu1~22.04.3_$arch.deb"
	"pool/main/g/gcc-12/libgcc-s1_12.3.0-1ubuntu1~22.04.3_$arch.deb"
	pool/main/libx/libxcrypt/libcrypt-dev_4.4.27-1_$arch.deb
	pool/universe/s/systemtap/systemtap-sdt-dev_4.6-2_$arch.deb # <sys/sdt.h>, for the USDT demo
)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"
out=$(cd "$out" && pwd) # unpacking happens in a temporary directory, so make it absolute
for d in "${debs[@]}"; do
	echo "fetch $(basename "$d")"
	curl -fsSL -o "$tmp/pkg.deb" "$mirror/$d"
	(cd "$tmp" && rm -f data.tar.* && ar x pkg.deb && zstd -dcq data.tar.zst | tar -x -C "$out")
done
# absolute symlinks in the packages (such as /lib64/ld-linux-x86-64.so.2) would resolve to the host's
# root; rewrite them as relative links inside the sysroot
find "$out" -type l | while read -r l; do
	t=$(readlink "$l")
	case $t in /*) ln -sfn "$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], os.path.dirname(sys.argv[2])))' "$out$t" "$l")" "$l" ;; esac
done
test -f "$out/usr/include/stdio.h" && test -f "$out/usr/lib/$triple/crt1.o" && test -f "$out/usr/include/$triple/sys/sdt.h"
echo "sysroot ready ($arch): $out"
