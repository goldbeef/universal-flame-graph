#!/bin/bash
# 下载 Ubuntu 22.04 (jammy) arm64 的 glibc / libgcc 开发包，解开为交叉编译用的 sysroot。
# 用于在 macOS 上编译 test/cdemo 的 C 演示程序，生成的程序可直接在 Ubuntu 22.04 arm64 上运行。
#
# 用法: scripts/fetch-sysroot.sh <输出目录>
set -euo pipefail
out=${1:?usage: fetch-sysroot.sh <dir>}
mirror=http://ports.ubuntu.com/ubuntu-ports
debs=(
	pool/main/g/glibc/libc6_2.35-0ubuntu3.18_arm64.deb
	pool/main/g/glibc/libc6-dev_2.35-0ubuntu3.18_arm64.deb
	pool/main/l/linux/linux-libc-dev_5.15.0-208.218_arm64.deb
	"pool/main/g/gcc-11/libgcc-11-dev_11.4.0-1ubuntu1~22.04.3_arm64.deb"
	"pool/main/g/gcc-12/libgcc-s1_12.3.0-1ubuntu1~22.04.3_arm64.deb"
	pool/main/libx/libxcrypt/libcrypt-dev_4.4.27-1_arm64.deb
)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"
for d in "${debs[@]}"; do
	echo "fetch $(basename "$d")"
	curl -fsSL -o "$tmp/pkg.deb" "$mirror/$d"
	(cd "$tmp" && rm -f data.tar.* && ar x pkg.deb && zstd -dcq data.tar.zst | tar -x -C "$out")
done
test -f "$out/usr/include/stdio.h" && test -f "$out/usr/lib/aarch64-linux-gnu/crt1.o"
echo "sysroot ready: $out"
