#!/bin/bash
# 生成 USDT 解析测试用的 ELF（arm64 PIE）：用真实的 <sys/sdt.h>，
# 一个带信号量的探针展开在两处，一个不带信号量的探针在一处。
#
# 用法（在仓库根目录先 make cdemo，确保有 bin/sysroot-arm64）：
#   internal/spec/testdata/usdt/gen.sh
set -euo pipefail
cd "$(dirname "$0")"
root=../../../..
sysroot=$root/bin/sysroot-arm64
llvm=$(brew --prefix llvm)/bin
lld=$(brew --prefix lld)/bin/ld.lld
"$llvm/clang" --target=aarch64-linux-gnu --sysroot="$sysroot" --ld-path="$lld" -O2 -fPIE -pie \
	-o fixture sema.c plain.c
"$llvm/llvm-strip" --strip-debug fixture
