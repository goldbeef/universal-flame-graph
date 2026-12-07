#!/bin/bash
# Builds the ELF file (arm64 PIE) for the USDT parsing tests with the real <sys/sdt.h>:
# a probe with a semaphore expanded in two places, and one without a semaphore in one place.
#
# Usage (run make cdemo at the repository root first, for bin/sysroot-arm64):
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
