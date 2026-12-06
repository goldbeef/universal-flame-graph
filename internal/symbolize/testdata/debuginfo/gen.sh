#!/bin/sh
# 生成调试文件测试样本（需要支持 aarch64 的 clang、lld 与 llvm-objcopy；macOS 上用 Homebrew 的 llvm 和 lld）：
#   lib.so        已 strip，只有 .dynsym（exported_fn），带 build-id 与 .gnu_debuglink=lib.so.debug
#   lib.so.debug  只含调试信息的文件，.symtab 中有静态函数 hidden_fn
set -e
cd "$(dirname "$0")"
LLVM=${LLVM:-$(brew --prefix llvm)/bin}
LLD=${LLD:-$(brew --prefix lld)/bin/ld.lld}
cat > /tmp/ufg-debuginfo-lib.c <<'C'
__attribute__((noinline, used)) static int hidden_fn(int x) { return x * 3 + 1; }
int exported_fn(int x) { return hidden_fn(x) + 2; }
C
"$LLVM/clang" --target=aarch64-linux-gnu --ld-path="$LLD" -O1 -g -fPIC -shared -nostdlib \
	-Wl,--build-id=sha1 -o lib.full.so /tmp/ufg-debuginfo-lib.c
"$LLVM/llvm-objcopy" --only-keep-debug lib.full.so lib.so.debug
"$LLVM/llvm-objcopy" --strip-all --add-gnu-debuglink=lib.so.debug lib.full.so lib.so
"$LLVM/llvm-nm" lib.full.so | grep -E "hidden_fn|exported_fn"
rm -f lib.full.so /tmp/ufg-debuginfo-lib.c
