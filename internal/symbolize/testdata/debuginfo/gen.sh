#!/bin/sh
# Builds the debug file test samples (needs clang with aarch64, lld and llvm-objcopy; Homebrew's llvm
# and lld on macOS):
#   lib.so        stripped, only .dynsym (exported_fn), with a build-id and .gnu_debuglink=lib.so.debug
#   lib.so.debug  debug info only, with the static function hidden_fn in .symtab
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
