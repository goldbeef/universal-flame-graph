GO      ?= go
BIN     := bin/ufg
BPFTOOL ?= bpftool

.PHONY: all build build-linux test-linux-bin cdemo test vet fmt check demo generate vm-test vmlinux clean

all: check build

build:
	$(GO) build -o $(BIN) ./cmd/ufg

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w cmd internal

# 格式检查 + vet + 测试
check:
	@test -z "$$(gofmt -l cmd internal)" || (echo "gofmt needed:"; gofmt -l cmd internal; exit 1)
	$(GO) vet ./...
	$(GO) test ./...

# 用示例数据生成几张图到 bin/demo/
demo: build
	@mkdir -p bin/demo
	$(BIN) render --type oncpu   -o bin/demo/oncpu.svg   testdata/oncpu.folded
	$(BIN) render --type offwake -o bin/demo/offwake.svg testdata/offwake.folded
	@echo "open bin/demo/*.svg in a browser"

# 编译 BPF 程序并生成 Go 加载代码（需要支持 BPF 目标的 clang 与 bpf/vmlinux.h）
LLVM ?= $(shell brew --prefix llvm 2>/dev/null)/bin
generate: bpf/vmlinux.h
	BPF2GO_CC=$(LLVM)/clang BPF2GO_STRIP=$(LLVM)/llvm-strip $(GO) generate ./internal/collector/

# 交叉编译 Linux 二进制（默认 arm64，可用 GOARCH=amd64 覆盖）
GOARCH_LINUX ?= arm64
build-linux:
	GOOS=linux GOARCH=$(GOARCH_LINUX) CGO_ENABLED=0 $(GO) build -o bin/ufg-linux-$(GOARCH_LINUX) ./cmd/ufg

# 交叉编译 Linux 集成测试（在 Linux 上以 root 运行：sudo ./collector.test -test.v）
test-linux-bin:
	@mkdir -p bin/linux
	for p in collector symbolize recipe; do \
		GOOS=linux GOARCH=$(GOARCH_LINUX) CGO_ENABLED=0 $(GO) test -c -o bin/linux/$$p.test ./internal/$$p || exit 1; \
	done

# 交叉编译 C 演示程序（test/cdemo），用于验证栈的正确性；需要 lld 与 Ubuntu 22.04 arm64 sysroot
# C 演示程序（test/cdemo）。在 Linux 上默认用本机 clang 编译本机架构；
# 在 macOS 上用 Homebrew 的 clang + lld 和下载的 Ubuntu 22.04 sysroot 交叉编译，
# CDEMO_ARCH 选择 arm64（默认）或 amd64。
ifeq ($(shell uname -s),Linux)
CDEMO_NATIVE ?= 1
endif
ifeq ($(CDEMO_NATIVE),1)
CDEMO_CC      ?= clang
CDEMO_CXX     ?= clang++
CDEMO_OBJCOPY ?= objcopy
CDEMO_SYSFLAGS :=
CDEMO_DEPS     :=
else
CDEMO_ARCH ?= arm64
CDEMO_TRIPLE_arm64 := aarch64-linux-gnu
CDEMO_TRIPLE_amd64 := x86_64-linux-gnu
ifeq ($(CDEMO_TRIPLE_$(CDEMO_ARCH)),)
$(error CDEMO_ARCH must be arm64 or amd64)
endif
SYSROOT ?= bin/sysroot-$(CDEMO_ARCH)
LLD     ?= $(shell brew --prefix lld 2>/dev/null)/bin/ld.lld
CDEMO_CC      := $(LLVM)/clang
CDEMO_CXX     := $(LLVM)/clang++
CDEMO_OBJCOPY := $(LLVM)/llvm-objcopy
CDEMO_SYSFLAGS := --target=$(CDEMO_TRIPLE_$(CDEMO_ARCH)) --sysroot=$(SYSROOT) --ld-path=$(LLD)
# 以最后加入的包（sys/sdt.h）为准，旧的 sysroot 缺了它时会重新下载
CDEMO_DEPS     := $(SYSROOT)/usr/include/$(CDEMO_TRIPLE_$(CDEMO_ARCH))/sys/sdt.h
$(CDEMO_DEPS):
	scripts/fetch-sysroot.sh $(SYSROOT) $(CDEMO_ARCH)
endif
CDEMO_CFLAGS := $(CDEMO_SYSFLAGS) \
	-O2 -g -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer -fno-optimize-sibling-calls \
	-fPIE -pie -pthread -Wall -Werror
cdemo: $(CDEMO_DEPS)
	@rm -rf bin/cdemo
	@mkdir -p bin/cdemo
	for d in oncpu_demo offcpu_demo wake_demo wakepair_demo pagefault_demo mutex_demo leaf_demo jit_demo probe_demo; do \
		$(CDEMO_CC) $(CDEMO_CFLAGS) -o bin/cdemo/$$d test/cdemo/$$d.c || exit 1; \
	done
	# USDT：两个源文件，一个用信号量、一个不用（需要 <sys/sdt.h>，Debian/Ubuntu 的 systemtap-sdt-dev）
	$(CDEMO_CC) $(CDEMO_CFLAGS) -o bin/cdemo/usdt_demo test/cdemo/usdt_demo.c test/cdemo/usdt_demo_plain.c
	# C++：只用语言特性，不链接 C++ 标准库（交叉编译的 sysroot 里没有 libstdc++）
	$(CDEMO_CXX) $(CDEMO_CFLAGS) -fno-exceptions -fno-rtti -nostdlib++ -o bin/cdemo/cpp_demo test/cdemo/cpp_demo.cpp
	# 调试文件验证：去掉符号表的 oncpu_demo，符号放在 .debug/ 下，经 .gnu_debuglink 关联
	@mkdir -p bin/cdemo/.debug
	$(CDEMO_OBJCOPY) --only-keep-debug bin/cdemo/oncpu_demo bin/cdemo/.debug/oncpu_demo_stripped.debug
	$(CDEMO_OBJCOPY) --strip-all --add-gnu-debuglink=bin/cdemo/.debug/oncpu_demo_stripped.debug \
		bin/cdemo/oncpu_demo bin/cdemo/oncpu_demo_stripped
	install -m 755 test/cdemo/run.sh test/cdemo/verify.py bin/cdemo/
	install -m 644 test/cdemo/probe_latency.yaml test/cdemo/usdt_latency.yaml bin/cdemo/

# CO-RE 用的内核类型头文件，只能在带 BTF 的 Linux 上生成（M2 起需要）
# 在 Linux 虚拟机上跑完整测试（连接信息见 scripts/vm/vm.sh；VM_SECONDS 为每项演示的采集秒数）
VM_SECONDS ?= 5
vm-test:
	scripts/vm/vm.sh test $(VM_SECONDS)

vmlinux: bpf/vmlinux.h
bpf/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

clean:
	rm -rf bin
