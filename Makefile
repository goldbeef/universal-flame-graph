GO      ?= go
BIN     := bin/ufg
BPFTOOL ?= bpftool

.PHONY: all build build-linux test-linux-bin cdemo godemo test vet fmt check demo generate vm-test vmlinux clean

all: check build

build:
	$(GO) build -o $(BIN) ./cmd/ufg

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w cmd internal

# format check + vet + tests
check:
	@test -z "$$(gofmt -l cmd internal)" || (echo "gofmt needed:"; gofmt -l cmd internal; exit 1)
	$(GO) vet ./...
	$(GO) test ./...

# render a few graphs from sample data into bin/demo/
demo: build
	@mkdir -p bin/demo
	$(BIN) render --type oncpu   -o bin/demo/oncpu.svg   testdata/oncpu.folded
	$(BIN) render --type offwake -o bin/demo/offwake.svg testdata/offwake.folded
	@echo "open bin/demo/*.svg in a browser"

# compile the BPF programs and generate the Go loaders (needs a clang with the BPF target and bpf/vmlinux.h)
LLVM ?= $(shell brew --prefix llvm 2>/dev/null)/bin
generate: bpf/vmlinux.h
	BPF2GO_CC=$(LLVM)/clang BPF2GO_STRIP=$(LLVM)/llvm-strip $(GO) generate ./internal/collector/

# cross-compile the Linux binary (arm64 by default; override with GOARCH=amd64)
GOARCH_LINUX ?= arm64
build-linux:
	GOOS=linux GOARCH=$(GOARCH_LINUX) CGO_ENABLED=0 $(GO) build -o bin/ufg-linux-$(GOARCH_LINUX) ./cmd/ufg

# cross-compile the Linux integration tests (run as root on Linux: sudo ./collector.test -test.v)
test-linux-bin:
	@mkdir -p bin/linux
	for p in collector symbolize recipe; do \
		GOOS=linux GOARCH=$(GOARCH_LINUX) CGO_ENABLED=0 $(GO) test -c -o bin/linux/$$p.test ./internal/$$p || exit 1; \
	done

# C demos (test/cdemo), to verify stacks. On Linux, built with the local clang for the local architecture;
# on macOS, cross-compiled with Homebrew's clang + lld and a downloaded Ubuntu 22.04 sysroot,
# CDEMO_ARCH picks arm64 (the default) or amd64.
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
# keyed on the last package added (sys/sdt.h): an older sysroot without it is downloaded again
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
	# USDT: two source files, one with a semaphore and one without (needs <sys/sdt.h>, systemtap-sdt-dev on Debian/Ubuntu)
	$(CDEMO_CC) $(CDEMO_CFLAGS) -o bin/cdemo/usdt_demo test/cdemo/usdt_demo.c test/cdemo/usdt_demo_plain.c
	# C++: language features only, no C++ standard library (the cross sysroot has no libstdc++)
	$(CDEMO_CXX) $(CDEMO_CFLAGS) -fno-exceptions -fno-rtti -nostdlib++ -o bin/cdemo/cpp_demo test/cdemo/cpp_demo.cpp
	# debug file check: oncpu_demo without its symbol table, symbols under .debug/, linked by .gnu_debuglink
	@mkdir -p bin/cdemo/.debug
	$(CDEMO_OBJCOPY) --only-keep-debug bin/cdemo/oncpu_demo bin/cdemo/.debug/oncpu_demo_stripped.debug
	$(CDEMO_OBJCOPY) --strip-all --add-gnu-debuglink=bin/cdemo/.debug/oncpu_demo_stripped.debug \
		bin/cdemo/oncpu_demo bin/cdemo/oncpu_demo_stripped
	install -m 755 test/cdemo/run.sh test/cdemo/verify.py bin/cdemo/
	install -m 644 test/cdemo/probe_latency.yaml test/cdemo/usdt_latency.yaml bin/cdemo/

# Go demos (test/godemo): one Linux binary, cross-compiled for GOARCH_LINUX, with its scripts, into bin/godemo
godemo:
	@rm -rf bin/godemo
	@mkdir -p bin/godemo
	GOOS=linux GOARCH=$(GOARCH_LINUX) CGO_ENABLED=0 $(GO) build -o bin/godemo/godemo ./test/godemo
	install -m 755 test/godemo/run.sh test/godemo/verify.py test/godemo/render.sh bin/godemo/

# the kernel type header for CO-RE; can only be generated on Linux with BTF
# run the full tests on a Linux VM (connection details: scripts/vm/vm.sh; VM_SECONDS is the recording time per demo)
VM_SECONDS ?= 5
vm-test:
	scripts/vm/vm.sh test $(VM_SECONDS)

vmlinux: bpf/vmlinux.h
bpf/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

clean:
	rm -rf bin
