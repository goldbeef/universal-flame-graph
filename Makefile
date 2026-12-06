GO      ?= go
BIN     := bin/ufg
BPFTOOL ?= bpftool

.PHONY: all build test vet fmt check demo vmlinux clean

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

# CO-RE 用的内核类型头文件，只能在带 BTF 的 Linux 上生成（M2 起需要）
vmlinux: bpf/vmlinux.h
bpf/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

clean:
	rm -rf bin
