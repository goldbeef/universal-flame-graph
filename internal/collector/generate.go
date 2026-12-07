package collector

// BPF 程序由 bpf2go 编译为 BPF object，连同加载代码生成到本包（*_bpfel.go / *_bpfel.o，
// 仅在 Linux 下参与构建）。生成物入库，因此普通构建不需要 clang。
//
// 重新生成需要支持 BPF 目标的 clang（macOS 上用 Homebrew 的 llvm）和 bpf/vmlinux.h：
//
//	make generate
//
// vmlinux.h 只用于提供内核类型定义；CO-RE 重定位让同一份 object 能在其他内核上运行。
// arm64 和 amd64 分别生成，以便将来使用依赖架构的 PT_REGS 宏。

//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" sampler ../../bpf/sampler.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" offcpu ../../bpf/offcpu.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" wakeup ../../bpf/wakeup.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" offwake ../../bpf/offwake.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" probe ../../bpf/probe.bpf.c -- -I../../bpf/include -I../../bpf
