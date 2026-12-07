package collector

// bpf2go compiles the BPF programs into BPF objects and generates them with their loaders into this
// package (*_bpfel.go / *_bpfel.o, built on Linux only). The generated files are committed, so normal
// builds do not need clang.
//
// Regenerating needs a clang with the BPF target (Homebrew's llvm on macOS) and bpf/vmlinux.h:
//
//	make generate
//
// vmlinux.h only provides kernel type definitions; CO-RE relocations let the same object run on
// other kernels.
// arm64 and amd64 are generated separately, for the architecture-specific PT_REGS macros.

//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" sampler ../../bpf/sampler.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" offcpu ../../bpf/offcpu.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" wakeup ../../bpf/wakeup.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" offwake ../../bpf/offwake.bpf.c -- -I../../bpf/include -I../../bpf
//go:generate go tool bpf2go -tags linux -target amd64,arm64 -cflags "-O2 -g -Wall -Werror" probe ../../bpf/probe.bpf.c -- -I../../bpf/include -I../../bpf
