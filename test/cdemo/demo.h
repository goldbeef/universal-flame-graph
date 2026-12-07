/*
 * Shared parts of the C demos, which verify that the stacks ufg records are right.
 *
 * Functions on the key paths are NOINLINE and built with -fno-omit-frame-pointer
 * -mno-omit-leaf-frame-pointer -fno-optimize-sibling-calls, so every level has a frame record and
 * none merge through tail calls. Syscalls are made directly with inline assembly, not through libc:
 * Ubuntu 22.04's libc has no frame pointers and would leave gaps that confuse checks of ufg itself.
 */
#ifndef UFG_DEMO_H
#define UFG_DEMO_H

#ifndef _GNU_SOURCE /* clang++ defines it already */
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>

#define NOINLINE __attribute__((noinline, used))

static inline long raw_syscall3(long n, long a, long b, long c)
{
#if defined(__aarch64__)
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
	return x0;
#elif defined(__x86_64__)
	long ret;
	__asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
	return ret;
#else
#error "unsupported architecture"
#endif
}

static inline long raw_syscall6(long n, long a, long b, long c, long d, long e, long f)
{
#if defined(__aarch64__)
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x5 __asm__("x5") = f;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
	return x0;
#elif defined(__x86_64__)
	long ret;
	register long r10 __asm__("r10") = d;
	register long r8 __asm__("r8") = e;
	register long r9 __asm__("r9") = f;
	__asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
	return ret;
#endif
}

/* Makes the nanosleep syscall directly (not through libc). */
static inline void raw_sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
	raw_syscall3(SYS_nanosleep, (long)&ts, 0, 0);
}

/* A pure compute busy loop that calls nothing, so samples land in the caller itself. */
static inline uint64_t burn(uint64_t iters, uint64_t seed)
{
	for (uint64_t i = 0; i < iters; i++)
		seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
	return seed;
}

/* Demos run forever by default and the test script ends them; a number of seconds may be given. */
static inline double run_seconds(int argc, char **argv)
{
	return argc > 1 ? atof(argv[1]) : 1e9;
}

static inline double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

#endif
