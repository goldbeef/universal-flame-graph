/*
 * C 演示程序的公共部分：用于验证 ufg 采到的栈是否正确。
 *
 * 关键路径上的函数都标记 NOINLINE，并以 -fno-omit-frame-pointer
 * -mno-omit-leaf-frame-pointer -fno-optimize-sibling-calls 编译，保证每层都有帧记录、
 * 不被尾调用优化合并。系统调用用内联汇编直接发起，不经过 libc：Ubuntu 22.04 的 libc
 * 没有帧指针，会在栈中造成缺口，干扰对 ufg 本身的验证。
 */
#ifndef UFG_DEMO_H
#define UFG_DEMO_H

#ifndef _GNU_SOURCE /* clang++ 默认已定义 */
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

/* 直接发起 nanosleep 系统调用（不经过 libc）。 */
static inline void raw_sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
	raw_syscall3(SYS_nanosleep, (long)&ts, 0, 0);
}

/* 纯计算的忙循环，不调用任何函数，保证采样落在调用者自身。 */
static inline uint64_t burn(uint64_t iters, uint64_t seed)
{
	for (uint64_t i = 0; i < iters; i++)
		seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
	return seed;
}

/* 演示程序默认无限运行，由测试脚本结束；也可传入秒数。 */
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
