/*
 * JIT 符号演示：在运行时生成代码，并像 JIT 运行时那样写 /tmp/perf-<pid>.map。
 *
 *   main → jit_outer → jit_call → [JIT] jit_spin_a   每轮 2 份
 *   main → jit_outer → jit_call → [JIT] jit_spin_b   每轮 1 份
 *
 * 两段 JIT 代码内容相同（一个自减循环），位于匿名可执行映射中的不同地址，只能靠 perf map 区分。
 * 它们没有帧记录，jit_call 依赖 LR 补帧才能出现在栈中。
 * 收到 SIGTERM / SIGINT 时删除 perf map 后退出。
 */
#include "demo.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef void (*spin_fn)(long n);

#if defined(__aarch64__)
static const unsigned int spin_code[] = {
	0xf1000400, /* 1: subs x0, x0, #1 */
	0x54ffffe1, /*    b.ne 1b         */
	0xd65f03c0, /*    ret             */
};
#elif defined(__x86_64__)
static const unsigned char spin_code[] = {
	0x48, 0xff, 0xcf, /* 1: dec %rdi */
	0x75, 0xfb,       /*    jnz 1b   */
	0xc3,             /*    ret      */
};
#endif

static char map_path[64];

static void cleanup(int sig)
{
	unlink(map_path);
	_exit(128 + sig);
}

NOINLINE void jit_call(spin_fn f, long n) { f(n); __asm__ volatile(""); }
NOINLINE void jit_outer(spin_fn f, long n) { jit_call(f, n); __asm__ volatile(""); }

int main(int argc, char **argv)
{
	/* 两个函数放在不同的页，地址相距足够远。 */
	char *code = mmap(NULL, 2 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (code == MAP_FAILED)
		return 1;
	memcpy(code, spin_code, sizeof(spin_code));
	memcpy(code + 4096, spin_code, sizeof(spin_code));
	__builtin___clear_cache(code, code + 2 * 4096);
	spin_fn spin_a = (spin_fn)code, spin_b = (spin_fn)(code + 4096);

	snprintf(map_path, sizeof(map_path), "/tmp/perf-%d.map", getpid());
	signal(SIGTERM, cleanup);
	signal(SIGINT, cleanup);
	FILE *f = fopen(map_path, "w");
	if (!f)
		return 1;
	fprintf(f, "%lx %zx jit_spin_a\n", (unsigned long)spin_a, sizeof(spin_code));
	fprintf(f, "%lx %zx jit_spin_b\n", (unsigned long)spin_b, sizeof(spin_code));
	fclose(f);

	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		jit_outer(spin_a, 60000000);
		jit_outer(spin_b, 30000000);
	}
	unlink(map_path);
	return 0;
}
