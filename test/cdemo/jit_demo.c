/*
 * JIT symbol demo: generates code at run time and writes /tmp/perf-<pid>.map like a JIT runtime.
 *
 *   main → jit_outer → jit_call → [JIT] jit_spin_a   2 units per round
 *   main → jit_outer → jit_call → [JIT] jit_spin_b   1 unit per round
 *
 * Both JIT functions are identical (a countdown loop) at different addresses of an anonymous executable mapping; only the perf map tells them apart.
 * They have no frame records, so jit_call only appears in the stack when the LR frame is inserted.
 * On SIGTERM / SIGINT it deletes the perf map and exits.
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
	/* The two functions live on different pages, far enough apart. */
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
