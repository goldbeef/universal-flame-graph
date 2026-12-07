/*
 * Leaf functions without frame records: checks that the leaf's direct caller is not lost from user stacks.
 *
 *   main → spin_outer  → spin_mid  → naked_spin       spins in user space (on-cpu)
 *   main → sleep_outer → sleep_mid → naked_nanosleep  calls nanosleep directly (off-cpu)
 *
 * naked_* are naked functions: no prologue, no frame record, the return address only in the LR (arm64 x30) or at [sp] (x86_64).
 * A frame-pointer walk alone gives main → *_outer → naked_*, losing *_mid;
 * with the LR recorded, ufg must restore the whole main → *_outer → *_mid → naked_*.
 * The two alternate, about half the time each.
 */
#include "demo.h"
#include <time.h>

#if defined(__aarch64__)
__attribute__((naked, noinline, used)) void naked_spin(long n)
{
	__asm__ volatile("1: subs x0, x0, #1\n\tb.ne 1b\n\tret");
}
__attribute__((naked, noinline, used)) long naked_nanosleep(const struct timespec *ts)
{
	__asm__ volatile("mov x1, #0\n\tmov x8, #101\n\tsvc #0\n\tret"); /* __NR_nanosleep = 101 */
}
#elif defined(__x86_64__)
__attribute__((naked, noinline, used)) void naked_spin(long n)
{
	__asm__ volatile("1: dec %rdi\n\tjnz 1b\n\tret");
}
__attribute__((naked, noinline, used)) long naked_nanosleep(const struct timespec *ts)
{
	__asm__ volatile("xor %esi, %esi\n\tmov $35, %eax\n\tsyscall\n\tret"); /* __NR_nanosleep = 35 */
}
#endif

NOINLINE void spin_mid(void) { naked_spin(30000000); __asm__ volatile(""); }
NOINLINE void spin_outer(void) { spin_mid(); __asm__ volatile(""); }

NOINLINE void sleep_mid(void)
{
	struct timespec ts = {0, 20 * 1000000L};
	naked_nanosleep(&ts);
	__asm__ volatile("");
}
NOINLINE void sleep_outer(void) { sleep_mid(); __asm__ volatile(""); }

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		spin_outer();
		sleep_outer();
	}
	return 0;
}
