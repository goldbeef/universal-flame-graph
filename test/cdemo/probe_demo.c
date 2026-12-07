/*
 * Custom probe (uprobe) demo: call counts, arguments and durations are known, to check the values and
 * stacks of count / arg / latency.
 *
 * Each round:
 *   main → alloc_round → alloc_big   → malloc(65536)  once
 *                      → alloc_small → malloc(4096)   4 times
 *   main → op_round    → slow_op (sleeps 20ms)         once
 *                      → fast_op (sleeps 5ms)          twice
 *
 * Expected:
 *   uprobe:libc:malloc --value arg1   bytes alloc_big : alloc_small = 65536 : 16384 = 4 : 1
 *   uprobe:libc:malloc (count)        calls = 1 : 4
 *   latency of slow_op / fast_op      total time = 20 : (2 × 5) = 2 : 1
 * When the uprobe fires, malloc has no frame record yet and its callers (alloc_big / alloc_small) are only in the return address,
 * yet they must still appear in the stack.
 */
#include <stdlib.h>
#include "demo.h"

#define BIG   65536
#define SMALL 4096

void *volatile keep;

NOINLINE void alloc_big(void)
{
	keep = malloc(BIG);
	free(keep);
	__asm__ volatile("");
}

NOINLINE void alloc_small(void)
{
	keep = malloc(SMALL);
	free(keep);
	__asm__ volatile("");
}

NOINLINE void alloc_round(void)
{
	alloc_big();
	for (int i = 0; i < 4; i++)
		alloc_small();
	__asm__ volatile("");
}

NOINLINE void slow_op(void) { raw_sleep_ms(20); __asm__ volatile(""); }
NOINLINE void fast_op(void) { raw_sleep_ms(5); __asm__ volatile(""); }

NOINLINE void op_round(void)
{
	slow_op();
	fast_op();
	fast_op();
	__asm__ volatile("");
}

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		alloc_round();
		op_round();
	}
	return 0;
}
