/*
 * On-CPU 演示：两条固定调用链交替执行，计算量为 2:1。
 *
 *   main → path_a_outer → path_a_middle → path_a_leaf   （2 份计算）
 *   main → path_b_outer → path_b_middle → path_b_leaf   （1 份计算）
 *
 * 期望：on-cpu 火焰图中两条链各自完整、按序出现，样本数约为 2:1。
 */
#include <stdio.h>
#include "demo.h"

#define UNIT (20ULL * 1000 * 1000) /* 一份计算的迭代次数 */

volatile uint64_t sink;

NOINLINE uint64_t path_a_leaf(uint64_t s)   { return burn(2 * UNIT, s); }
NOINLINE uint64_t path_a_middle(uint64_t s) { return path_a_leaf(s) + 1; }
NOINLINE uint64_t path_a_outer(uint64_t s)  { return path_a_middle(s) + 1; }

NOINLINE uint64_t path_b_leaf(uint64_t s)   { return burn(UNIT, s); }
NOINLINE uint64_t path_b_middle(uint64_t s) { return path_b_leaf(s) + 1; }
NOINLINE uint64_t path_b_outer(uint64_t s)  { return path_b_middle(s) + 1; }

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	uint64_t s = 1;
	while (now_sec() < end) {
		s = path_a_outer(s);
		s = path_b_outer(s);
	}
	sink = s;
	return 0;
}
