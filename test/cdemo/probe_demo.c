/*
 * 自定义探针（uprobe）演示：调用次数、参数和耗时都是已知的，用来核对 count / arg / latency
 * 的数值与栈。
 *
 * 每一轮：
 *   main → alloc_round → alloc_big   → malloc(65536)  1 次
 *                      → alloc_small → malloc(4096)   4 次
 *   main → op_round    → slow_op（睡 20ms）            1 次
 *                      → fast_op（睡 5ms）             2 次
 *
 * 期望：
 *   uprobe:libc:malloc --value arg1   alloc_big : alloc_small 的字节数 = 65536 : 16384 = 4 : 1
 *   uprobe:libc:malloc（count）       次数 = 1 : 4
 *   slow_op / fast_op 的 latency      总耗时 = 20 : (2 × 5) = 2 : 1
 * malloc 在 uprobe 触发时还没建立帧记录，它的调用者（alloc_big / alloc_small）只在返回地址里，
 * 栈中必须仍然出现。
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
