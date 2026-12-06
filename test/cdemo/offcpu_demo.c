/*
 * Off-CPU 演示：两条固定调用链交替睡眠，时长为 2:1。
 *
 *   main → sleep_a_outer → sleep_a_inner → nanosleep(60ms)
 *   main → sleep_b_outer → sleep_b_inner → nanosleep(30ms)
 *
 * 期望：off-cpu 火焰图中用户栈完整、按序出现，其后接内核的
 * nanosleep → hrtimer_nanosleep → do_nanosleep → schedule；阻塞时间约为 2:1，
 * 两者之和接近采集时长。
 */
#include "demo.h"

NOINLINE void sleep_a_inner(void) { raw_sleep_ms(60); }
NOINLINE void sleep_a_outer(void) { sleep_a_inner(); __asm__ volatile(""); }

NOINLINE void sleep_b_inner(void) { raw_sleep_ms(30); }
NOINLINE void sleep_b_outer(void) { sleep_b_inner(); __asm__ volatile(""); }

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		sleep_a_outer();
		sleep_b_outer();
	}
	return 0;
}
