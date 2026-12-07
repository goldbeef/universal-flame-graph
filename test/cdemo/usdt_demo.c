/*
 * USDT 演示：用真实的 <sys/sdt.h> 定义探针，核对 count / latency 的数值与栈。
 *
 * 每一轮：
 *   main → serve → handle_slow   req__start …睡 20ms… req__done   1 次
 *                → handle_fast   req__start …睡 5ms…  req__done   2 次
 *   main → emit  → emit_a → plain_tick   tick                     2 次
 *                → emit_b → plain_tick   tick                     1 次
 *
 * ufgdemo:req__start / req__done 带信号量：程序只在信号量非零时执行探针，信号量由内核
 * 在挂载期间加一（uprobe 的 ref_ctr_offset），没做对时一个事件都采不到。req__start 在
 * 两个函数里各展开一次，有两个位置。ufgdemo_plain:tick 不带信号量，在 usdt_demo_plain.c 中
 * （sdt.h 在包含时决定是否使用信号量，同一个源文件里不能混用）。
 *
 * 期望：
 *   count(req__start)            handle_slow : handle_fast = 1 : 2
 *   count(tick)                  emit_a : emit_b = 2 : 1，链 main → emit → emit_a|emit_b → plain_tick
 *   latency(req__start → req__done)  handle_slow : handle_fast ≈ 20 : (2 × 5) = 2 : 1
 */
#define _SDT_HAS_SEMAPHORES 1
#include <sys/sdt.h>
#include "demo.h"

unsigned short ufgdemo_req__start_semaphore __attribute__((section(".probes")));
unsigned short ufgdemo_req__done_semaphore __attribute__((section(".probes")));

void plain_tick(void); /* usdt_demo_plain.c */

#define REQ(ms)                                                         \
	do {                                                            \
		if (ufgdemo_req__start_semaphore)                       \
			STAP_PROBE(ufgdemo, req__start);                \
		raw_sleep_ms(ms);                                       \
		if (ufgdemo_req__done_semaphore)                        \
			STAP_PROBE(ufgdemo, req__done);                 \
	} while (0)

NOINLINE void handle_slow(void) { REQ(20); __asm__ volatile(""); }
NOINLINE void handle_fast(void) { REQ(5); __asm__ volatile(""); }

NOINLINE void serve(void)
{
	handle_slow();
	handle_fast();
	handle_fast();
	__asm__ volatile("");
}

NOINLINE void emit_a(void) { plain_tick(); plain_tick(); __asm__ volatile(""); }
NOINLINE void emit_b(void) { plain_tick(); __asm__ volatile(""); }
NOINLINE void emit(void) { emit_a(); emit_b(); __asm__ volatile(""); }

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		serve();
		emit();
	}
	return 0;
}
