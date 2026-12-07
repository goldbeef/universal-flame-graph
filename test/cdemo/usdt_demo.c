/*
 * USDT demo: probes defined with the real <sys/sdt.h>, to check the values and stacks of count / latency.
 *
 * Each round:
 *   main → serve → handle_slow   req__start …20ms sleep… req__done   once
 *                → handle_fast   req__start …5ms sleep…  req__done   twice
 *   main → emit  → emit_a → plain_tick   tick                     twice
 *                → emit_b → plain_tick   tick                     once
 *
 * ufgdemo:req__start / req__done have semaphores: the program runs the probes only while the semaphore is non-zero,
 * which the kernel increments while attached (the uprobe's ref_ctr_offset); done wrong, no event is recorded. req__start is
 * expanded once in each of two functions, so it has two locations. ufgdemo_plain:tick has no semaphore and lives in usdt_demo_plain.c
 * (sdt.h decides on semaphores when included, so one source file cannot mix them).
 *
 * Expected:
 *   count(req__start)            handle_slow : handle_fast = 1 : 2
 *   count(tick)                  emit_a : emit_b = 2 : 1, chain main → emit → emit_a|emit_b → plain_tick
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
