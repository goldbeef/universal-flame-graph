/*
 * Off-CPU demo: two fixed call chains sleep in turn, durations 2:1.
 *
 *   main → sleep_a_outer → sleep_a_inner → nanosleep(60ms)
 *   main → sleep_b_outer → sleep_b_inner → nanosleep(30ms)
 *
 * Expected: in the off-cpu graph the user stacks appear whole and in order, followed by the kernel's
 * nanosleep → hrtimer_nanosleep → do_nanosleep → schedule; blocked time about 2:1,
 * adding up to about the recording time.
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
