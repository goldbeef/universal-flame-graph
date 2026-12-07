/* The probe of usdt_demo without a semaphore (see usdt_demo.c). */
#include <sys/sdt.h>
#include "demo.h"

NOINLINE void plain_tick(void)
{
	STAP_PROBE(ufgdemo_plain, tick);
	__asm__ volatile("");
}
