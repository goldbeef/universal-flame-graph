/* usdt_demo 中不带信号量的探针（见 usdt_demo.c）。 */
#include <sys/sdt.h>
#include "demo.h"

NOINLINE void plain_tick(void)
{
	STAP_PROBE(ufgdemo_plain, tick);
	__asm__ volatile("");
}
