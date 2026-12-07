/* 带信号量的探针：fix:start 展开在 a() 与 b() 两处。 */
#define _SDT_HAS_SEMAPHORES 1
#include <sys/sdt.h>

unsigned short fix_start_semaphore __attribute__((section(".probes")));

__attribute__((noinline)) void a(void) { if (fix_start_semaphore) STAP_PROBE(fix, start); }
__attribute__((noinline)) void b(void) { if (fix_start_semaphore) STAP_PROBE(fix, start); }
