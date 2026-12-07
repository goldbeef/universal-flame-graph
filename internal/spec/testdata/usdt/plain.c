/* A probe without a semaphore: fix:tick (one argument), in one place. */
#include <sys/sdt.h>

void a(void);
void b(void);

__attribute__((noinline)) void c(int x) { STAP_PROBE1(fix, tick, x); }

int main(void)
{
	a();
	b();
	c(1);
	return 0;
}
