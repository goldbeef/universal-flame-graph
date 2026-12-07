/* 不带信号量的探针：fix:tick（一个参数），只有一处。 */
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
