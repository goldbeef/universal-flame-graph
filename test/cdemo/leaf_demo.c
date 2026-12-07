/*
 * 无帧记录叶子函数演示：验证叶子的直接调用者不会从用户栈中丢失。
 *
 *   main → spin_outer  → spin_mid  → naked_spin       在用户态自旋（on-cpu）
 *   main → sleep_outer → sleep_mid → naked_nanosleep  直接发起 nanosleep（off-cpu）
 *
 * naked_* 是 naked 函数：没有序言，不建立帧记录，返回地址只在 LR（arm64 x30）或栈顶 [sp]（x86_64）中。
 * 仅靠帧指针回溯时会得到 main → *_outer → naked_*，中间的 *_mid 丢失；
 * ufg 记录 LR 后应还原出完整的 main → *_outer → *_mid → naked_*。
 * 两段交替运行，各占约一半时间。
 */
#include "demo.h"
#include <time.h>

#if defined(__aarch64__)
__attribute__((naked, noinline, used)) void naked_spin(long n)
{
	__asm__ volatile("1: subs x0, x0, #1\n\tb.ne 1b\n\tret");
}
__attribute__((naked, noinline, used)) long naked_nanosleep(const struct timespec *ts)
{
	__asm__ volatile("mov x1, #0\n\tmov x8, #101\n\tsvc #0\n\tret"); /* __NR_nanosleep = 101 */
}
#elif defined(__x86_64__)
__attribute__((naked, noinline, used)) void naked_spin(long n)
{
	__asm__ volatile("1: dec %rdi\n\tjnz 1b\n\tret");
}
__attribute__((naked, noinline, used)) long naked_nanosleep(const struct timespec *ts)
{
	__asm__ volatile("xor %esi, %esi\n\tmov $35, %eax\n\tsyscall\n\tret"); /* __NR_nanosleep = 35 */
}
#endif

NOINLINE void spin_mid(void) { naked_spin(30000000); __asm__ volatile(""); }
NOINLINE void spin_outer(void) { spin_mid(); __asm__ volatile(""); }

NOINLINE void sleep_mid(void)
{
	struct timespec ts = {0, 20 * 1000000L};
	naked_nanosleep(&ts);
	__asm__ volatile("");
}
NOINLINE void sleep_outer(void) { sleep_mid(); __asm__ volatile(""); }

int main(int argc, char **argv)
{
	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		spin_outer();
		sleep_outer();
	}
	return 0;
}
