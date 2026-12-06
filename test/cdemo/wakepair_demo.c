/*
 * 唤醒配对演示：验证 wakeup / offwake 不会把唤醒关系张冠李戴。
 *
 *   线程 pr-reader  : reader_loop → reader_a_wait → read(pipe A)   被 waker_a 唤醒，约等 60ms
 *                     reader_loop → reader_b_wait → read(pipe B)   被 waker_b 唤醒，约等 30ms
 *   线程 pr-waker-a : waker_a_outer → (等令牌) → sleep 60ms → waker_a_notify → write(pipe A)
 *   线程 pr-waker-b : waker_b_outer → (等令牌) → sleep 30ms → waker_b_notify → write(pipe B)
 *
 * reader 进入等待前先给对应的 waker 发令牌，保证每次只有「正确的」waker 去唤醒它。
 * 期望：
 *   wakeup  图：pr-reader ← pr-waker-a 的栈只含 waker_a_*，pr-reader ← pr-waker-b 只含 waker_b_*，
 *               两者权重约 2:1，合计接近采集时长；
 *   offwake 图：reader_a_wait 只与 waker_a_notify 配对，reader_b_wait 只与 waker_b_notify 配对，
 *               交叉配对的权重为 0。
 */
#include "demo.h" /* 先包含：其中定义了 _GNU_SOURCE */
#include <pthread.h>
#include <unistd.h>

static int data_a[2], data_b[2], token_a[2], token_b[2];

static inline long rd(int fd) { char c; return raw_syscall3(SYS_read, fd, (long)&c, 1); }
static inline void wr(int fd) { char c = 1; raw_syscall3(SYS_write, fd, (long)&c, 1); }

NOINLINE long reader_a_wait(void) { return rd(data_a[0]); }
NOINLINE long reader_b_wait(void) { return rd(data_b[0]); }
NOINLINE void reader_loop(void)
{
	for (;;) {
		wr(token_a[1]);
		if (reader_a_wait() != 1)
			return;
		wr(token_b[1]);
		if (reader_b_wait() != 1)
			return;
	}
}

NOINLINE void waker_a_notify(void) { wr(data_a[1]); }
NOINLINE void waker_a_outer(void)
{
	while (rd(token_a[0]) == 1) {
		raw_sleep_ms(60);
		waker_a_notify();
	}
}

NOINLINE void waker_b_notify(void) { wr(data_b[1]); }
NOINLINE void waker_b_outer(void)
{
	while (rd(token_b[0]) == 1) {
		raw_sleep_ms(30);
		waker_b_notify();
	}
}

static void *reader_main(void *arg)  { (void)arg; pthread_setname_np(pthread_self(), "pr-reader");  reader_loop();   return NULL; }
static void *waker_a_main(void *arg) { (void)arg; pthread_setname_np(pthread_self(), "pr-waker-a"); waker_a_outer(); return NULL; }
static void *waker_b_main(void *arg) { (void)arg; pthread_setname_np(pthread_self(), "pr-waker-b"); waker_b_outer(); return NULL; }

int main(int argc, char **argv)
{
	pthread_t r, a, b;
	if (pipe(data_a) || pipe(data_b) || pipe(token_a) || pipe(token_b))
		return 1;
	pthread_create(&a, NULL, waker_a_main, NULL);
	pthread_create(&b, NULL, waker_b_main, NULL);
	pthread_create(&r, NULL, reader_main, NULL);
	raw_sleep_ms((long)(run_seconds(argc, argv) * 1000 > 2e9 ? 2e9 : run_seconds(argc, argv) * 1000));
	return 0; /* 进程退出时所有线程随之结束 */
}
