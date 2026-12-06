/*
 * mutex 争用演示：验证 futex 唤醒路径（与管道不同，唤醒发生在 pthread_mutex_unlock 中）。
 *
 *   线程 mx-holder : holder_loop → hold_a（持锁 60ms）→ holder_unlock_a → pthread_mutex_unlock
 *                    holder_loop → hold_b（持锁 30ms）→ holder_unlock_b → pthread_mutex_unlock
 *   线程 mx-waiter : waiter_loop → waiter_lock → pthread_mutex_lock（阻塞在 futex 上）
 *
 * 两次持锁之间 holder 休眠 2ms，让 waiter 拿到并释放锁。故意使用真正的 pthread mutex（而非裸 futex），
 * 因为要验证的正是经过 glibc 的真实路径。
 * 期望：
 *   wakeup  图：mx-waiter ← mx-holder，唤醒者栈 holder_unlock_a / holder_unlock_b → … → futex_wake → … → try_to_wake_up，约 2:1；
 *   offwake 图：阻塞侧 waiter_loop → waiter_lock → …(libc) → futex_wait → schedule，-- 之后是 holder_unlock_x 的栈。
 */
#include "demo.h" /* 先包含：其中定义了 _GNU_SOURCE */
#include <pthread.h>

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static volatile int stop;

NOINLINE void holder_unlock_a(void) { pthread_mutex_unlock(&mu); __asm__ volatile(""); }
NOINLINE void holder_unlock_b(void) { pthread_mutex_unlock(&mu); __asm__ volatile(""); }
NOINLINE void hold_a(void) { pthread_mutex_lock(&mu); raw_sleep_ms(60); holder_unlock_a(); }
NOINLINE void hold_b(void) { pthread_mutex_lock(&mu); raw_sleep_ms(30); holder_unlock_b(); }
NOINLINE void holder_loop(void)
{
	while (!stop) {
		hold_a();
		raw_sleep_ms(2);
		hold_b();
		raw_sleep_ms(2);
	}
}

NOINLINE void waiter_lock(void) { pthread_mutex_lock(&mu); __asm__ volatile(""); }
NOINLINE void waiter_loop(void)
{
	while (!stop) {
		waiter_lock();
		pthread_mutex_unlock(&mu);
		raw_sleep_ms(1); /* 让 holder 先拿到锁，waiter 随后阻塞 */
	}
}

static void *holder_main(void *arg) { (void)arg; pthread_setname_np(pthread_self(), "mx-holder"); holder_loop(); return NULL; }
static void *waiter_main(void *arg) { (void)arg; pthread_setname_np(pthread_self(), "mx-waiter"); waiter_loop(); return NULL; }

int main(int argc, char **argv)
{
	pthread_t h, w;
	pthread_create(&h, NULL, holder_main, NULL);
	raw_sleep_ms(5);
	pthread_create(&w, NULL, waiter_main, NULL);
	double secs = run_seconds(argc, argv);
	raw_sleep_ms((long)(secs * 1000 > 2e9 ? 2e9 : secs * 1000));
	stop = 1;
	return 0;
}
