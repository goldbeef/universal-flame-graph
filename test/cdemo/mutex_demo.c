/*
 * Mutex contention demo: checks the futex wakeup path (unlike pipes, the wakeup happens in pthread_mutex_unlock).
 *
 *   thread mx-holder : holder_loop → hold_a (holds the lock 60ms) → holder_unlock_a → pthread_mutex_unlock
 *                    holder_loop → hold_b (holds the lock 30ms) → holder_unlock_b → pthread_mutex_unlock
 *   thread mx-waiter : waiter_loop → waiter_lock → pthread_mutex_lock (blocks on the futex)
 *
 * Between holds the holder sleeps 2ms so the waiter gets and releases the lock. A real pthread mutex (not a bare futex) on purpose,
 * since the real path through glibc is what is being checked.
 * Expected:
 *   wakeup  graph: mx-waiter ← mx-holder, waker stacks holder_unlock_a / holder_unlock_b → … → futex_wake → … → try_to_wake_up, about 2:1;
 *   offwake graph: blocked side waiter_loop → waiter_lock → …(libc) → futex_wait → schedule, then -- and the holder_unlock_x stack.
 */
#include "demo.h" /* first: it defines _GNU_SOURCE */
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
		raw_sleep_ms(1); /* let the holder take the lock first; the waiter then blocks */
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
