/*
 * Wakeup pairing demo: checks that wakeup / offwake never mix up who woke whom.
 *
 *   thread pr-reader  : reader_loop → reader_a_wait → read(pipe A)   woken by waker_a after ~60ms
 *                       reader_loop → reader_b_wait → read(pipe B)   woken by waker_b after ~30ms
 *   thread pr-waker-a : waker_a_outer → (wait for a token) → sleep 60ms → waker_a_notify → write(pipe A)
 *   thread pr-waker-b : waker_b_outer → (wait for a token) → sleep 30ms → waker_b_notify → write(pipe B)
 *
 * Before waiting, the reader hands a token to the matching waker, so only the "right" waker wakes it each time.
 * Expected:
 *   wakeup  graph: pr-reader ← pr-waker-a stacks contain only waker_a_*, pr-reader ← pr-waker-b only waker_b_*,
 *                  weights about 2:1, adding up to about the recording time;
 *   offwake graph: reader_a_wait pairs only with waker_a_notify, reader_b_wait only with waker_b_notify,
 *                  and crossed pairs weigh 0.
 */
#include "demo.h" /* first: it defines _GNU_SOURCE */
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
	return 0; /* all threads end with the process */
}
