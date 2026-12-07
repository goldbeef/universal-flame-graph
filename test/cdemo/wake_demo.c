/*
 * Wakeup / off-wake demo: two threads wake each other in turn through a pipe.
 *
 *   thread ufg-reader : reader_outer → reader_inner → read(pipe)       (blocks)
 *   thread ufg-writer : writer_outer → writer_wait  → nanosleep(50ms)
 *                       writer_outer → writer_notify → write(pipe)     (wakes the reader)
 *
 * Expected:
 *   wakeup  graph: ufg-reader → ufg-writer → … writer_outer → writer_notify → kernel write path
 *                  → pipe_write → … → try_to_wake_up (the leaf)
 *   offwake graph: ufg-reader … reader_outer → reader_inner → kernel read path → pipe_read → … → schedule
 *               → "--" → try_to_wake_up … pipe_write … vfs_write → writer_notify → writer_outer … → ufg-writer
 *   In both graphs this path weighs about the recording time (the reader waits almost all the time).
 */
#include "demo.h" /* first: it defines _GNU_SOURCE */
#include <pthread.h>
#include <unistd.h>

static int fds[2];
static double end_time;

NOINLINE long reader_inner(char *buf) { return raw_syscall3(SYS_read, fds[0], (long)buf, 1); }
NOINLINE void reader_outer(void)
{
	char buf;
	while (reader_inner(&buf) == 1)
		;
}

NOINLINE void writer_wait(void) { raw_sleep_ms(50); }
NOINLINE void writer_notify(void)
{
	char c = 1;
	raw_syscall3(SYS_write, fds[1], (long)&c, 1);
}
NOINLINE void writer_outer(void)
{
	while (now_sec() < end_time) {
		writer_wait();
		writer_notify();
	}
	close(fds[1]); /* the reader exits on EOF */
}

static void *reader_main(void *arg)
{
	(void)arg;
	pthread_setname_np(pthread_self(), "ufg-reader");
	reader_outer();
	return NULL;
}

static void *writer_main(void *arg)
{
	(void)arg;
	pthread_setname_np(pthread_self(), "ufg-writer");
	writer_outer();
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t r, w;
	end_time = now_sec() + run_seconds(argc, argv);
	if (pipe(fds) != 0)
		return 1;
	pthread_create(&r, NULL, reader_main, NULL);
	pthread_create(&w, NULL, writer_main, NULL);
	pthread_join(w, NULL);
	pthread_join(r, NULL);
	return 0;
}
