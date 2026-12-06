/*
 * Wakeup / Off-Wake 演示：两个线程通过管道交替唤醒。
 *
 *   线程 ufg-reader : reader_outer → reader_inner → read(pipe)       （阻塞等待）
 *   线程 ufg-writer : writer_outer → writer_wait  → nanosleep(50ms)
 *                     writer_outer → writer_notify → write(pipe)     （唤醒 reader）
 *
 * 期望：
 *   wakeup  图：ufg-reader → ufg-writer → … writer_outer → writer_notify → 内核 write 路径
 *               → pipe_write → … → try_to_wake_up（叶子）
 *   offwake 图：ufg-reader … reader_outer → reader_inner → 内核 read 路径 → pipe_read → … → schedule
 *               → "--" → try_to_wake_up … pipe_write … vfs_write → writer_notify → writer_outer … → ufg-writer
 *   两种图中这条路径的权重都接近采集时长（reader 几乎一直在等）。
 */
#include "demo.h" /* 先包含：其中定义了 _GNU_SOURCE */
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
	close(fds[1]); /* reader 读到 EOF 后退出 */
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
