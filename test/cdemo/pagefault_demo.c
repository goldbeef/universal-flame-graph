/*
 * Page fault 演示：
 *
 *   minor：main → minor_a_outer → minor_a_touch   每轮触碰 2N 个新匿名页
 *          main → minor_b_outer → minor_b_touch   每轮触碰  N 个新匿名页
 *   major：main → major_outer   → major_read      每轮清掉文件页缓存后重新读一遍（文件映射）
 *
 * 匿名内存关闭透明大页（MADV_NOHUGEPAGE），保证一页一次缺页。
 * 期望：
 *   --fault minor：两条 minor 路径的栈完整，计数约 2:1；
 *   --fault major：major 缺页几乎全部落在 major_read，minor 路径为 0。
 */
#include "demo.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096L
#define N 256L              /* minor_b 每轮的页数（1MB） */
#define FILE_PAGES 1024L    /* major 用的文件大小（4MB） */

static int file_fd;
static volatile char *file_map;
volatile long sink;

static inline char *anon_map(long pages)
{
	char *p = (char *)raw_syscall6(SYS_mmap, 0, pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	raw_syscall3(SYS_madvise, (long)p, pages * PAGE, MADV_NOHUGEPAGE);
	return p;
}

/* 每页首次写入在本函数内触发缺页，因此栈的叶子就是 minor_x_touch。 */
NOINLINE void minor_a_touch(void)
{
	char *p = anon_map(2 * N);
	for (long i = 0; i < 2 * N; i++)
		((volatile char *)p)[i * PAGE] = 1;
	raw_syscall3(SYS_munmap, (long)p, 2 * N * PAGE, 0);
}
		NOINLINE void minor_a_outer(void) { minor_a_touch(); __asm__ volatile(""); }

NOINLINE void minor_b_touch(void)
{
	char *p = anon_map(N);
	for (long i = 0; i < N; i++)
		((volatile char *)p)[i * PAGE] = 1;
	raw_syscall3(SYS_munmap, (long)p, N * PAGE, 0);
}
NOINLINE void minor_b_outer(void) { minor_b_touch(); __asm__ volatile(""); }

NOINLINE void major_read(void)
{
	long sum = 0;
	for (long i = 0; i < FILE_PAGES; i++)
		sum += file_map[i * PAGE];
	sink = sum;
}
static inline void map_file(void)
{
	file_map = (volatile char *)raw_syscall6(SYS_mmap, 0, FILE_PAGES * PAGE, PROT_READ, MAP_SHARED, file_fd, 0);
	/* 关闭预读：否则一次 major fault 会把后续几十页一起读入，它们随后只产生 minor fault。 */
	raw_syscall3(SYS_madvise, (long)file_map, FILE_PAGES * PAGE, MADV_RANDOM);
}

NOINLINE void major_outer(void)
{
	/* 内核不会丢弃仍被映射的页，所以先解除映射，再丢弃页缓存（页是干净的），然后重新映射：
	 * 随后的每一页读取都要从磁盘读入，产生 major fault。 */
	raw_syscall3(SYS_munmap, (long)file_map, FILE_PAGES * PAGE, 0);
	raw_syscall6(SYS_fadvise64, file_fd, 0, FILE_PAGES * PAGE, POSIX_FADV_DONTNEED, 0, 0);
	map_file();
	major_read();
}

static int setup_file(void)
{
	char path[] = "/tmp/ufg-pagefault-demo-XXXXXX";
	static char buf[PAGE];
	file_fd = mkstemp(path);
	if (file_fd < 0)
		return -1;
	unlink(path); /* 只通过 fd 访问，退出后不留文件 */
	for (long i = 0; i < FILE_PAGES; i++) {
		buf[0] = (char)i;
		if (write(file_fd, buf, PAGE) != PAGE)
			return -1;
	}
	fsync(file_fd);
	map_file();
	return file_map == MAP_FAILED ? -1 : 0;
}

int main(int argc, char **argv)
{
	if (setup_file() != 0)
		return 1;
	double end = now_sec() + run_seconds(argc, argv);
	while (now_sec() < end) {
		minor_a_outer();
		minor_b_outer();
		major_outer();
		raw_sleep_ms(10);
	}
	return 0;
}
