/*
 * Page fault demo:
 *
 *   minor: main → minor_a_outer → minor_a_touch   touches 2N new anonymous pages per round
 *          main → minor_b_outer → minor_b_touch   touches  N new anonymous pages per round
 *   major: main → major_outer   → major_read      drops the file's page cache each round and reads it again (file mapping)
 *
 * Anonymous memory has transparent huge pages off (MADV_NOHUGEPAGE), so each page faults once.
 * Expected:
 *   --fault minor: both minor paths have whole stacks, counts about 2:1;
 *   --fault major: nearly all major faults land in major_read, the minor paths get 0.
 */
#include "demo.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096L
#define N 256L              /* minor_b pages per round (1MB) */
#define FILE_PAGES 1024L    /* size of the file for major faults (4MB) */

static int file_fd;
static volatile char *file_map;
volatile long sink;

static inline char *anon_map(long pages)
{
	char *p = (char *)raw_syscall6(SYS_mmap, 0, pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	raw_syscall3(SYS_madvise, (long)p, pages * PAGE, MADV_NOHUGEPAGE);
	return p;
}

/* The first write to each page faults inside this function, so the leaf is minor_x_touch. */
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
	/* Touched every iteration so the stack page stays mapped: otherwise the loop runs in registers,
	 * and if reclaim unmaps the stack page (seen on a 412MB machine), every later fault of the call
	 * has an unreadable stack (BPF reads user memory without faulting) and its chain stops at major_read. */
	volatile long on_stack;
	for (long i = 0; i < FILE_PAGES; i++) {
		on_stack = i;
		sum += file_map[i * PAGE];
	}
	sink = sum + on_stack;
}
static inline void map_file(void)
{
	file_map = (volatile char *)raw_syscall6(SYS_mmap, 0, FILE_PAGES * PAGE, PROT_READ, MAP_SHARED, file_fd, 0);
	/* No readahead: otherwise one major fault reads in dozens of following pages, which then only take minor faults. */
	raw_syscall3(SYS_madvise, (long)file_map, FILE_PAGES * PAGE, MADV_RANDOM);
}

NOINLINE void major_outer(void)
{
	/* The kernel does not drop pages still mapped, so unmap, drop the page cache (the pages are clean), and map again:
	 * every page read after that comes from disk, a major fault. */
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
	unlink(path); /* only used through the fd; no file left after exit */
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
