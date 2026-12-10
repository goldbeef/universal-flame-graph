/*
 * ufgsys: the few system calls the Lua demos need and plain Lua lacks (see README.md). Real Lua
 * programs get these from C modules too (luaposix, LuaSocket, ...); this one is small and builds
 * against the same Lua the demos run on:
 *
 *   cc -O2 -g -fno-omit-frame-pointer -shared -fPIC -I<lua>/include -o ufgsys.so ufgsys.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "lua.h"
#include "lauxlib.h"

/* setname(name): names the process (comm, as ufg shows it at the root of each stack). */
static int l_setname(lua_State *L)
{
	prctl(PR_SET_NAME, luaL_checkstring(L, 1), 0, 0, 0);
	return 0;
}

/* sleep_ms(ms): blocks in nanosleep. */
static int l_sleep_ms(lua_State *L)
{
	lua_Integer ms = luaL_checkinteger(L, 1);
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
	return 0;
}

/* fork(): like fork(2), except the child also dies with its parent. */
static int l_fork(lua_State *L)
{
	pid_t pid = fork();

	if (pid == 0)
		prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
	lua_pushinteger(L, pid);
	return 1;
}

/* wait(): waits for any child; returns its pid, or nil when there are none left. */
static int l_wait(lua_State *L)
{
	pid_t pid;

	while ((pid = waitpid(-1, NULL, 0)) < 0 && errno == EINTR)
		;
	if (pid < 0)
		return 0;
	lua_pushinteger(L, pid);
	return 1;
}

/* pipe(): returns the read end and the write end. */
static int l_pipe(lua_State *L)
{
	int fd[2];

	if (pipe(fd))
		return luaL_error(L, "pipe: %d", errno);
	lua_pushinteger(L, fd[0]);
	lua_pushinteger(L, fd[1]);
	return 2;
}

/* read1(fd): blocks until one byte arrives. */
static int l_read1(lua_State *L)
{
	char c;

	while (read(luaL_checkinteger(L, 1), &c, 1) < 0 && errno == EINTR)
		;
	return 0;
}

/* write1(fd): writes one byte, waking a reader blocked on the pipe. */
static int l_write1(lua_State *L)
{
	char c = 1;

	while (write(luaL_checkinteger(L, 1), &c, 1) < 0 && errno == EINTR)
		;
	return 0;
}

/* open(path): opens (and creates) a file for locking; returns the descriptor. */
static int l_open(lua_State *L)
{
	int fd = open(luaL_checkstring(L, 1), O_RDWR | O_CREAT | O_CLOEXEC, 0600);

	if (fd < 0)
		return luaL_error(L, "open: %d", errno);
	lua_pushinteger(L, fd);
	return 1;
}

/* lock(fd) / unlock(fd): an exclusive flock(2); lock blocks while another process holds it. */
static int l_lock(lua_State *L)
{
	while (flock(luaL_checkinteger(L, 1), LOCK_EX) && errno == EINTR)
		;
	return 0;
}

static int l_unlock(lua_State *L)
{
	flock(luaL_checkinteger(L, 1), LOCK_UN);
	return 0;
}

/* touch(pages): maps fresh anonymous memory, writes one byte per page (each write faults), unmaps it. */
static int l_touch(lua_State *L)
{
	lua_Integer n = luaL_checkinteger(L, 1);
	long page = sysconf(_SC_PAGESIZE);
	volatile char *m = mmap(NULL, n * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (m == MAP_FAILED)
		return luaL_error(L, "mmap: %d", errno);
	for (lua_Integer i = 0; i < n; i++)
		m[i * page] = 1;
	munmap((void *)m, n * page);
	return 0;
}

static const luaL_Reg funcs[] = {
	{ "setname", l_setname }, { "sleep_ms", l_sleep_ms }, { "fork", l_fork }, { "wait", l_wait },
	{ "pipe", l_pipe }, { "read1", l_read1 }, { "write1", l_write1 }, { "open", l_open },
	{ "lock", l_lock }, { "unlock", l_unlock }, { "touch", l_touch }, { NULL, NULL },
};

int luaopen_ufgsys(lua_State *L)
{
	luaL_newlib(L, funcs);
	return 1;
}
