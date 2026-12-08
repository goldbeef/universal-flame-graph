//go:build linux

// Command godemo runs one of the Go demos for ufg's builtin flame graphs (see README.md).
// Every demo has fixed call chains and a known 2:1 answer, and runs until killed.
//
// Usage: godemo oncpu|offcpu|wake|lock|pagefault|chan
//
// The demo functions are marked //go:noinline so that each one stays a frame. Goroutines that do
// the work are locked to their own OS thread and give it a name, so each shows as a thread in the
// graphs. Blocking goes through real system calls (nanosleep, read on a pipe, flock): a goroutine
// that blocks in the Go scheduler instead (time.Sleep, channels, sync.Mutex) parks without its
// thread, and the thread sleeps in runtime code, without the goroutine's frames. The chan demo
// shows that case.
package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func init() {
	// Keep the main goroutine on the main thread, so no demo goroutine runs there. The main thread
	// keeps the process's name (godemo); naming it would rename the process.
	runtime.LockOSThread()
}

func main() {
	demos := map[string]func(){
		"oncpu":     onCPU,
		"offcpu":    offCPU,
		"wake":      wake,
		"lock":      lock,
		"pagefault": pageFault,
		"chan":      chanDemo,
	}
	if len(os.Args) != 2 || demos[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: godemo oncpu|offcpu|wake|lock|pagefault|chan")
		os.Exit(2)
	}
	demos[os.Args[1]]() // starts the demo's threads
	select {}
}

// start runs f in a new goroutine, locked for good to its own OS thread, and names that thread
// (as shown in /proc/<pid>/task/<tid>/comm, at most 15 characters).
func start(name string, f func()) {
	go func() {
		runtime.LockOSThread()
		b := append([]byte(name), 0)
		const prSetName = 15
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetName, uintptr(unsafe.Pointer(&b[0])), 0); errno != 0 {
			panic(errno)
		}
		f()
	}()
}

// sleepMs blocks the thread in the nanosleep system call. (time.Sleep would park the goroutine in
// the Go scheduler instead.)
func sleepMs(ms int) {
	ts := syscall.NsecToTimespec(int64(ms) * 1e6)
	for {
		err := syscall.Nanosleep(&ts, &ts)
		if err != syscall.EINTR {
			check(err)
			return
		}
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
