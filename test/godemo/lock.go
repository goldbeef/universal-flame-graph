//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
)

// Lock contention, with a file lock (flock): gl-holder holds the lock for 60ms under holdA and 30ms
// under holdB, with a 2ms gap after each; gl-waiter takes and releases it in a loop. So the waiter
// should be woken by holderUnlockA for 2/3 of its waiting time and by holderUnlockB for 1/3.
//
// flock blocks the thread in the kernel, so the graphs show who held the lock. sync.Mutex would
// park the goroutine in the Go scheduler instead (see the chan demo).

var holderFD, waiterFD int

func lockFile() (holder, waiter int) {
	path := fmt.Sprintf("/dev/shm/ufg-godemo-lock-%d", os.Getpid())
	f, err := os.Create(path)
	check(err)
	check(f.Close())
	// two opens, two open file descriptions: flock locks conflict between them
	holder, err = syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	check(err)
	waiter, err = syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	check(err)
	check(os.Remove(path)) // the open descriptors keep the file, and nothing is left behind
	return holder, waiter
}

func flock(fd, how int) {
	for {
		err := syscall.Flock(fd, how)
		if err != syscall.EINTR {
			check(err)
			return
		}
	}
}

//go:noinline
func holderUnlockA() { flock(holderFD, syscall.LOCK_UN) }

//go:noinline
func holderUnlockB() { flock(holderFD, syscall.LOCK_UN) }

//go:noinline
func holdA() {
	flock(holderFD, syscall.LOCK_EX)
	sleepMs(60)
	holderUnlockA()
}

//go:noinline
func holdB() {
	flock(holderFD, syscall.LOCK_EX)
	sleepMs(30)
	holderUnlockB()
}

//go:noinline
func holderLoop() {
	for {
		holdA()
		sleepMs(2)
		holdB()
		sleepMs(2)
	}
}

//go:noinline
func waiterLock() {
	flock(waiterFD, syscall.LOCK_EX)
	flock(waiterFD, syscall.LOCK_UN)
}

//go:noinline
func waiterLoop() {
	for {
		waiterLock()
	}
}

func lock() {
	holderFD, waiterFD = lockFile()
	start("gl-holder", holderLoop)
	sleepMs(5) // let the holder take the lock first
	start("gl-waiter", waiterLoop)
}
