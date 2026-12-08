//go:build linux

package main

import "syscall"

// Wakeup and off-wake: the gw-reader thread waits in turn on two pipes. gw-waker-a writes to the
// first after sleeping 60ms, gw-waker-b to the second after 30ms. So readerAWait should pair only
// with wakerANotify, readerBWait only with wakerBNotify, and A should take 2/3 of the time.
//
// Each waker starts its sleep when the reader hands it a token (a byte on another pipe), so the
// reader also wakes the wakers. The pipes are plain blocking pipes (syscall.Pipe2, not os.Pipe,
// which would go through the Go netpoller), so a read blocks the thread in the kernel.

type pipe struct{ r, w int }

func newPipe() pipe {
	var fds [2]int
	check(syscall.Pipe2(fds[:], syscall.O_CLOEXEC))
	return pipe{fds[0], fds[1]}
}

func (p pipe) send() {
	_, err := syscall.Write(p.w, []byte{1})
	check(err)
}

func (p pipe) recv() {
	var b [1]byte
	for {
		n, err := syscall.Read(p.r, b[:])
		if err == syscall.EINTR {
			continue
		}
		check(err)
		if n == 1 {
			return
		}
	}
}

var tokenA, tokenB, wakeA, wakeB = newPipe(), newPipe(), newPipe(), newPipe()

//go:noinline
func readerAWait() { wakeA.recv() }

//go:noinline
func readerBWait() { wakeB.recv() }

//go:noinline
func readerLoop() {
	for {
		tokenA.send()
		readerAWait()
		tokenB.send()
		readerBWait()
	}
}

//go:noinline
func wakerANotify() { wakeA.send() }

//go:noinline
func wakerBNotify() { wakeB.send() }

//go:noinline
func wakerALoop() {
	for {
		tokenA.recv()
		sleepMs(60)
		wakerANotify()
	}
}

//go:noinline
func wakerBLoop() {
	for {
		tokenB.recv()
		sleepMs(30)
		wakerBNotify()
	}
}

func wake() {
	start("gw-waker-a", wakerALoop)
	start("gw-waker-b", wakerBLoop)
	start("gw-reader", readerLoop)
}
