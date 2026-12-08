//go:build linux

package main

import "syscall"

// Page faults (minor): each round maps fresh anonymous memory, writes one byte per page, and unmaps
// it again, so every write faults. minorA touches 2N pages per round and minorB N, so minorA should
// take exactly 2/3 of the faults.

const pages = 256

var pageSize = syscall.Getpagesize()

//go:noinline
func touch(n int) {
	m, err := syscall.Mmap(-1, 0, n*pageSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	check(err)
	for i := 0; i < len(m); i += pageSize {
		m[i] = 1
	}
	check(syscall.Munmap(m))
}

//go:noinline
func minorATouch() { touch(2 * pages) }

//go:noinline
func minorAOuter() { minorATouch() }

//go:noinline
func minorBTouch() { touch(pages) }

//go:noinline
func minorBOuter() { minorBTouch() }

//go:noinline
func toucherLoop() {
	for {
		minorAOuter()
		minorBOuter()
		sleepMs(1)
	}
}

func pageFault() { start("g-toucher", toucherLoop) }
