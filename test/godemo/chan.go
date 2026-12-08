//go:build linux

package main

import "time"

// What blocking in the Go scheduler looks like: a consumer goroutine waits on a channel that a
// producer feeds every 60ms (time.Sleep). Neither goroutine blocks its thread: the goroutine is
// parked, and the thread that ran it looks for other work and then sleeps in the runtime (a futex
// in runtime.futexsleep, or epoll in the netpoller). An off-CPU graph therefore shows runtime
// frames (runtime.mstart, runtime.schedule, runtime.findRunnable, runtime.stopm, ...) and not
// chanConsume or chanProduce. To see where goroutines wait, use Go's own block profile
// (runtime.SetBlockProfileRate, pprof), or a uprobe on the code of interest.

//go:noinline
func chanProduce(c chan<- int) {
	for i := 0; ; i++ {
		time.Sleep(60 * time.Millisecond)
		c <- i
	}
}

//go:noinline
func chanConsume(c <-chan int) {
	for v := range c {
		sink += uint64(v)
	}
}

func chanDemo() {
	c := make(chan int)
	go chanProduce(c)
	go chanConsume(c)
}
