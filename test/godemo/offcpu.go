//go:build linux

package main

// Off-CPU: the g-sleeper thread sleeps 60ms under sleepA and 30ms under sleepB, so sleepA should
// take 2/3 of its blocked time.

//go:noinline
func sleepAInner() { sleepMs(60) }

//go:noinline
func sleepAOuter() { sleepAInner() }

//go:noinline
func sleepBInner() { sleepMs(30) }

//go:noinline
func sleepBOuter() { sleepBInner() }

//go:noinline
func sleeperLoop() {
	for {
		sleepAOuter()
		sleepBOuter()
	}
}

func offCPU() { start("g-sleeper", sleeperLoop) }
