//go:build linux

package main

// On-CPU: pathA does 2 units of work and pathB 1, so pathA should take 2/3 of the samples.

const unit = 2_000_000

var sink uint64

//go:noinline
func spin(n int) uint64 {
	x := uint64(n)
	for i := 0; i < n; i++ {
		x = x*6364136223846793005 + uint64(i)
	}
	return x
}

//go:noinline
func pathALeaf() uint64 { return spin(2 * unit) }

//go:noinline
func pathAMiddle() uint64 { return pathALeaf() }

//go:noinline
func pathAOuter() uint64 { return pathAMiddle() }

//go:noinline
func pathBLeaf() uint64 { return spin(unit) }

//go:noinline
func pathBMiddle() uint64 { return pathBLeaf() }

//go:noinline
func pathBOuter() uint64 { return pathBMiddle() }

//go:noinline
func workerLoop() {
	for {
		sink += pathAOuter()
		sink += pathBOuter()
	}
}

func onCPU() { start("g-worker", workerLoop) }
