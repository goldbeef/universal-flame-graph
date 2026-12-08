// The TypeScript demos for ufg's builtin flame graphs (see README.md). Every demo has fixed call
// chains and a known 2:1 answer, and runs until killed.
//
// Usage: node --perf-basic-prof --interpreted-frames-native-stack --no-turbo-inlining \
//          --no-maglev-inlining tsdemo.ts oncpu|offcpu|wake|lock|pagefault
//
// Node 24 runs .ts files directly (type stripping), so there is no build step.
// --perf-basic-prof writes /tmp/perf-<pid>.map, the names of V8's generated code, which ufg reads;
// --interpreted-frames-native-stack gives interpreted functions a frame of their own (otherwise they
// all show as the interpreter); turning inlining off keeps each demo function a frame.
//
// Each demo runs in worker threads, which are real OS threads named after the worker. Blocking uses
// Atomics.wait on a SharedArrayBuffer, which blocks the thread in a futex; Atomics.notify wakes it.
// (Promises and timers do not block a thread: an awaiting async function is not on any stack, and
// the thread waits in libuv's epoll_wait. See the README.)
import { Worker, isMainThread, workerData } from "node:worker_threads";

type Role =
	| "worker" | "sleeper" | "reader" | "waker-a" | "waker-b" | "holder" | "waiter" | "toucher";

interface Data {
	role: Role;
	shared: SharedArrayBuffer;
}

// --- blocking primitives on a shared Int32Array

function sleepMs(ms: number): void {
	const cell = new Int32Array(new SharedArrayBuffer(4));
	Atomics.wait(cell, 0, 0, ms); // nobody notifies: blocks for ms
}

// A counting semaphore in one cell.
function semWait(s: Int32Array, i: number): void {
	for (;;) {
		const v = Atomics.load(s, i);
		if (v > 0) {
			if (Atomics.compareExchange(s, i, v, v - 1) === v) return;
			continue;
		}
		Atomics.wait(s, i, 0);
	}
}

function semPost(s: Int32Array, i: number): void {
	Atomics.add(s, i, 1);
	Atomics.notify(s, i, 1);
}

// A mutex in one cell: 0 free, 1 taken.
function mutexLock(s: Int32Array, i: number): void {
	while (Atomics.compareExchange(s, i, 0, 1) !== 0) {
		Atomics.wait(s, i, 1);
	}
}

function mutexUnlock(s: Int32Array, i: number): void {
	Atomics.store(s, i, 0);
	Atomics.notify(s, i, 1);
}

// --- on-CPU: pathA does 2 units of work and pathB 1, so pathA should take 2/3 of the samples.

const UNIT = 2_000_000;
let sink = 0;

function spin(n: number): number {
	let x = n | 0;
	for (let i = 0; i < n; i++) {
		x = (Math.imul(x, 1103515245) + i) | 0;
	}
	return x;
}

function pathALeaf(): number { return spin(2 * UNIT); }
function pathAMiddle(): number { return pathALeaf(); }
function pathAOuter(): number { return pathAMiddle(); }
function pathBLeaf(): number { return spin(UNIT); }
function pathBMiddle(): number { return pathBLeaf(); }
function pathBOuter(): number { return pathBMiddle(); }

function workerLoop(): void {
	for (;;) {
		sink ^= pathAOuter();
		sink ^= pathBOuter();
	}
}

// --- off-CPU: ts-sleeper sleeps 60ms under sleepA and 30ms under sleepB.

function sleepAInner(): void { sleepMs(60); }
function sleepAOuter(): void { sleepAInner(); }
function sleepBInner(): void { sleepMs(30); }
function sleepBOuter(): void { sleepBInner(); }

function sleeperLoop(): void {
	for (;;) {
		sleepAOuter();
		sleepBOuter();
	}
}

// --- wakeup and off-wake: ts-reader waits in turn on two semaphores. ts-waker-a posts the first
// after sleeping 60ms, ts-waker-b the second after 30ms; each starts its sleep when the reader posts
// it a token.

const TOKEN_A = 0, TOKEN_B = 1, WAKE_A = 2, WAKE_B = 3, LOCK = 4;

function readerAWait(s: Int32Array): void { semWait(s, WAKE_A); }
function readerBWait(s: Int32Array): void { semWait(s, WAKE_B); }

function readerLoop(s: Int32Array): void {
	for (;;) {
		semPost(s, TOKEN_A);
		readerAWait(s);
		semPost(s, TOKEN_B);
		readerBWait(s);
	}
}

function wakerANotify(s: Int32Array): void { semPost(s, WAKE_A); }
function wakerBNotify(s: Int32Array): void { semPost(s, WAKE_B); }

function wakerALoop(s: Int32Array): void {
	for (;;) {
		semWait(s, TOKEN_A);
		sleepMs(60);
		wakerANotify(s);
	}
}

function wakerBLoop(s: Int32Array): void {
	for (;;) {
		semWait(s, TOKEN_B);
		sleepMs(30);
		wakerBNotify(s);
	}
}

// --- lock contention: ts-holder holds the mutex for 60ms under holdA and 30ms under holdB, with a
// 2ms gap after each; ts-waiter takes and releases it in a loop.

function holderUnlockA(s: Int32Array): void { mutexUnlock(s, LOCK); }
function holderUnlockB(s: Int32Array): void { mutexUnlock(s, LOCK); }

function holdA(s: Int32Array): void {
	mutexLock(s, LOCK);
	sleepMs(60);
	holderUnlockA(s);
}

function holdB(s: Int32Array): void {
	mutexLock(s, LOCK);
	sleepMs(30);
	holderUnlockB(s);
}

function holderLoop(s: Int32Array): void {
	for (;;) {
		holdA(s);
		sleepMs(2);
		holdB(s);
		sleepMs(2);
	}
}

function waiterLock(s: Int32Array): void {
	mutexLock(s, LOCK);
	mutexUnlock(s, LOCK);
}

function waiterLoop(s: Int32Array): void {
	for (;;) {
		waiterLock(s);
	}
}

// --- page faults (minor): a resizable ArrayBuffer reserves address space; each round grows it,
// writes one byte per page, and shrinks it to 0, which gives the pages back to the kernel. So every
// write faults. minorA touches 2N pages per round and minorB N.

const PAGE = 4096;
const PAGES = 256;
const region = new ArrayBuffer(0, { maxByteLength: 2 * PAGES * PAGE });

function touch(n: number): void {
	region.resize(n * PAGE);
	const bytes = new Uint8Array(region);
	for (let i = 0; i < n * PAGE; i += PAGE) {
		bytes[i] = 1;
	}
	region.resize(0);
}

function minorATouch(): void { touch(2 * PAGES); }
function minorAOuter(): void { minorATouch(); }
function minorBTouch(): void { touch(PAGES); }
function minorBOuter(): void { minorBTouch(); }

function toucherLoop(): void {
	for (;;) {
		minorAOuter();
		minorBOuter();
		sleepMs(1);
	}
}

// --- main thread: start the demo's workers; each worker runs one role

const roles: Record<string, Role[]> = {
	oncpu: ["worker"],
	offcpu: ["sleeper"],
	wake: ["waker-a", "waker-b", "reader"],
	lock: ["holder", "waiter"],
	pagefault: ["toucher"],
};

function runRole(d: Data): void {
	const s = new Int32Array(d.shared);
	switch (d.role) {
		case "worker": return workerLoop();
		case "sleeper": return sleeperLoop();
		case "reader": return readerLoop(s);
		case "waker-a": return wakerALoop(s);
		case "waker-b": return wakerBLoop(s);
		case "holder": return holderLoop(s);
		case "waiter": return waiterLoop(s);
		case "toucher": return toucherLoop();
	}
}

if (isMainThread) {
	const demo = process.argv[2];
	if (!roles[demo]) {
		console.error("usage: node [flags] tsdemo.ts " + Object.keys(roles).join("|"));
		process.exit(2);
	}
	const shared = new SharedArrayBuffer(8 * 4);
	for (const role of roles[demo]) {
		new Worker(new URL(import.meta.url), { name: "ts-" + role, workerData: { role, shared } satisfies Data });
		if (role === "holder") sleepMs(50); // let the holder start and take the lock first
	}
} else {
	runRole(workerData as Data);
}
