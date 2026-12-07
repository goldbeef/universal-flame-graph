package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"ufg/internal/planner"
)

// efforts are the values --llm-effort accepts (reasoning_effort of OpenAI reasoning models).
var efforts = []string{"minimal", "low", "medium", "high"}

const effortHelp = "reasoning effort for reasoning models such as gpt-5: minimal|low|medium|high (default: $UFG_LLM_EFFORT, else the server's default, medium for gpt-5). Lower is faster and cheaper"

// applyEffort sets --llm-effort on the client (keeping UFG_LLM_EFFORT when the flag is empty).
func applyEffort(c *planner.Client, flagValue string) error {
	if flagValue != "" {
		c.Effort = flagValue
	}
	if c.Effort == "" {
		return nil
	}
	for _, e := range efforts {
		if c.Effort == e {
			return nil
		}
	}
	return fmt.Errorf("--llm-effort %q: want one of %s", c.Effort, strings.Join(efforts, ", "))
}

// waiter shows how long we have been waiting for the model (one line refreshed every second on a
// terminal; nothing otherwise).
type waiter struct {
	w        io.Writer
	terminal bool
	mu       sync.Mutex
	stop     chan struct{}
	done     chan struct{}
}

func newWaiter(f *os.File) *waiter { return &waiter{w: f, terminal: isTerminal(f)} }

// start shows label (e.g. "[2] waiting for gpt-5") followed by the seconds elapsed.
func (wt *waiter) start(label string) {
	wt.end()
	if !wt.terminal {
		return
	}
	wt.mu.Lock()
	wt.stop, wt.done = make(chan struct{}), make(chan struct{})
	stop, done := wt.stop, wt.done
	wt.mu.Unlock()
	go func() {
		defer close(done)
		t0 := time.Now()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			fmt.Fprintf(wt.w, "\r\033[K  %s… %ds", label, int(time.Since(t0).Seconds()))
			select {
			case <-stop:
				fmt.Fprint(wt.w, "\r\033[K")
				return
			case <-tick.C:
			}
		}
	}()
}

// end stops the display and clears the line.
func (wt *waiter) end() {
	wt.mu.Lock()
	stop, done := wt.stop, wt.done
	wt.stop, wt.done = nil, nil
	wt.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
}

// planProgress writes planning progress to stderr: per round, the model time, tokens and tools called.
func planProgress(model string) func(planner.ProgressEvent) {
	wt := newWaiter(os.Stderr)
	return func(e planner.ProgressEvent) {
		switch e.Phase {
		case planner.PhaseWaiting:
			wt.start(fmt.Sprintf("[%d] waiting for %s", e.Round, model))
		case planner.PhaseReply:
			wt.end()
			fmt.Fprintf(os.Stderr, "  [%d] %s %.1fs, %d+%d tokens → %s\n", e.Round, model, e.Elapsed.Seconds(),
				e.Usage.Prompt, e.Usage.Completion, strings.Join(e.Calls, ", "))
		case planner.PhaseFailed:
			wt.end()
		case planner.PhaseTools:
			if e.Elapsed >= 500*time.Millisecond {
				fmt.Fprintf(os.Stderr, "      tools took %.1fs\n", e.Elapsed.Seconds())
			}
		}
	}
}
