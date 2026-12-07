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

// efforts 是 --llm-effort 接受的值（OpenAI 推理模型的 reasoning_effort）。
var efforts = []string{"minimal", "low", "medium", "high"}

const effortHelp = "reasoning effort for reasoning models such as gpt-5: minimal|low|medium|high (default: $UFG_LLM_EFFORT, else the server's default, medium for gpt-5). Lower is faster and cheaper"

// applyEffort 把 --llm-effort（为空时保留 UFG_LLM_EFFORT）设到客户端上。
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

// waiter 在等模型时显示已经等了多久（终端上每秒刷新一行；不是终端时不显示）。
type waiter struct {
	w        io.Writer
	terminal bool
	mu       sync.Mutex
	stop     chan struct{}
	done     chan struct{}
}

func newWaiter(f *os.File) *waiter { return &waiter{w: f, terminal: isTerminal(f)} }

// start 开始显示 label（例如 "[2] waiting for gpt-5"）后面的秒数。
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

// end 停止显示并清掉那一行。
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

// planProgress 把规划的进度写到 stderr：每一轮模型的耗时、token、调用了哪些工具。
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
