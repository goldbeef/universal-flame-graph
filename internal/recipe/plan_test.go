package recipe

import (
	"strings"
	"testing"
)

// TestPlan 是「描述 → 期望配方」的用例。want 为 "?" 表示应给出多个候选而不直接选，
// "" 表示应完全没有命中。
func TestPlan(t *testing.T) {
	for text, want := range map[string]string{
		"谁在触发 TCP 重传":                     "tcp-retransmit",
		"看看是谁在触发 TCP 重传":                  "tcp-retransmit",
		"what is causing tcp retransmits": "tcp-retransmit",
		"网络丢包严重":                          "tcp-retransmit",
		"fsync 很慢":                        "fsync-latency",
		"数据库刷盘慢":                          "fsync-latency",
		"磁盘 IO 延迟高":                       "block-io-latency",
		"disk latency is high":            "block-io-latency",
		"系统调用耗时":                          "syscall-latency",
		"谁在 malloc":                       "malloc-bytes",
		"谁在分配内存":                          "malloc-bytes",
		"mmap 映射了多少内存":                    "mmap-growth",
		"锁竞争严重":                           "futex-wait",
		"mutex contention":                "futex-wait",
		"内存压力大，直接回收导致卡顿":                  "direct-reclaim",
		"缺页太多":                            "page-faults",
		"page faults":                     "page-faults",
		"程序 CPU 占用高":                      "cpu",
		"cpu 热点在哪":                        "cpu",
		"缓存未命中":                           "cache-misses",
		"上下文切换太多":                         "context-switches",
		"线程经常阻塞":                          "offcpu",
		"谁唤醒了这个线程":                        "wakeup",
		"等锁的时候谁持有锁":                       "offwake",
		"内存一直在涨":                          "?",
		"hello world":                     "",
		// 只有泛泛的词（卡顿、慢、延迟）时不选配方：交给大模型或让用户换个说法。
		"数据库提交时偶尔卡顿": "",
		"it is slow": "",
		"接口延迟高":      "",
		"今天天气不错":     "",
	} {
		p := PlanFor(text)
		var got string
		switch {
		case p.Chosen != nil:
			got = p.Chosen.Recipe.Name
		case len(p.Candidates) > 0:
			got = "?"
		}
		if got != want {
			var cs []string
			for _, c := range p.Candidates {
				cs = append(cs, c.Recipe.Name+":"+strings.Join(c.Matched, "/"))
			}
			t.Errorf("%q → %q, want %q (candidates %v)", text, got, want, cs)
		}
	}
}
