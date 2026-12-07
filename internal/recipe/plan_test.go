package recipe

import (
	"strings"
	"testing"
)

// TestPlan holds description → expected recipe cases. want "?" means several candidates and no pick;
// "" means no match at all.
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
		"slow fsync in the database":      "fsync-latency",
		"who keeps allocating memory":     "malloc-bytes",
		"direct reclaim stalls":           "direct-reclaim",
		"too many context switches":       "context-switches",
		"high cpu usage":                  "cpu",
		"threads are blocked waiting":     "offcpu",
		"who wakes this thread":           "wakeup",
		"cache misses":                    "cache-misses",
		"slow syscalls":                   "syscall-latency",
		// only generic words (卡顿 stall, 慢 slow, 延迟 latency): no pick; leave it to the model or a rephrase
		"数据库提交时偶尔卡顿": "",
		"it is slow": "",
		"接口延迟高":      "",
		"今天天气不错":     "",
		// negated clauses take no part ("CPU 不高", "CPU is not high", says the CPU is not the problem)
		"服务偶尔很慢，CPU 不高，怀疑在等磁盘":                                "?",
		"进程 CPU 不高但吞吐上不去":                                     "",
		"不是 CPU 的问题，是磁盘慢":                                     "?",
		"CPU 占用不高，但是锁竞争严重":                                    "futex-wait",
		"cpu usage is not high, but there is lock contention": "futex-wait",
		"cpu 不太高，缺页太多":                                        "page-faults",
		// not negation: the negator is not followed by a judgement word, or it is an A-not-A question
		"进程经常处于不可中断状态，磁盘 IO 延迟高": "block-io-latency",
		"是不是锁竞争的问题":              "futex-wait",
		"cpu 高不高":                "cpu",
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

func TestNegatedClause(t *testing.T) {
	for c, want := range map[string]bool{
		"cpu 不高": true, "cpu 占用不太高": true, "没那么多": true, "不是很严重": true, "不是 cpu 的问题": true,
		"磁盘没有瓶颈": true, "cpu is not high": true, "cpu isn't the bottleneck": true,
		"线程停在磁盘读写上不动": false, "不可中断": false, "吞吐上不去": false, "是不是锁的问题": false,
		"慢不慢": false, "有没有瓶颈": false, "no frame pointers": false, "cpu 很高": false,
	} {
		if got := negatedClause(c); got != want {
			t.Errorf("negatedClause(%q) = %v, want %v", c, got, want)
		}
	}
	if _, ignored := dropNegated("服务很慢，cpu 不高，怀疑在等磁盘"); len(ignored) != 1 || ignored[0] != "cpu 不高" {
		t.Errorf("ignored %q", ignored)
	}
}

// Search has no threshold: single characters and generic words find recipes too (the threshold only
// decides whether ufg plan picks for the user).
func TestSearchNoThreshold(t *testing.T) {
	for q, want := range map[string]string{"锁": "futex-wait", "慢": "", "缺页": "page-faults", "cpu 不高": ""} {
		var names []string
		for _, c := range Search(q) {
			names = append(names, c.Recipe.Name)
		}
		if want == "" {
			continue
		}
		if len(names) == 0 || names[0] != want {
			t.Errorf("Search(%q) = %v, want %s first", q, names, want)
		}
	}
	if got := Search("慢"); len(got) == 0 {
		t.Error("a generic word should still list recipes in search")
	}
	if got := Search("cpu 不高"); len(got) != 0 {
		t.Errorf("negated clauses do not match in search either: %v", got)
	}
	if p := PlanFor("锁"); p.Chosen != nil || len(p.Candidates) != 0 {
		t.Errorf("ufg plan keeps its threshold: %+v", p)
	}
}
