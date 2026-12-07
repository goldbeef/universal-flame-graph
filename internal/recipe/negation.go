package recipe

import (
	"strings"
	"unicode/utf8"
)

// Negation: "CPU 不高，怀疑在等磁盘" ("CPU is not high, suspect it waits on disk") says the CPU is not
// the problem, so its keywords cpu and 高 (high) must not count for the cpu recipe. Keyword matching
// does not understand meaning; this handles only the most common phrasings: the description is split
// into clauses, and negated clauses take no part in matching.
//
// A clause is negated when:
//   - a negator (不, 没) is followed (past fillers such as 太, 很, 是, 那么, 怎么, 算, 有) by a
//     judgement word (高 high, 慢 slow, 多 many, 严重 severe, ...), as in 不高, 不太慢, 没那么多,
//     不是很严重; or
//   - a negator is followed later by 问题 (problem) or 瓶颈 (bottleneck), as in 不是 CPU 的问题;
//   - in English: not / no / isn't and the like, followed within three words by high, slow, busy,
//     problem, issue, bottleneck and the like.
//
// Negators followed by something else (不动 "does not move", 不可中断 "uninterruptible", 上不去 "will
// not go up") do not count, nor do A-not-A questions (是不是锁的问题 "is it the lock", 慢不慢 "is it
// slow", 有没有瓶颈 "is there a bottleneck").

var clauseBreaks = []string{"，", ",", "。", "；", ";", "！", "!", "？", "?", "、", "\n", "但是", "但", "可是", "却", "然而", " but "}

var (
	cnNegators   = []string{"不", "没"}
	cnFillers    = []string{"太", "很", "是", "那么", "这么", "怎么", "算", "有", "特别", "十分", "那", "大"}
	cnPredicates = []string{"高", "慢", "多", "大", "严重", "频繁", "明显", "久", "长", "满", "忙", "卡", "突出"}
	cnProblems   = []string{"问题", "瓶颈"}
	enNegators   = map[string]bool{"not": true, "no": true, "never": true, "isn": true, "aren": true, "wasn": true, "doesn": true, "don": true, "didn": true}
	enPredicates = map[string]bool{"high": true, "slow": true, "busy": true, "bound": true, "heavy": true, "saturated": true, "hot": true,
		"problem": true, "issue": true, "bottleneck": true, "cause": true, "culprit": true, "much": true, "many": true}
)

// splitClauses splits a (lowercased) description into clauses at punctuation and words like "but".
func splitClauses(text string) []string {
	clauses := []string{text}
	for _, sep := range clauseBreaks {
		var next []string
		for _, c := range clauses {
			next = append(next, strings.Split(c, sep)...)
		}
		clauses = next
	}
	out := clauses[:0]
	for _, c := range clauses {
		if strings.TrimSpace(c) != "" {
			out = append(out, c)
		}
	}
	return out
}

// negatedClause reports whether a clause negates a problem (see the top of the file).
func negatedClause(c string) bool {
	for _, neg := range cnNegators {
		for i := 0; ; {
			j := strings.Index(c[i:], neg)
			if j < 0 {
				break
			}
			before, rest := c[:i+j], c[i+j+len(neg):]
			i += j + len(neg)
			if aNotA(before, rest) { // an A-not-A question: 是不是, 慢不慢, 有没有
				continue
			}
			if cnPredicateFollows(rest) {
				return true
			}
			for _, p := range cnProblems {
				if strings.Contains(rest, p) {
					return true
				}
			}
		}
	}
	words := asciiWords(c)
	for i, w := range words {
		if !enNegators[w] {
			continue
		}
		for k := i + 1; k < len(words) && k <= i+3; k++ {
			if enPredicates[words[k]] {
				return true
			}
		}
	}
	return false
}

// aNotA reports whether the negator sits between two identical characters (X不X, X没X).
func aNotA(before, after string) bool {
	r1, n1 := utf8.DecodeLastRuneInString(before)
	r2, n2 := utf8.DecodeRuneInString(after)
	return n1 > 0 && n2 > 0 && r1 == r2 && r1 != utf8.RuneError
}

// cnPredicateFollows: after leading spaces and up to three fillers, does a judgement word follow?
func cnPredicateFollows(s string) bool {
	for n := 0; ; n++ {
		s = strings.TrimLeft(s, " \t")
		for _, p := range cnPredicates {
			if strings.HasPrefix(s, p) {
				return true
			}
		}
		if n == 3 {
			return false
		}
		trimmed := false
		for _, f := range cnFillers {
			if strings.HasPrefix(s, f) {
				s = s[len(f):]
				trimmed = true
				break
			}
		}
		if !trimmed {
			return false
		}
	}
}

// dropNegated removes negated clauses, returning the rest of the text and the clauses removed.
func dropNegated(text string) (string, []string) {
	var keep, dropped []string
	for _, c := range splitClauses(text) {
		if negatedClause(c) {
			dropped = append(dropped, strings.TrimSpace(c))
		} else {
			keep = append(keep, c)
		}
	}
	if len(dropped) == 0 {
		return text, nil
	}
	return strings.Join(keep, "，"), dropped
}
