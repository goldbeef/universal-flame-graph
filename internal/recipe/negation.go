package recipe

import (
	"strings"
	"unicode/utf8"
)

// 否定：「CPU 不高，怀疑在等磁盘」说的是 CPU 不是问题，关键词 cpu、高 不应算在 cpu 配方上。
// 关键词匹配不理解语义，这里只处理最常见的说法：把描述切成小句，否定掉的小句不参与匹配。
//
// 一个小句算否定，当且仅当：
//   - 否定词（不、没）后面（跳过「太、很、是、那么、怎么、算、有」等）紧跟评价词（高、慢、多、严重……），
//     如「不高」「不太慢」「没那么多」「不是很严重」；或
//   - 否定词之后出现「问题 / 瓶颈」，如「不是 CPU 的问题」「磁盘没有瓶颈」；
//   - 英文：not / no / isn't 等之后三个词内出现 high、slow、busy、problem、issue、bottleneck 等。
//
// 「不动」「不可中断」「上不去」这类否定词后面不是评价词，不算；正反问句（「是不是锁的问题」
// 「慢不慢」「有没有瓶颈」）是在提问，也不算。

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

// splitClauses 按标点与转折词把（已小写的）描述切成小句。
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

// negatedClause 报告小句是否在否定某个问题（见文件开头）。
func negatedClause(c string) bool {
	for _, neg := range cnNegators {
		for i := 0; ; {
			j := strings.Index(c[i:], neg)
			if j < 0 {
				break
			}
			before, rest := c[:i+j], c[i+j+len(neg):]
			i += j + len(neg)
			if aNotA(before, rest) { // 正反问句：是不是、慢不慢、有没有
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

// aNotA 报告否定词两侧是否是同一个字（X不X、X没X）。
func aNotA(before, after string) bool {
	r1, n1 := utf8.DecodeLastRuneInString(before)
	r2, n2 := utf8.DecodeRuneInString(after)
	return n1 > 0 && n2 > 0 && r1 == r2 && r1 != utf8.RuneError
}

// cnPredicateFollows：去掉开头的空白与程度词（最多三个）后，是否以评价词开头。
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

// dropNegated 去掉否定的小句，返回剩下的文本与去掉的小句。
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
