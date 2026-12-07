package recipe

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Candidate 是规划结果中的一个配方。
type Candidate struct {
	Recipe   *Recipe
	Score    float64
	Matched  []string // 命中的关键词
	specific bool     // 至少命中一个具体（非泛泛）的关键词
}

// genericWords 是几乎对每个性能问题都成立的词：它们只说明「有问题」，不说明是哪类问题。
// 命中时只算一半分，并且单凭它们不会直接选中配方（例如「数据库提交时偶尔卡顿」不应因为
// 「卡顿」就选中内存回收）。
var genericWords = map[string]bool{
	"慢": true, "卡": true, "卡顿": true, "卡住": true, "停顿": true, "延迟": true, "耗时": true, "等待": true,
	"高": true, "性能": true, "热点": true, "负载": true, "占用": true, "增长": true,
	"slow": true, "latency": true, "stall": true, "wait": true, "hot": true, "perf": true, "growth": true,
}

// Plan 是 RecipePlanner 的结果：把一句描述匹配到配方（不依赖大模型，DESIGN §9.4）。
type Plan struct {
	// Chosen 非空表示有一个配方明显胜出；否则看 Candidates（可能为空：完全没命中）。
	Chosen     *Candidate
	Candidates []Candidate // 按分数从高到低，最多 3 个
	Ignored    []string    // 因为否定（如「CPU 不高」）没有参与匹配的小句
	all        []Candidate // 命中任何关键词的配方（不设分数线），按分数排序
}

// Search 返回命中任何关键词的全部配方，按分数排序。与 PlanFor 不同，没有分数线：
// 搜索是用户（或模型）主动查找，「锁」这样的单字也应当找到 futex-wait；分数线只用来
// 决定 ufg plan 是否替用户选配方。
func Search(text string) []Candidate { return PlanFor(text).all }

const (
	asciiWordWeight = 2   // 一个英文词约等于两个汉字的信息量
	minScore        = 2   // 低于它视为没有命中
	leadRatio       = 1.5 // 第一名至少是第二名的这么多倍才直接选中
	maxCandidates   = 3
)

// PlanFor 按关键词给每个配方打分并选择。
//
// 中文关键词按子串匹配，分数是字数（越长越具体）；英文关键词按单词匹配（不少于 4 个字母的
// 词允许词尾变化，如 retransmits 匹配 retransmit），每个词 2 分。配方名中的单词也算关键词。
// 泛泛的词（genericWords）只算一半，并且最高分的配方至少命中一个具体的关键词才直接选中。
// 否定的小句（「CPU 不高」「不是锁的问题」，见 negation.go）先去掉，不参与匹配。
func PlanFor(text string) Plan {
	text, ignored := dropNegated(strings.ToLower(text))
	words := asciiWords(text)
	var cands []Candidate
	for _, r := range all {
		c := Candidate{Recipe: r}
		seen := map[string]bool{}
		kws := append([]string{}, r.Keywords...)
		kws = append(kws, strings.Split(r.Name, "-")...)
		for _, kw := range kws {
			kw = strings.ToLower(strings.TrimSpace(kw))
			if kw == "" || seen[kw] {
				continue
			}
			seen[kw] = true
			if s := keywordScore(kw, text, words); s > 0 {
				if genericWords[kw] {
					s /= 2
				} else {
					c.specific = true
				}
				c.Score += s
				c.Matched = append(c.Matched, kw)
			}
		}
		if c.Score > 0 {
			cands = append(cands, c)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Score != cands[j].Score {
			return cands[i].Score > cands[j].Score
		}
		return cands[i].Recipe.Name < cands[j].Recipe.Name
	})
	all := cands
	cands = nil
	for _, c := range all {
		if c.Score >= minScore {
			cands = append(cands, c)
		}
	}
	if len(cands) > maxCandidates {
		cands = cands[:maxCandidates]
	}
	p := Plan{Candidates: cands, Ignored: ignored, all: all}
	if len(cands) > 0 && cands[0].specific && (len(cands) == 1 || cands[0].Score >= leadRatio*cands[1].Score) {
		p.Chosen = &cands[0]
	}
	return p
}

func keywordScore(kw, text string, words []string) float64 {
	if isASCII(kw) {
		kwWords := asciiWords(kw)
		if len(kwWords) == 0 {
			return 0
		}
		// 多词关键词（如 page fault）要求连续出现。
		for i := 0; i+len(kwWords) <= len(words); i++ {
			ok := true
			for j, w := range kwWords {
				if !wordMatches(words[i+j], w) {
					ok = false
					break
				}
			}
			if ok {
				return float64(asciiWordWeight * len(kwWords))
			}
		}
		return 0
	}
	if strings.Contains(text, kw) {
		return float64(utf8.RuneCountInString(kw))
	}
	return 0
}

// wordMatches：完全相同，或关键词不少于 4 个字母且是该词的前缀、多出的部分不超过 4 个字母
// （retransmits ≈ retransmit，faults ≈ fault，contended ≈ contend）。拼写变了的不算：
// retransmission 不以 retransmit 开头。
func wordMatches(word, kw string) bool {
	if word == kw {
		return true
	}
	return len(kw) >= 4 && strings.HasPrefix(word, kw) && len(word)-len(kw) <= 4
}

// asciiWords 取出文本中的英文单词与数字（小写），中文等其他字符作为分隔。
func asciiWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r > unicode.MaxASCII || !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '/')
	})
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}
