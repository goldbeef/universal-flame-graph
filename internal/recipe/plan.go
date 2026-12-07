package recipe

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Candidate 是规划结果中的一个配方。
type Candidate struct {
	Recipe  *Recipe
	Score   float64
	Matched []string // 命中的关键词
}

// Plan 是 RecipePlanner 的结果：把一句描述匹配到配方（不依赖大模型，DESIGN §9.4）。
type Plan struct {
	// Chosen 非空表示有一个配方明显胜出；否则看 Candidates（可能为空：完全没命中）。
	Chosen     *Candidate
	Candidates []Candidate // 按分数从高到低，最多 3 个
	all        []Candidate
}

// Search 返回描述命中的全部配方（不截断），按分数排序。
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
func PlanFor(text string) Plan {
	text = strings.ToLower(text)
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
				c.Score += s
				c.Matched = append(c.Matched, kw)
			}
		}
		if c.Score >= minScore {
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
	if len(cands) > maxCandidates {
		cands = cands[:maxCandidates]
	}
	p := Plan{Candidates: cands, all: all}
	if len(cands) == 1 || (len(cands) > 1 && cands[0].Score >= leadRatio*cands[1].Score) {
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

// wordMatches：完全相同，或关键词不少于 4 个字母且是该词的前缀、多出的部分不超过 3 个字母
// （retransmits / retransmission ≈ retransmit，faults ≈ fault）。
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
