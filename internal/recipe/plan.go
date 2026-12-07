package recipe

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Candidate is a recipe in a planning result.
type Candidate struct {
	Recipe   *Recipe
	Score    float64
	Matched  []string // the keywords that matched
	specific bool     // at least one specific (not generic) keyword matched
}

// genericWords fit almost any performance problem: they say there is a problem, not which kind. They
// score half, and never pick a recipe on their own (e.g. "数据库提交时偶尔卡顿", "database commits
// sometimes stall", must not pick memory reclaim just because of 卡顿, "stall").
var genericWords = map[string]bool{
	"慢": true, "卡": true, "卡顿": true, "卡住": true, "停顿": true, "延迟": true, "耗时": true, "等待": true,
	"高": true, "性能": true, "热点": true, "负载": true, "占用": true, "增长": true,
	"slow": true, "latency": true, "stall": true, "wait": true, "hot": true, "perf": true, "growth": true,
}

// Plan is the result of the RecipePlanner: a description matched to recipes (no model, DESIGN §9.4).
type Plan struct {
	// Chosen is set when one recipe clearly wins; otherwise see Candidates (empty: nothing matched).
	Chosen     *Candidate
	Candidates []Candidate // best first, at most 3
	Ignored    []string    // clauses left out of matching because they are negated (e.g. "CPU 不高")
	all        []Candidate // recipes matching any keyword (no threshold), best first
}

// Search returns every recipe that matches any keyword, best first. Unlike PlanFor there is no
// threshold: a search is the user (or the model) looking on purpose, and a single character such as
// 锁 (lock) should find futex-wait; the threshold only decides whether ufg plan picks a recipe itself.
func Search(text string) []Candidate { return PlanFor(text).all }

const (
	asciiWordWeight = 2   // an English word carries about as much as two Chinese characters
	minScore        = 2   // below this counts as no match
	leadRatio       = 1.5 // the best must beat the second by this factor to be picked
	maxCandidates   = 3
)

// PlanFor scores every recipe by keyword and picks one.
//
// Chinese keywords match as substrings and score their length in characters (longer is more
// specific); English keywords match whole words (keywords of 4+ letters allow suffixes, so
// retransmits matches retransmit), 2 points per word. The words of the recipe name count as
// keywords too. Generic words (genericWords) score half, and the best recipe must match at least
// one specific keyword to be picked. Negated clauses ("CPU 不高", "not a lock problem", see
// negation.go) are removed before matching.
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
		// multi-word keywords (such as page fault) must appear in sequence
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

// wordMatches: equal, or the keyword has 4+ letters and is a prefix of the word with at most 4 extra
// letters (retransmits ≈ retransmit, faults ≈ fault, contended ≈ contend). Changed spellings do not
// count: retransmission does not start with retransmit.
func wordMatches(word, kw string) bool {
	if word == kw {
		return true
	}
	return len(kw) >= 4 && strings.HasPrefix(word, kw) && len(word)-len(kw) <= 4
}

// asciiWords extracts the English words and numbers of the text (lowercased); other characters,
// Chinese included, separate them.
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
