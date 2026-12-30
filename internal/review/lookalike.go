package review

import "strings"

const (
	lookalikeTypo       = "typo"
	lookalikeSwap       = "character_swap"
	lookalikeAddedWords = "added_words"
	lookalikeSameLabel  = "same_label"
)

// ClassifyLookalike compares a candidate domain with one owned domain.
// It returns a match kind or an empty string when the names are not similar
// under the documented rules.
func ClassifyLookalike(candidate, owned string) string {
	if candidate == owned {
		return ""
	}
	candLabel := BrandLabel(candidate)
	ownedLabel := BrandLabel(owned)
	if candLabel == "" || ownedLabel == "" {
		return ""
	}
	if candLabel == ownedLabel {
		return lookalikeSameLabel
	}
	if isAdjacentTransposition(candLabel, ownedLabel) {
		return lookalikeSwap
	}
	if d := levenshtein(candLabel, ownedLabel); d >= 1 && d <= 2 {
		return lookalikeTypo
	}
	if hasAddedWords(candLabel, ownedLabel) {
		return lookalikeAddedWords
	}
	return ""
}

func bestLookalikeMatch(candidate string, owned []string) (kind, matched string) {
	rank := map[string]int{
		lookalikeSwap:       4,
		lookalikeTypo:       3,
		lookalikeSameLabel:  2,
		lookalikeAddedWords: 1,
	}
	best := 0
	for _, domain := range owned {
		k := ClassifyLookalike(candidate, domain)
		if k == "" {
			continue
		}
		if rank[k] > best {
			best = rank[k]
			kind = k
			matched = domain
		}
	}
	return kind, matched
}

func isAdjacentTransposition(a, b string) bool {
	if len(a) != len(b) || a == b {
		return false
	}
	diff := -1
	for i := 0; i < len(a); i++ {
		if a[i] == b[i] {
			continue
		}
		if diff == -1 {
			diff = i
			continue
		}
		if i != diff+1 {
			return false
		}
		return a[diff] == b[i] && a[i] == b[diff] && a[i+1:] == b[i+1:]
	}
	return false
}

func hasAddedWords(candidate, brand string) bool {
	if brand == "" || candidate == brand {
		return false
	}
	parts := strings.Split(candidate, "-")
	for _, part := range parts {
		if part == brand {
			return true
		}
	}
	if strings.HasPrefix(candidate, brand) && len(candidate) > len(brand) {
		return true
	}
	if strings.HasSuffix(candidate, brand) && len(candidate) > len(brand) {
		return true
	}
	return false
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			curr[j] = min(del, ins, sub)
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}
