package review

import "testing"

func TestClassifyLookalike(t *testing.T) {
	tests := []struct {
		name      string
		candidate string
		owned     string
		want      string
	}{
		{name: "identical", candidate: "northwind.example", owned: "northwind.example", want: ""},
		{name: "substitution typo", candidate: "northw1nd.example", owned: "northwind.example", want: lookalikeTypo},
		{name: "missing letter", candidate: "northwnd.example", owned: "northwind.example", want: lookalikeTypo},
		{name: "adjacent swap", candidate: "northwnid.example", owned: "northwind.example", want: lookalikeSwap},
		{name: "hyphenated extra word", candidate: "northwind-login.test", owned: "northwind.example", want: lookalikeAddedWords},
		{name: "prefixed brand", candidate: "login-northwind.example", owned: "northwind.example", want: lookalikeAddedWords},
		{name: "same label other suffix", candidate: "northwind.invalid", owned: "northwind.example", want: lookalikeSameLabel},
		{name: "unrelated", candidate: "unrelated-vendor.example", owned: "northwind.example", want: ""},
		{name: "distance three", candidate: "n0rthw1ndx.example", owned: "northwind.example", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyLookalike(tt.candidate, tt.owned)
			if got != tt.want {
				t.Fatalf("ClassifyLookalike(%q, %q) = %q, want %q", tt.candidate, tt.owned, got, tt.want)
			}
		})
	}
}

func TestLevenshteinAndTransposition(t *testing.T) {
	tests := []struct {
		a, b string
		dist int
		swap bool
	}{
		{a: "northwind", b: "northwind", dist: 0, swap: false},
		{a: "northw1nd", b: "northwind", dist: 1, swap: false},
		{a: "northwnid", b: "northwind", dist: 2, swap: true},
		{a: "abcd", b: "abdc", dist: 2, swap: true},
		{a: "abcd", b: "acbd", dist: 2, swap: true},
		{a: "abcd", b: "adcb", dist: 2, swap: false},
	}
	for _, tt := range tests {
		t.Run(tt.a+"/"+tt.b, func(t *testing.T) {
			if got := levenshtein(tt.a, tt.b); got != tt.dist {
				t.Fatalf("levenshtein(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.dist)
			}
			if got := isAdjacentTransposition(tt.a, tt.b); got != tt.swap {
				t.Fatalf("isAdjacentTransposition(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.swap)
			}
		})
	}
}
