package textutil

import "math"

// ShannonEntropy returns the Shannon entropy of s in bits per byte.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	for _, count := range counts {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsLikelySecret reports whether a candidate looks random enough to be a key.
func IsLikelySecret(candidate string, minLength int, minEntropy float64) bool {
	if len(candidate) < minLength {
		return false
	}
	return ShannonEntropy(candidate) >= minEntropy
}
