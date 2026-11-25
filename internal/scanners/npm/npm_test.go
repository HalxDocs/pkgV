package npm

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HalxDocs/pkgV/internal/scanner"
)

func TestLevenshteinAndTyposquat(t *testing.T) {
	if levenshtein("lodash", "lndash") != 1 {
		t.Fatal("levenshtein")
	}
	m, _ := closestPopular("lndash")
	if m != "lodash" {
		t.Fatalf("closest=%q", m)
	}
	if m, _ := closestPopular("lodash"); m != "" {
		t.Fatalf("legit package flagged: %q", m)
	}
	if m, _ := closestPopular("some-obscure-package-xyz"); m != "" {
		t.Fatalf("unrelated flagged: %q", m)
	}
}

