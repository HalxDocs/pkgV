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
