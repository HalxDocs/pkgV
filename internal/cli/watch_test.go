package cli

import (
	"testing"
	"time"
)

func TestDiffSnapshots(t *testing.T) {
	t0 := time.Unix(1000, 0)
	prev := map[string]fileSig{
		"a.txt": {ModTime: t0, Size: 3},
		"b.txt": {ModTime: t0, Size: 3},
		"c.txt": {ModTime: t0, Size: 3},
	}
	next := map[string]fileSig{
		"a.txt": {ModTime: t0, Size: 3},                // unchanged
		"b.txt": {ModTime: t0.Add(time.Hour), Size: 9}, // changed
		"d.txt": {ModTime: t0, Size: 1},                // new
	}
	changed, deleted := diffSnapshots(prev, next)
	if len(changed) != 2 || changed[0] != "b.txt" || changed[1] != "d.txt" {
		t.Fatalf("changed=%v", changed)
	}
	if len(deleted) != 1 || deleted[0] != "c.txt" {
		t.Fatalf("deleted=%v", deleted)
	}
}
