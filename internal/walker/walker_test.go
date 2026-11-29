package walker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSkipTopLevelAndMaxFiles(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"keep/a.txt", "keep/b.txt", "proc/evil.txt", "sys/evil.txt"} {
		full := filepath.Join(dir, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var visited []string
	_, err := Walk(context.Background(), Options{
		Root: dir, IncludeHidden: true, SkipTopLevel: []string{"proc", "sys"}, MaxFileSize: 100,
	}, func(f File) error {
		visited = append(visited, f.Rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(visited) != 2 {
		t.Fatalf("visited=%v want 2", visited)
	}

	visited = nil
	_, err = Walk(context.Background(), Options{
		Root: dir, IncludeHidden: true, MaxFileSize: 100, MaxFiles: 1,
	}, func(f File) error {
		visited = append(visited, f.Rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(visited) != 1 {
		t.Fatalf("maxfiles visited=%v want 1", visited)
	}
}
