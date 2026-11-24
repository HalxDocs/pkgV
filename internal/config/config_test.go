package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseByteSize(t *testing.T) {
	cases := map[string]int64{"2MiB": 2 << 20, "512KB": 512 << 10, "1024": 1024, "1GiB": 1 << 30, "10b": 10}
	for in, want := range cases {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("%s=%d,%v want %d", in, got, err, want)
		}
	}
	if _, err := ParseByteSize("nope"); err == nil {
		t.Fatal("expected error")
	}
}

