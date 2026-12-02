package anomaly

import (
	"os"
	"strings"
	"testing"
)

func scan(t *testing.T, path string, data []byte, deep bool) map[string]bool {
	t.Helper()
	var mode os.FileMode = 0o644
	out := Analyze(path, data, mode, Options{Deep: deep})
	m := map[string]bool{}
	for _, f := range out {
		m[f.RuleID] = true
	}
	return m
}

func TestMagicMismatch(t *testing.T) {
	elf := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, []byte("payload")...)
	if !scan(t, "notes.txt", elf, false)["anomaly/magic-mismatch"] {
		t.Fatal("ELF in .txt not detected")
	}
	if !scan(t, "runme.md", []byte("#!/bin/sh\necho hi\n"), false)["anomaly/script-in-text-file"] {
		t.Fatal("shebang in .md not detected")
	}
	if got := scan(t, "notes.txt", []byte("plain text\n"), false); got["anomaly/magic-mismatch"] {
		t.Fatal("plain text false positive")
	}
}

func TestFilenameAnomalies(t *testing.T) {
	if !scan(t, "invoice.pdf.exe", []byte("x"), false)["anomaly/double-extension"] {
		t.Fatal("double extension not detected")
	}
	if !scan(t, "scvhost.exe", []byte("x"), false)["anomaly/system-name-lookalike"] {
		t.Fatal("scvhost lookalike not detected")
	}
	if got := scan(t, "svchost.exe", []byte("x"), false); got["anomaly/system-name-lookalike"] {
		t.Fatal("exact svchost name should not be flagged as lookalike")
	}
}

func TestDeepChecks(t *testing.T) {
	// Hidden unicode: bidi override between latin letters.
	assistant := "hel" + "\u202e" + "lo\u200bworld\u200b\u2066x"
	if !scan(t, "a.txt", []byte(assistant), true)["anomaly/hidden-unicode"] {
		t.Fatal("hidden unicode not detected")
	}
	if scan(t, "a.txt", []byte(assistant), false)["anomaly/hidden-unicode"] {
		t.Fatal("deep checks should be gated off without Deep")
	}
	// Homoglyph: Cyrillic 'а' (U+0430) inside a latin word.
	word := "p\xd0\xb0ssword" // "p" + Cyrillic а + "ssword"
	if !scan(t, "a.go", []byte("var "+word+" = 1\n"), true)["anomaly/confusable-identifier"] {
		t.Fatal("homoglyph identifier not detected")
	}
	// Bare IP:port endpoint.
	if !scan(t, "a.py", []byte("connect(('203.0.113.9', 4444))\n"), true)["anomaly/hardcoded-endpoint"] {
		t.Fatal("bare IP:port not detected")
	}
	// Oversized line.
	long := strings.Repeat("A", 5000)
	if !scan(t, "a.js", []byte(long+"\n"), true)["anomaly/oversized-line"] {
		t.Fatal("oversized line not detected")
	}
}
