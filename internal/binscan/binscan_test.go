package binscan

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestDetectKind(t *testing.T) {
	if DetectKind([]byte{0x7f, 'E', 'L', 'F', 2}) != KindELF {
		t.Fatal("elf")
	}
	if DetectKind([]byte{'M', 'Z', 0x90}) != KindPE {
		t.Fatal("pe")
	}
	if DetectKind([]byte("#!/bin/sh\n")) != KindScript {
		t.Fatal("script")
	}
	if DetectKind([]byte("plain text\n")) != KindNotBinary {
		t.Fatal("text")
	}
}

func TestStringsAndEntropy(t *testing.T) {
	got := Strings([]byte("\x00hello world\x00short\x00a longer string here\x00"), 6)
	joined := strings.Join(got, "|")
	if !strings.Contains(joined, "hello world") {
		t.Fatalf("strings: %v", got)
	}
	if Entropy(bytes.Repeat([]byte("a"), 100)) != 0 {
		t.Fatal("entropy of constant bytes should be 0")
	}
	buf := make([]byte, 4096)
	_, _ = rand.Read(buf)
	if Entropy(buf) < 6.5 {
		t.Fatalf("random entropy too low: %f", Entropy(buf))
	}
}

func TestScanFindsMinerString(t *testing.T) {
	data := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, []byte("... xmrig stratum+tcp://pool.example.com:3333 ...")...)
	findings := Scan("/tmp/evil-miner", data, 0o755, int64(len(data)))
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	if !rules["binary/miner-pool"] {
		t.Fatalf("missing miner-pool: %+v", findings)
	}
	if !rules["binary/temp-executable"] {
		t.Fatalf("missing temp-executable: %+v", findings)
	}
}

func TestScanIgnoresText(t *testing.T) {
	if findings := Scan("x.txt", []byte("just some text xmrig"), 0o644, 21); len(findings) != 0 {
		t.Fatalf("text should not be binary-scanned: %+v", findings)
	}
}
