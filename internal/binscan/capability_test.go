package binscan

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

func TestCapabilityCombos(t *testing.T) {
	data := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0},
		[]byte("VirtualAlloc WriteProcessMemory CreateRemoteThread socket connect execve fork IsDebuggerPresent CheckRemoteDebuggerPresent")...)
	findings := Scan("/tmp/x", data, 0o755, int64(len(data)))
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{"binary/capability-process-injection", "binary/capability-network-exec"} {
		if !rules[want] {
			t.Errorf("missing %s in %v", want, rules)
		}
	}
}

func makePE(t *testing.T, sectionName string, payload []byte, chars uint32) []byte {
	t.Helper()
	data := make([]byte, 0x200+len(payload))
	data[0] = 'M'
	data[1] = 'Z'
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x80)
	copy(data[0x80:0x84], "PE\x00\x00")
	coff := 0x84
	binary.LittleEndian.PutUint16(data[coff+2:coff+4], 1) // num sections
	binary.LittleEndian.PutUint16(data[coff+16:coff+18], 0)
	sec := coff + 20
	copy(data[sec:sec+8], sectionName)
	binary.LittleEndian.PutUint32(data[sec+16:sec+20], uint32(len(payload)))
	binary.LittleEndian.PutUint32(data[sec+20:sec+24], 0x200)
	binary.LittleEndian.PutUint32(data[sec+36:sec+40], chars)
	copy(data[0x200:], payload)
	return data
}

func TestPEPackedSection(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	payload := make([]byte, 8192)
	_, _ = rng.Read(payload)
	data := makePE(t, ".packed", payload, 0x40000040)
	findings := Scan("C:\\evil.exe", data, 0o755, int64(len(data)))
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	if !rules["binary/packed-section"] {
		t.Fatalf("missing packed-section: %+v", findings)
	}
}

func TestPEWritableExecutableSection(t *testing.T) {
	data := makePE(t, ".text", []byte("hello world hello world hello world"), 0xC0000000)
	findings := Scan("x.exe", data, 0o755, int64(len(data)))
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	if !rules["binary/writable-executable-section"] {
		t.Fatalf("missing writable-exec section: %+v", findings)
	}
}
