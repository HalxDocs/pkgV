// Package binscan inspects compiled artifacts without executing them:
// file-type magic, printable strings, entropy, and known-bad indicators.
package binscan

import (
	"bytes"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/HalxDocs/pkgV/internal/model"
)

// Kind describes a detected binary format.
type Kind string

const (
	KindELF       Kind = "ELF executable/shared object"
	KindMachO     Kind = "Mach-O binary"
	KindPE        Kind = "Windows PE binary"
	KindClass     Kind = "Java class"
	KindWasm      Kind = "WebAssembly module"
	KindArchive   Kind = "ar archive"
	KindScript    Kind = "script with shebang"
	KindUnknown   Kind = "unknown binary"
	KindNotBinary Kind = "not binary"
)

// DetectKind sniffs magic bytes. data may be a prefix of the file.
func DetectKind(data []byte) Kind {
	switch {
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		return KindELF
	case bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xce}), bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xcf}),
		bytes.HasPrefix(data, []byte{0xce, 0xfa, 0xed, 0xfe}), bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(data, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return KindMachO
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return KindPE
	case bytes.HasPrefix(data, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return KindClass
	case bytes.HasPrefix(data, []byte{0x00, 'a', 's', 'm'}):
		return KindWasm
	case bytes.HasPrefix(data, []byte("!<arch>\n")):
		return KindArchive
	case bytes.HasPrefix(data, []byte("#!")):
		return KindScript
	}
	if IsBinaryData(data) {
		return KindUnknown
	}
	return KindNotBinary
}

// IsBinaryData reports whether data looks binary (NUL in the probe window).
func IsBinaryData(data []byte) bool {
	probe := data
	if len(probe) > 8192 {
		probe = probe[:8192]
	}
	return bytes.IndexByte(probe, 0) >= 0
}

// Strings returns printable ASCII runs of at least minLen bytes.
func Strings(data []byte, minLen int) []string {
	if minLen < 4 {
		minLen = 4
	}
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= minLen {
			out = append(out, string(data[start:end]))
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b <= 0x7e {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
		}
	}
	flush(len(data))
	return out
}

// UTF16Strings extracts UTF-16LE printable runs (common in Windows binaries).
func UTF16Strings(data []byte, minLen int) []string {
	if minLen < 4 {
		minLen = 4
	}
	var out []string
	var cur []uint16
	flush := func() {
		if len(cur) >= minLen {
			out = append(out, string(utf16.Decode(cur)))
		}
		cur = cur[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		u := uint16(data[i]) | uint16(data[i+1])<<8
		if u >= 0x20 && u <= 0x7e {
			cur = append(cur, u)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// Entropy returns Shannon entropy over the whole sample, in bits/byte.
func Entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var e float64
	n := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

// suspicious substrings (lower-case) -> rule id, title, severity note.
var indicators = []struct {
	needle string
	rule   string
	title  string
	sev    model.Severity
}{
	{"stratum+tcp://", "binary/miner-pool", "binary connects to a mining pool", model.SeverityCritical},
	{"xmrig", "binary/miner-tool", "binary references the xmrig miner", model.SeverityHigh},
	{"coinhive", "binary/web-miner", "binary references a web miner", model.SeverityHigh},
	{"meterpreter", "binary/meterpreter", "binary references Meterpreter", model.SeverityCritical},
	{"mimikatz", "binary/credential-theft", "binary references Mimikatz", model.SeverityCritical},
	{"sekurlsa", "binary/credential-theft", "binary references credential dumping (sekurlsa)", model.SeverityCritical},
	{"cobalt", "binary/c2-framework", "binary references a C2 framework", model.SeverityHigh},
	{"beacon", "binary/c2-beacon", "binary strings mention beaconing", model.SeverityMedium},
	{"/dev/tcp/", "binary/raw-tcp-shell", "binary contains a /dev/tcp shell pattern", model.SeverityHigh},
	{"bash -i", "binary/interactive-shell", "binary contains an interactive shell invocation", model.SeverityHigh},
	{"reverse shell", "binary/reverse-shell", "binary strings mention a reverse shell", model.SeverityHigh},
	{"downloadstring", "binary/powershell-download", "binary contains a PowerShell download cradle", model.SeverityHigh},
	{"writeprocessmemory", "binary/process-injection", "binary references WriteProcessMemory (process injection API)", model.SeverityHigh},
	{"createremotethread", "binary/process-injection", "binary references CreateRemoteThread (process injection API)", model.SeverityHigh},
	{"setwindowshookex", "binary/keylogging-hook", "binary references SetWindowsHookEx (possible keylogging)", model.SeverityMedium},
	{"getasynckeystate", "binary/keylogging", "binary references GetAsyncKeyState (possible keylogging)", model.SeverityMedium},
	{"/etc/shadow", "binary/credential-store", "binary reads /etc/shadow", model.SeverityHigh},
	{"lsass", "binary/lsass-access", "binary references LSASS credential access", model.SeverityHigh},
	{"ntds.dit", "binary/domain-creds", "binary references NTDS.dit domain credentials", model.SeverityCritical},
}

// Scan analyzes one binary blob at displayPath and returns findings.
// mode is the file mode (executable bit / setuid matter for severity).
func Scan(displayPath string, data []byte, mode uint32, size int64) []model.Finding {
	kind := DetectKind(data)
	if kind == KindNotBinary || kind == KindScript {
		return nil
	}
	var findings []model.Finding
	add := func(rule, title string, sev model.Severity, msg string) {
		findings = append(findings, model.Finding{
			RuleID: rule, Title: title, Severity: sev, Category: "binary",
			Confidence: "high", Scanner: "repo", File: filepath.ToSlash(displayPath), Message: msg,
		})
	}
	lowerPath := strings.ToLower(filepath.ToSlash(displayPath))
	inTemp := strings.Contains(lowerPath, "/tmp/") || strings.Contains(lowerPath, "/dev/shm/") || strings.Contains(lowerPath, "/var/tmp/")
	executable := mode&0o111 != 0

	if kind != KindUnknown && executable && inTemp {
		add("binary/temp-executable", "executable runs from a temporary directory", model.SeverityHigh,
			fmt.Sprintf("A %s executable in a world-writable temporary path is a classic dropper location.", kind))
	}
	if size > 0 && (mode&0o4000 != 0 || mode&0o2000 != 0) && !isKnownSetuidPath(lowerPath) {
		add("binary/setuid-executable", "setuid/setgid executable", model.SeverityMedium,
			"Setuid/setgid binary outside the well-known system set; verify it is intentional.")
	}

	ascii := Strings(data, 6)
	uni := UTF16Strings(data, 6)
	all := append(append([]string{}, ascii...), uni...)
	joined := strings.ToLower(strings.Join(all, "\n"))

	matched := map[string]bool{}
	for _, ind := range indicators {
		if matched[ind.rule] {
			continue
		}
		if strings.Contains(joined, ind.needle) {
			sev := ind.sev
			if inTemp && sev < model.SeverityHigh {
				sev = model.SeverityHigh
			}
			add(ind.rule, ind.title, sev, fmt.Sprintf("Suspicious string %q found in %s binary strings.", ind.needle, kind))
			matched[ind.rule] = true
		}
	}

	ent := Entropy(data)
	strRatio := 0.0
	if len(data) > 0 {
		strBytes := 0
		for _, s := range all {
			strBytes += len(s)
		}
		strRatio = float64(strBytes) / float64(len(data))
	}
	findings = append(findings, CapabilityFindings(filepath.ToSlash(displayPath), joined)...)
	if kind == KindPE {
		findings = append(findings, PESectionFindings(filepath.ToSlash(displayPath), data)...)
	}

	if ent >= 7.2 && strRatio < 0.08 && len(data) >= 8192 && executable {
		add("binary/packed-or-encrypted", "executable looks packed or encrypted", model.SeverityMedium,
			fmt.Sprintf("High entropy (%.1f bits/byte) with few printable strings suggests packed/encrypted code.", ent))
	}
	return findings
}

var knownSetuidNames = map[string]struct{}{
	"sudo": {}, "su": {}, "passwd": {}, "mount": {}, "umount": {}, "ping": {}, "ping6": {},
	"ssh-agent": {}, "crontab": {}, "newgrp": {}, "chfn": {}, "chsh": {}, "gpasswd": {},
	"expiry": {}, "fusermount3": {}, "ntfs-3g": {}, "pkexec": {}, "plocate": {}, "sudo.ws": {},
}

func isKnownSetuidPath(lowerPath string) bool {
	base := filepath.Base(lowerPath)
	_, ok := knownSetuidNames[base]
	return ok
}

// StringsText joins extracted strings for feeding the regex engine.
func StringsText(data []byte) []byte {
	all := Strings(data, 6)
	all = append(all, UTF16Strings(data, 6)...)
	return []byte(strings.Join(all, "\n"))
}
