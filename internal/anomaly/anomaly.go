// Package anomaly is pkgV's deep-research pass: it looks for things that
// are statistically or structurally "not meant to be there" — content that
// contradicts its filename, near-identical system binary names, mixed-
// script homoglyph tricks, hidden Unicode, and other covert channels.
// Cheap name/magic checks always run; statistical content checks run
// under --deep.
package anomaly

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/HalxDocs/pkgV/internal/binscan"
	"github.com/HalxDocs/pkgV/internal/model"
)

// Options controls anomaly checks.
type Options struct {
	Deep bool
}

// systemNames are Windows/Unix system processes malware loves to imitate.
var systemNames = []string{
	"svchost", "csrss", "lsass", "smss", "winlogon", "wininit", "services",
	"explorer", "conhost", "dllhost", "taskhost", "taskhostw", "runtimebroker",
	"searchindexer", "sihost", "ctfmon", "dwm", "fontdrvhost", "spoolsv",
	"lsalso", "idle", "system", "registry", "ntoskrnl", "kernel",
	"dbus-daemon", "systemd", "init", "kthreadd", "kworker", "sshd", "cron",
}

var (
	reDoubleExt  = regexp.MustCompile(`(?i)\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|gif|txt|md|zip|mp3|mp4)\.(exe|dll|scr|com|bat|cmd|ps1|sh|vbs|js|jar)$`)
	reBareIPPort = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:["']?\s*:\s*["']?\s*|["']\s*,\s*["']?)\d{2,5}\b`)
	reWalletETH  = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reWalletBTC  = regexp.MustCompile(`\b(bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`)
	reWord       = regexp.MustCompile(`[\p{L}]+`)
)

func finding(rule, title string, sev model.Severity, file string, line int, msg string) model.Finding {
	return model.Finding{
		RuleID: rule, Title: title, Severity: sev, Category: "anomaly",
		Confidence: "medium", Scanner: "repo", File: filepath.ToSlash(file), Line: line, Message: msg,
	}
}

// Analyze runs anomaly checks for one file. mode is the file mode.
func Analyze(displayPath string, data []byte, mode os.FileMode, opts Options) []model.Finding {
	var out []model.Finding
	base := filepath.Base(displayPath)
	lowerBase := strings.ToLower(base)
	ext := strings.ToLower(filepath.Ext(base))

	out = append(out, checkFilename(displayPath, base, lowerBase)...)
	out = append(out, checkMagicMismatch(displayPath, data, ext)...)
	out = append(out, checkExecutableText(displayPath, data, ext, mode)...)
	if opts.Deep {
		out = append(out, checkLongLines(displayPath, data, lowerBase)...)
		out = append(out, checkHiddenUnicode(displayPath, data)...)
		out = append(out, checkHomoglyphs(displayPath, data)...)
		out = append(out, checkEndpoints(displayPath, data)...)
		out = append(out, checkTrailingWhitespace(displayPath, data)...)
	}
	return out
}

func checkFilename(display, base, lowerBase string) []model.Finding {
	var out []model.Finding
	if reDoubleExt.MatchString(lowerBase) {
		out = append(out, finding("anomaly/double-extension", "file has a double extension hiding an executable", model.SeverityHigh, display, 0,
			"Filename "+base+" looks like a document but ends in an executable extension — a classic disguise."))
	}
	stem := lowerBase
	if i := strings.LastIndex(stem, "."); i > 0 {
		stem = stem[:i]
	}
	for _, want := range systemNames {
		if stem == want {
			break // exact system name: legitimate only in system dirs, handled elsewhere
		}
		d := levenshtein(stem, want)
		if len(stem) >= 4 && len(want) >= 4 && abs(len(stem)-len(want)) <= 1 && (d == 1 || (d == 2 && len(stem) >= 6 && stem[0] == want[0])) {
			out = append(out, finding("anomaly/system-name-lookalike", "filename imitates a system process", model.SeverityHigh, display, 0,
				"Filename "+base+" is one edit from the system process "+want+" — a common masquerading technique."))
			break
		}
	}
	if strings.HasSuffix(base, " ") || strings.HasSuffix(base, ".") && len(base) > 1 {
		out = append(out, finding("anomaly/trailing-dot-space", "filename ends with a dot or space", model.SeverityMedium, display, 0,
			"Filename "+base+" ends with a dot/space, which Windows strips — hiding the real extension."))
	}
	return out
}

func checkMagicMismatch(display string, data []byte, ext string) []model.Finding {
	textExts := map[string]struct{}{
		".txt": {}, ".md": {}, ".json": {}, ".xml": {}, ".html": {}, ".htm": {},
		".csv": {}, ".log": {}, ".cfg": {}, ".ini": {}, ".yaml": {}, ".yml": {}, ".toml": {},
	}
	if _, ok := textExts[ext]; !ok {
		return nil
	}
	kind := binscan.DetectKind(data)
	switch kind {
	case binscan.KindELF, binscan.KindMachO, binscan.KindPE, binscan.KindClass, binscan.KindWasm, binscan.KindArchive:
		return []model.Finding{finding("anomaly/magic-mismatch", "file content contradicts its extension (binary in a text-named file)", model.SeverityHigh, display, 0,
			"File claims to be text ("+ext+") but its magic bytes say: "+string(kind)+".")}
	case binscan.KindUnknown:
		return []model.Finding{finding("anomaly/binary-in-text-file", "binary content in a text-named file", model.SeverityMedium, display, 0,
			"File has a text extension ("+ext+") but contains binary data.")}
	case binscan.KindScript:
		return []model.Finding{finding("anomaly/script-in-text-file", "executable script disguised by a text extension", model.SeverityMedium, display, 1,
			"File has a text extension ("+ext+") but starts with a shebang — it is a script in disguise.")}
	}
	// PNG/JPEG/GIF magic in a text-named file: renamed payloads.
	for _, magic := range [][]byte{{0x89, 'P', 'N', 'G'}, {0xff, 0xd8, 0xff}, []byte("GIF8"), []byte("PK\x03\x04")} {
		if bytes.HasPrefix(data, magic) {
			return []model.Finding{finding("anomaly/magic-mismatch", "file content contradicts its extension", model.SeverityMedium, display, 0,
				"Binary/image magic bytes found in a file named "+ext+".")}
		}
	}
	return nil
}

func checkExecutableText(display string, data []byte, ext string, mode os.FileMode) []model.Finding {
	if mode.Perm()&0o111 == 0 {
		return nil
	}
	switch ext {
	case ".txt", ".md", ".json", ".xml", ".html", ".csv", ".log", ".yaml", ".yml", ".toml":
		return []model.Finding{finding("anomaly/executable-text-file", "text file has the executable bit set", model.SeverityMedium, display, 0,
			"A data/text file ("+ext+") is marked executable — unusual outside scripts.")}
	}
	return nil
}

func checkLongLines(display string, data []byte, lowerBase string) []model.Finding {
	if strings.HasSuffix(lowerBase, ".min.js") || strings.HasSuffix(lowerBase, ".map") || strings.Contains(lowerBase, "lock") {
		return nil
	}
	longest, longestLine := 0, 0
	for i, line := range strings.Split(string(data), "\n") {
		if len(line) > longest {
			longest, longestLine = len(line), i+1
		}
	}
	if longest > 4000 {
		return []model.Finding{finding("anomaly/oversized-line", "extremely long line (obfuscated/minified payload shape)", model.SeverityMedium, display, longestLine,
			"Longest line is "+itoa(longest)+" characters — consistent with packed/obfuscated code.")}
	}
	return nil
}

func checkHiddenUnicode(display string, data []byte) []model.Finding {
	count := 0
	line := 1
	firstLine := 0
	text := string(data)
	for _, r := range text {
		if r == '\n' {
			line++
		}
		if isHiddenRune(r) {
			count++
			if firstLine == 0 {
				firstLine = line
			}
		}
	}
	if count >= 3 {
		return []model.Finding{finding("anomaly/hidden-unicode", "hidden bidirectional/zero-width Unicode detected", model.SeverityHigh, display, firstLine,
			itoa(count)+" invisible control characters (zero-width/bidi) — a covert payload channel.")}
	}
	return nil
}

func isHiddenRune(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF:
		return true
	}
	return false
}

func checkHomoglyphs(display string, data []byte) []model.Finding {
	var out []model.Finding
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if len(out) >= 10 {
			break
		}
		for _, word := range reWord.FindAllString(line, -1) {
			if !isMixedScript(word) {
				continue
			}
			out = append(out, finding("anomaly/confusable-identifier", "mixed-script (homoglyph) identifier", model.SeverityMedium, display, i+1,
				"Identifier "+truncate(word, 60)+" mixes Latin with Cyrillic/Greek look-alikes — a classic spoofing trick."))
			break // one per line max
		}
	}
	return out
}

func isMixedScript(word string) bool {
	hasLatin, hasOther := false, false
	for _, r := range word {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLatin = true
		case unicode.Is(unicode.Cyrillic, r) || unicode.Is(unicode.Greek, r):
			hasOther = true
		}
	}
	return hasLatin && hasOther
}

func checkEndpoints(display string, data []byte) []model.Finding {
	var out []model.Finding
	text := string(data)
	seenLine := map[int]struct{}{}
	for _, m := range reBareIPPort.FindAllStringIndex(text, 10) {
		line := 1 + strings.Count(text[:m[0]], "\n")
		if _, dup := seenLine[line]; dup {
			continue
		}
		seenLine[line] = struct{}{}
		out = append(out, finding("anomaly/hardcoded-endpoint", "hardcoded IP address and port", model.SeverityMedium, display, line,
			"Bare IP:port endpoint "+text[m[0]:m[1]]+" in source — C2-style hardcoded destinations deserve a look."))
	}
	if m := reWalletETH.FindString(text); m != "" && len(out) < 5 {
		out = append(out, finding("anomaly/crypto-wallet-address", "hardcoded cryptocurrency wallet address", model.SeverityLow, display, 1+strings.Count(text[:strings.Index(text, m)], "\n"),
			"Ethereum-style address "+truncate(m, 20)+"… hardcoded in source."))
	}
	if m := reWalletBTC.FindString(text); m != "" && len(out) < 5 {
		out = append(out, finding("anomaly/crypto-wallet-address", "hardcoded cryptocurrency wallet address", model.SeverityLow, display, 1+strings.Count(text[:strings.Index(text, m)], "\n"),
			"Bitcoin-style address "+truncate(m, 20)+"… hardcoded in source."))
	}
	return out
}

func checkTrailingWhitespace(display string, data []byte) []model.Finding {
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if len(line) > 0 && (line[len(line)-1] == ' ' || line[len(line)-1] == '\t') {
			count++
		}
	}
	if count > 100 {
		return []model.Finding{finding("anomaly/covert-whitespace", "mass trailing whitespace (possible covert channel)", model.SeverityLow, display, 0,
			itoa(count)+" lines end with trailing whitespace — beyond style noise, whitespace can encode data.")}
	}
	return nil
}

func truncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "..."
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	s := ""
	for v > 0 {
		s = string(rune('0'+v%10)) + s
		v /= 10
	}
	if neg {
		return "-" + s
	}
	return s
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}
