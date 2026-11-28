// Package archivex inspects archives (zip, tar, jar, wheel, nupkg, APK...)
// purely in memory: entry names, traversal tricks, embedded executables,
// and text payloads fed back to the rule engine. Nothing is extracted.
package archivex

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/lang"
	"github.com/HalxDocs/pkgV/internal/model"
)

const (
	maxEntries     = 5000
	maxEntryBytes  = 1 << 20 // scan at most 1 MiB per text entry
	maxTotalBytes  = 16 << 20
	maxNestedDepth = 3
)

// Entry is one scannable text entry inside an archive.
type Entry struct {
	Name string
	Data []byte
}

// Result is the outcome of inspecting one archive.
type Result struct {
	Entries []Entry // small text entries worth rule-scanning
	Format  string
}

// IsArchiveData reports whether data looks like a supported archive.
func IsArchiveData(path string, data []byte) bool {
	lower := strings.ToLower(path)
	if lang.IsArchiveName(lower) {
		return true
	}
	return bytes.HasPrefix(data, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(data, []byte{0x1f, 0x8b}) || // gzip
		strings.HasSuffix(lower, ".tar")
}

// Inspect parses an archive and returns findings plus text entries.
// depth guards against nested-archive bombs.
func Inspect(displayPath string, data []byte, depth int) ([]model.Finding, Result) {
	var findings []model.Finding
	var res Result
	if depth > maxNestedDepth {
		return findings, res
	}
	format, entries, err := readEntries(displayPath, data)
	res.Format = format
	if err != nil {
		findings = append(findings, model.Finding{
			RuleID: "archive/unreadable", Title: "archive could not be fully parsed", Severity: model.SeverityLow,
			Category: "archive", Confidence: "medium", Scanner: "repo", File: filepath.ToSlash(displayPath),
			Message: "Archive parsing stopped early: " + err.Error(),
		})
		return findings, res
	}
	res.Entries = entries

	add := func(rule, title string, sev model.Severity, msg string) {
		findings = append(findings, model.Finding{
			RuleID: rule, Title: title, Severity: sev, Category: "archive",
			Confidence: "high", Scanner: "repo", File: filepath.ToSlash(displayPath), Message: msg,
		})
	}
	if len(entries) > maxEntries {
		add("archive/entry-count", "archive contains an extreme number of entries", model.SeverityMedium,
			fmt.Sprintf("%d entries in archive (possible zip bomb).", len(entries)))
	}
	hiddenText := 0
	for _, e := range entries {
		name := e.Name
		clean := path.Clean("/" + name)
		if name != clean[1:] && (strings.HasPrefix(name, "/") || strings.Contains(name, "../")) {
			add("archive/path-traversal", "archive entry uses path traversal", model.SeverityHigh,
				"Entry path escapes the archive root: "+truncate(name, 120))
		}
		lower := strings.ToLower(name)
		base := path.Base(lower)
		ext := path.Ext(lower)
		switch {
		case ext == ".sh" || ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".vbs" || ext == ".js":
			add("archive/script-entry", "archive embeds an executable script", model.SeverityMedium,
				"Entry "+truncate(name, 120)+" is a script that may run on extraction/install.")
			hiddenText++
		case ext == ".exe" || ext == ".dll" || ext == ".so" || ext == ".dylib" || ext == ".msi" || ext == ".bin" || ext == ".elf":
			add("archive/binary-entry", "archive embeds a native binary", model.SeverityMedium,
				"Entry "+truncate(name, 120)+" is a native binary; verify its provenance.")
		case IsNestedArchive(lower):
			add("archive/nested-archive", "archive contains a nested archive", model.SeverityLow,
				"Entry "+truncate(name, 120)+" is itself an archive (common hiding technique).")
		}
		if base == ".gitconfig" || base == "authorized_keys" || strings.HasSuffix(lower, "/.ssh/authorized_keys") {
			add("archive/credential-entry", "archive embeds credential material", model.SeverityHigh,
				"Entry "+truncate(name, 120)+" looks like credential/config data that should not ship in an archive.")
		}
		if len(findings) > 200 {
			break
		}
	}
	_ = hiddenText
	return findings, res
}

// IsNestedArchive reports whether a name looks like an archive.
func IsNestedArchive(lower string) bool {
	for _, ext := range []string{".zip", ".tar.gz", ".tgz", ".jar", ".war", ".7z", ".rar"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func readEntries(displayPath string, data []byte) (string, []Entry, error) {
	lower := strings.ToLower(displayPath)
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || strings.HasSuffix(lower, ".zip") ||
		strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".war") || strings.HasSuffix(lower, ".ear") ||
		strings.HasSuffix(lower, ".nupkg") || strings.HasSuffix(lower, ".whl") || strings.HasSuffix(lower, ".apk") {
		return readZip(data)
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") {
		return readTarGz(data)
	}
	if strings.HasSuffix(lower, ".tar") {
		return readTar(data)
	}
	if strings.HasSuffix(lower, ".gem") {
		// Ruby gems are tar archives; try tar, then zip fallback.
		if format, entries, err := readTar(data); err == nil {
			return format, entries, nil
		}
		return readZip(data)
	}
	return "", nil, fmt.Errorf("unsupported archive format")
}

func readZip(data []byte) (string, []Entry, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "zip", nil, err
	}
	var entries []Entry
	total := 0
	for _, f := range reader.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if isTextEntry(f.Name) && f.UncompressedSize64 <= maxEntryBytes && total <= maxTotalBytes {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(rc, maxEntryBytes))
			rc.Close()
			entries = append(entries, Entry{Name: f.Name, Data: b})
			total += len(b)
		} else {
			// Record name-only entries so Inspect can flag binaries/scripts.
			entries = append(entries, Entry{Name: f.Name})
		}
		if len(entries) > maxEntries+100 {
			break
		}
	}
	return "zip", entries, nil
}

func readTar(data []byte) (string, []Entry, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	var entries []Entry
	total := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "tar", entries, err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if isTextEntry(hdr.Name) && hdr.Size <= maxEntryBytes && total <= maxTotalBytes {
			b, _ := io.ReadAll(io.LimitReader(tr, maxEntryBytes))
			entries = append(entries, Entry{Name: hdr.Name, Data: b})
			total += len(b)
		} else {
			_, _ = io.Copy(io.Discard, tr)
			entries = append(entries, Entry{Name: hdr.Name})
		}
		if len(entries) > maxEntries+100 {
			break
		}
	}
	return "tar", entries, nil
}

func readTarGz(data []byte) (string, []Entry, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "tar.gz", nil, err
	}
	defer gz.Close()
	raw, err := io.ReadAll(io.LimitReader(gz, maxTotalBytes<<2))
	if err != nil {
		return "tar.gz", nil, err
	}
	format, entries, err := readTar(raw)
	if err != nil {
		return "tar.gz", entries, err
	}
	return format + "+gz", entries, nil
}

func isTextEntry(name string) bool {
	lower := strings.ToLower(name)
	switch path.Ext(lower) {
	case ".sh", ".bash", ".py", ".js", ".ts", ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd",
		".json", ".yaml", ".yml", ".toml", ".xml", ".txt", ".md", ".cfg", ".ini", ".conf",
		".go", ".rs", ".c", ".cpp", ".java", ".lua", ".ex", ".exs":
		return true
	}
	base := path.Base(lower)
	return base == "makefile" || base == "dockerfile" || strings.HasSuffix(base, "file")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
