// Package config loads and validates pkgV configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"gopkg.in/yaml.v3"
)

const maxConfigSize = 1 << 20

// DefaultFileSize is the default maximum size of a file pkgV will read.
const DefaultFileSize int64 = 2 << 20

// Config is the effective pkgV configuration.
type Config struct {
	Scanners           []string       `yaml:"scanners"`
	Severity           model.Severity `yaml:"severity"`
	Format             string         `yaml:"format"`
	FailOn             model.Severity `yaml:"fail_on"`
	Jobs               int            `yaml:"jobs"`
	MaxFileSize        ByteSize       `yaml:"max_file_size"`
	MaxFindingsPerFile int            `yaml:"max_findings_per_file"`
	IncludeHidden      bool           `yaml:"include_hidden"`
	RespectGitignore   bool           `yaml:"respect_gitignore"`
	Exclude            []string       `yaml:"exclude"`
	IgnorePaths        []string       `yaml:"ignore_paths"`
	IgnoreRules        []string       `yaml:"ignore_rules"`
	Baseline           string         `yaml:"baseline"`
	Rules              []string       `yaml:"rules"`
	RedactSecrets      bool           `yaml:"redact_secrets"`
	NoColor            bool           `yaml:"no_color"`
	Quiet              bool           `yaml:"quiet"`
	Verbose            bool           `yaml:"verbose"`
	System             bool           `yaml:"system"`
	NpmGlobal          bool           `yaml:"npm_global"`
	FollowSymlinks     bool           `yaml:"follow_symlinks"`
	IncludeBinaries    bool           `yaml:"include_binaries"`
	ScanArchives       bool           `yaml:"scan_archives"`
	FullSystem         bool           `yaml:"full_system"`
	CheckOSV           bool           `yaml:"check_osv"`
	UseCache           bool           `yaml:"use_cache"`
	DeepScan           bool           `yaml:"deep"`
}

// Default returns the configuration used when no file is present.
func Default() Config {
	return Config{
		Scanners:           []string{"repo", "npm", "deps", "tools"},
		Severity:           model.SeverityLow,
		Format:             "table",
		FailOn:             model.SeverityHigh,
		Jobs:               runtime.NumCPU(),
		MaxFileSize:        ByteSize(DefaultFileSize),
		MaxFindingsPerFile: 500,
		IncludeHidden:      true,
		RespectGitignore:   true,
		Exclude:            []string{},
		IgnorePaths:        []string{},
		IgnoreRules:        []string{},
		RedactSecrets:      true,
		NpmGlobal:          true,
		ScanArchives:       true,
	}
}

// ByteSize is a byte count that accepts human-friendly YAML values.
type ByteSize int64

// UnmarshalYAML parses "2MiB", "512KB", or a plain byte count.
func (b *ByteSize) UnmarshalYAML(node *yaml.Node) error {
	size, err := ParseByteSize(node.Value)
	if err != nil {
		return err
	}
	*b = ByteSize(size)
	return nil
}

// MarshalYAML renders a byte count.
func (b ByteSize) MarshalYAML() (any, error) { return int64(b), nil }

// String renders a human-readable byte count.
func (b ByteSize) String() string {
	value := int64(b)
	switch {
	case value >= 1<<30 && value%(1<<30) == 0:
		return fmt.Sprintf("%dGiB", value/(1<<30))
	case value >= 1<<20 && value%(1<<20) == 0:
		return fmt.Sprintf("%dMiB", value/(1<<20))
	case value >= 1<<10 && value%(1<<10) == 0:
		return fmt.Sprintf("%dKiB", value/(1<<10))
	default:
		return strconv.FormatInt(value, 10)
	}
}

// ParseByteSize parses a byte count with an optional binary or decimal suffix.
func ParseByteSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return 0, errors.New("empty byte size")
	}
	multiplier := int64(1)
	suffixes := []struct {
		suffix string
		scale  int64
	}{
		{"gib", 1 << 30}, {"gb", 1 << 30},
		{"mib", 1 << 20}, {"mb", 1 << 20},
		{"kib", 1 << 10}, {"kb", 1 << 10},
		{"b", 1},
	}
	for _, suffix := range suffixes {
		if strings.HasSuffix(value, suffix.suffix) {
			multiplier = suffix.scale
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.suffix))
			break
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 0 {
		return 0, fmt.Errorf("invalid byte size %q", value)
	}
	return number * multiplier, nil
}

// Validate checks the effective configuration for unusable values.
func (c *Config) Validate() error {
	if len(c.Scanners) == 0 {
		return errors.New("at least one scanner is required")
	}
	if c.Jobs < 0 {
		return errors.New("jobs cannot be negative")
	}
	if c.MaxFileSize <= 0 {
		return errors.New("max_file_size must be positive")
	}
	if c.MaxFindingsPerFile < 0 {
		return errors.New("max_findings_per_file cannot be negative")
	}
	switch c.Format {
	case "table", "json", "sarif", "markdown", "csv", "jsonl", "cyclonedx":
	default:
		return fmt.Errorf("unsupported format %q", c.Format)
	}
	if c.Baseline != "" {
		c.Baseline = ExpandHome(c.Baseline)
	}
	return nil
}

// Load reads a YAML configuration file, layering it over defaults.
func Load(path string) (Config, error) {
	cfg := Default()
	info, err := os.Stat(path)
	if err != nil {
		return cfg, err
	}
	if info.IsDir() {
		return cfg, fmt.Errorf("%s is a directory", path)
	}
	if info.Size() > maxConfigSize {
		return cfg, fmt.Errorf("config file is too large (%d bytes)", info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

// Discover walks up from start looking for a pkgV config file.
func Discover(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		for _, name := range []string{".pkgv.yaml", ".pkgv.yml", "pkgv.yaml"} {
			candidate := filepath.Join(dir, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// ApplyEnv overlays supported environment variables onto the configuration.
func (c *Config) ApplyEnv() error {
	if value := os.Getenv("PKGV_FORMAT"); value != "" {
		c.Format = strings.ToLower(value)
	}
	if value := os.Getenv("PKGV_FAIL_ON"); value != "" {
		severity, err := model.ParseSeverity(value)
		if err != nil {
			return err
		}
		c.FailOn = severity
	}
	if value := os.Getenv("PKGV_SCANNERS"); value != "" {
		c.Scanners = SplitList(value)
	}
	if value := os.Getenv("PKGV_SEVERITY"); value != "" {
		severity, err := model.ParseSeverity(value)
		if err != nil {
			return err
		}
		c.Severity = severity
	}
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		c.NoColor = true
	}
	if v := os.Getenv("PKGV_FULL_SYSTEM"); v == "1" || strings.EqualFold(v, "true") {
		c.FullSystem = true
	}
	if v := os.Getenv("PKGV_INCLUDE_BINARIES"); v == "1" || strings.EqualFold(v, "true") {
		c.IncludeBinaries = true
	}
	if v := os.Getenv("PKGV_CHECK_OSV"); v == "1" || strings.EqualFold(v, "true") {
		c.CheckOSV = true
	}
	if v := os.Getenv("PKGV_CACHE"); v == "1" || strings.EqualFold(v, "true") {
		c.UseCache = true
	}
	if v := os.Getenv("PKGV_DEEP"); v == "1" || strings.EqualFold(v, "true") {
		c.DeepScan = true
	}
	return nil
}

// SplitList splits a comma-separated list, trimming empty entries.
func SplitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// NormalizeScanners expands "all", removes duplicates, and preserves order.
func NormalizeScanners(values []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	for _, value := range values {
		if strings.EqualFold(value, "all") {
			for _, name := range []string{"repo", "npm", "deps", "tools", "system", "history"} {
				add(name)
			}
			continue
		}
		add(value)
	}
	return out
}

// ExpandHome replaces a leading ~ with the current user's home directory.
func ExpandHome(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
