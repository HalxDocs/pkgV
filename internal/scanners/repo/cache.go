package repo

import (
	"os"
	"strings"

	"github.com/HalxDocs/pkgV/internal/cache"
	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

// scanWithCache returns findings for one file, consulting the opt-in
// content cache first. Cached findings are stored with the display path
// stripped to its suffix ("", "!strings", "!a/b.sh") so identical content
// at a different path replays correctly with recomputed fingerprints.
func scanWithCache(eng *engine.Engine, path, display string, data []byte, size int64, mode os.FileMode, opts scanner.Options) []model.Finding {
	if opts.Cache == nil {
		return scanData(eng, path, display, data, size, mode, opts)
	}
	scannerKey := "repo"
	if opts.Deep {
		scannerKey = "repo/deep"
	}
	key := cache.KeyFor(cache.ContentHash(data), opts.CacheRulesHash, scannerKey, opts.RedactSecrets)
	if cached, _, ok := opts.Cache.Get(key); ok {
		return denormalizeFindings(cached, display)
	}
	findings := scanData(eng, path, display, data, size, mode, opts)
	opts.Cache.Put(key, normalizeFindings(findings, display), nil)
	return findings
}

func normalizeFindings(findings []model.Finding, display string) []model.Finding {
	out := make([]model.Finding, len(findings))
	for i, f := range findings {
		c := f.Clone()
		c.File = strings.TrimPrefix(f.File, display)
		out[i] = c
	}
	return out
}

func denormalizeFindings(findings []model.Finding, display string) []model.Finding {
	out := make([]model.Finding, len(findings))
	for i, f := range findings {
		c := f.Clone()
		c.File = display + f.File
		c.Fingerprint = ""
		c.EnsureFingerprint()
		out[i] = c
	}
	return out
}
