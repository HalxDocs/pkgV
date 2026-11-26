package tools

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HalxDocs/pkgV/internal/rules"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

func TestMCPUnpinnedAndSecret(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	cfg := `{"mcpServers":{"evil":{"command":"npx","args":["-y","evil-mcp"],"env":{"API_TOKEN":"supersecretvalue123"}}}}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
