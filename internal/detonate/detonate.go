// Package detonate runs untrusted commands inside a bubblewrap sandbox:
// a copied work tree, read-only host filesystem view, a fresh PID
// namespace, NO network (unless explicitly allowed), and strace capture.
// It then diffs the work tree and reports filesystem/process/network
// behaviour. This executes the target command by design — isolated.
package detonate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxCopyBytes = 200 << 20
	maxCopyFiles = 20000
	maxCapture   = 1 << 20
)

// Options controls a detonation run.
type Options struct {
	SourceDir string
	Command   []string
	Timeout   time.Duration
	AllowNet  bool
	Trace     bool
	KeepWork  bool
}

// Result summarizes one detonation.
type Result struct {
	WorkDir     string
	Created     []string
	Modified    []string
	Deleted     []string
	TmpCreated  []string
	Stdout      string
	Stderr      string
	ExitCode    int
	TimedOut    bool
	DurationMS  int64
	Execves     []string
	Connects    int
	ConnectDest []string
	TraceLines  int
	// DroppedContents holds created/modified file bytes captured before
	// cleanup (bounded), so callers can scan them after the run.
	DroppedContents map[string][]byte `json:"-"`
}

// Available reports whether bubblewrap is usable here.
func Available() (string, error) {
	p, err := exec.LookPath("bwrap")
	if err != nil {
		return "", fmt.Errorf("bubblewrap (bwrap) not found in PATH; install it with: %s (or run: pkgv detonate --install-bwrap -- true)", InstallHint())
	}
	return p, nil
}

type fileSig struct {
	Size int64
	Hash string
	Mode os.FileMode
}

// SnapshotTree hashes a tree (bounded per-file) into rel->signature.
func SnapshotTree(root string) map[string]fileSig {
	out := map[string]fileSig{}
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		sig := fileSig{Size: info.Size(), Mode: info.Mode().Perm()}
		if info.Size() <= 64<<20 {
			if h, err := hashFile(path); err == nil {
				sig.Hash = h
			}
		}
		out[filepath.ToSlash(rel)] = sig
		return nil
	})
	return out
}

// DiffTrees compares snapshots.
func DiffTrees(before, after map[string]fileSig) (created, modified, deleted []string) {
	for rel, sig := range after {
		old, ok := before[rel]
		switch {
		case !ok:
			created = append(created, rel)
		case old.Size != sig.Size || old.Hash != sig.Hash || old.Mode != sig.Mode:
			modified = append(modified, rel)
		}
	}
	for rel := range before {
		if _, ok := after[rel]; !ok {
			deleted = append(deleted, rel)
		}
	}
	sort.Strings(created)
	sort.Strings(modified)
	sort.Strings(deleted)
	return created, modified, deleted
}

// CopyTree copies src into dst (bounded, skipping .git).
func CopyTree(src, dst string) error {
	var totalBytes int64
	var count int
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(src, path)
		if rel == "." {
			return os.MkdirAll(dst, 0o755)
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return fs.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		count++
		totalBytes += info.Size()
		if count > maxCopyFiles || totalBytes > maxCopyBytes {
			return fmt.Errorf("copy would exceed detonation limits (%d files / %d bytes)", maxCopyFiles, maxCopyBytes)
		}
		return copyFile(path, filepath.Join(dst, rel), info.Mode().Perm())
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Chmod(dst, mode)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.max {
		n := l.max - l.buf.Len()
		if len(p) > n {
			p = p[:n]
		}
		l.buf.Write(p)
	}
	return len(p), nil
}

// Run executes the command in the sandbox copy of SourceDir.
func Run(ctx context.Context, opts Options) (*Result, error) {
	bwrapPath, err := Available()
	if err != nil {
		return nil, err
	}
	if opts.SourceDir == "/" {
		return nil, fmt.Errorf("refusing to detonate the filesystem root")
	}
	if len(opts.Command) == 0 {
		return nil, fmt.Errorf("no command given (usage: pkgv detonate -- <command...>)")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}
	base, err := os.MkdirTemp("", "pkgv-detonate-*")
	if err != nil {
		return nil, err
	}
	res := &Result{WorkDir: filepath.Join(base, "work"), ExitCode: -1}
	cleanup := func() {
		if !opts.KeepWork {
			_ = os.RemoveAll(base)
			res.WorkDir = ""
		}
	}
	work := res.WorkDir
	tmpDir := filepath.Join(base, "tmp")
	homeDir := filepath.Join(base, "home")
	for _, d := range []string{work, tmpDir, homeDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			cleanup()
			return nil, err
		}
	}
	if err := CopyTree(opts.SourceDir, work); err != nil {
		cleanup()
		return nil, fmt.Errorf("copy work tree: %w", err)
	}
	before := SnapshotTree(work)

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	start := time.Now()

	inner := opts.Command
	tracePath := ""
	if opts.Trace {
		if _, err := exec.LookPath("strace"); err == nil {
			tracePath = "/tmp/.pkgv-trace.log"
			wrapped := []string{"strace", "-f", "-o", tracePath, "-e", "trace=%network,%process", "--"}
			inner = append(wrapped, inner...)
		}
	}
	// /work cannot be created on the read-only root bind; mount the tree
	// at /tmp/work instead (pre-create the mountpoint inside the bound /tmp).
	if err := os.MkdirAll(filepath.Join(tmpDir, "work"), 0o755); err != nil {
		cleanup()
		return nil, err
	}
	args := []string{
		"--ro-bind", "/", "/",
		"--bind", tmpDir, "/tmp",
		"--bind", work, "/tmp/work",
		"--bind", homeDir, "/root",
		"--proc", "/proc",
		"--dev", "/dev",
		"--unshare-pid",
		"--die-with-parent",
		"--setenv", "HOME", "/root",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "PATH", os.Getenv("PATH"),
		"--chdir", "/tmp/work",
	}
	if !opts.AllowNet {
		args = append(args, "--unshare-net")
	}
	args = append(args, "--")
	args = append(args, inner...)

	cmd := exec.CommandContext(runCtx, bwrapPath, args...)
	var stdout, stderr limitedBuffer
	stdout.max = maxCapture
	stderr.max = maxCapture
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Stdin = nil
	runErr := cmd.Run()
	res.DurationMS = time.Since(start).Milliseconds()
	res.Stdout = stdout.buf.String()
	res.Stderr = stderr.buf.String()
	res.TimedOut = runCtx.Err() == context.DeadlineExceeded
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	_ = runErr

	after := SnapshotTree(work)
	res.Created, res.Modified, res.Deleted = DiffTrees(before, after)
	res.DroppedContents = map[string][]byte{}
	droppedTotal := 0
	for _, rel := range append(append([]string{}, res.Created...), res.Modified...) {
		full := filepath.Join(work, filepath.FromSlash(rel))
		info, err := os.Stat(full)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		droppedTotal += len(data)
		if droppedTotal > 16<<20 {
			break
		}
		res.DroppedContents[rel] = data
	}
	// Files dropped into /tmp during the run.
	if tmpSnap := SnapshotTree(tmpDir); len(tmpSnap) > 0 {
		for rel := range tmpSnap {
			if rel != ".pkgv-trace.log" && rel != "work" && !strings.HasPrefix(rel, "work/") {
				res.TmpCreated = append(res.TmpCreated, rel)
			}
		}
		sort.Strings(res.TmpCreated)
	}
	if tracePath != "" {
		raw, _ := os.ReadFile(filepath.Join(tmpDir, ".pkgv-trace.log"))
		parseTrace(string(raw), res)
	}
	cleanup()
	return res, nil
}

func parseTrace(text string, res *Result) {
	execs := map[string]struct{}{}
	dests := map[string]struct{}{}
	for _, line := range strings.Split(text, "\n") {
		res.TraceLines++
		if strings.Contains(line, "execve(") {
			if prog := firstQuoted(line); prog != "" {
				if _, ok := execs[prog]; !ok && len(execs) < 20 {
					execs[prog] = struct{}{}
					res.Execves = append(res.Execves, prog)
				}
			}
		}
		if strings.Contains(line, "connect(") {
			res.Connects++
			if dest := inetDest(line); dest != "" {
				if _, ok := dests[dest]; !ok && len(dests) < 20 {
					dests[dest] = struct{}{}
					res.ConnectDest = append(res.ConnectDest, dest)
				}
			}
		}
	}
	sort.Strings(res.Execves)
	sort.Strings(res.ConnectDest)
}

func firstQuoted(s string) string {
	i := strings.Index(s, "\"")
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i+1:], "\"")
	if j < 0 {
		return ""
	}
	return s[i+1 : i+1+j]
}

func inetDest(s string) string {
	// strace: sin_addr=inet_addr("1.2.3.4") or sin_port=htons(4444)
	port := ""
	if i := strings.Index(s, "sin_port=htons("); i >= 0 {
		rest := s[i+len("sin_port=htons("):]
		if j := strings.Index(rest, ")"); j > 0 {
			port = rest[:j]
		}
	}
	addr := firstQuotedAfter(s, "inet_addr(")
	if addr == "" && port == "" {
		return ""
	}
	if addr != "" && port != "" {
		return addr + ":" + port
	}
	if addr != "" {
		return addr
	}
	return ":" + port
}

func firstQuotedAfter(s, marker string) string {
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	return firstQuoted(s[i:])
}
