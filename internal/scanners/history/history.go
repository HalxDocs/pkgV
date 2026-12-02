// Package history scans every blob ever committed to a git repository,
// including files that were later deleted or overwritten. Secrets and
// malware removed from HEAD often live on in history; this scanner finds
// them with read-only git plumbing (git rev-list/cat-file only).
package history

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HalxDocs/pkgV/internal/binscan"
	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

const (
	maxCommitsObjects = 200000
	defaultMaxBlobs   = 20000
	blobHardCap       = 16 << 20
	perBlobTimeout    = 15 * time.Second
)

// Scanner implements scanner.Scanner over git object history.
type Scanner struct{}

// Name implements scanner.Scanner.
func (s Scanner) Name() string { return "history" }

// Description implements scanner.Scanner.
func (s Scanner) Description() string { return scanner.Descriptions["history"] }

type blobRef struct {
	SHA  string
	Path string
	Size int64
}

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, opts scanner.Options) (scanner.Result, error) {
	result := scanner.Result{}
	eng := engine.New(opts.RuleSet, engine.Options{
		Scanner: s.Name(), MaxFindingsPerFile: opts.MaxFindingsPerFile,
		RedactSecrets: opts.RedactSecrets, IgnoredRules: opts.IgnoreRules,
	})
	gitPath, err := exec.LookPath("git")
	if err != nil {
		result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Message: "git executable not found; history scan skipped"})
		return result, nil
	}
	jobs := opts.Jobs
	if jobs <= 0 {
		jobs = runtime.NumCPU()
	}
	if jobs > 16 {
		jobs = 16
	}
	maxBlobs := defaultMaxBlobs
	if opts.MaxFiles > 0 && opts.MaxFiles < maxBlobs {
		maxBlobs = opts.MaxFiles
	}

	seenRepos := map[string]struct{}{}
	for _, root := range opts.Roots {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		repo, err := gitTopLevel(ctx, gitPath, root)
		if err != nil {
			continue // not a git repository: history scanner stays silent
		}
		if _, dup := seenRepos[repo]; dup {
			continue
		}
		seenRepos[repo] = struct{}{}
		blobs, err := listBlobs(ctx, gitPath, repo, opts, maxBlobs)
		if err != nil {
			result.AddError(s.Name(), repo, err)
			continue
		}
		scanBlobs(ctx, gitPath, repo, blobs, eng, opts, jobs, &result)
	}
	return result, nil
}

func gitTopLevel(ctx context.Context, gitPath, root string) (string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return "", err
	}
	dir := root
	if !info.IsDir() {
		dir = filepath.Dir(root)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitPath, "-C", dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func listBlobs(ctx context.Context, gitPath, repo string, opts scanner.Options, maxBlobs int) ([]blobRef, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitPath, "-C", repo, "rev-list", "--all", "--objects")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var refs []blobRef
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		sha, path, _ := strings.Cut(line, " ")
		if len(sha) != 40 {
			continue
		}
		if _, dup := seen[sha]; dup {
			continue
		}
		seen[sha] = struct{}{}
		path = strings.TrimSpace(path)
		if path == "" {
			path = "(root object)"
		}
		refs = append(refs, blobRef{SHA: sha, Path: path})
		if len(refs) >= maxCommitsObjects {
			break
		}
	}
	_ = cmd.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// Filter to blobs under the size cap via one batch-check process.
	blobs, err := filterBlobs(ctx, gitPath, repo, refs, opts)
	if err != nil {
		return nil, err
	}
	if len(blobs) > maxBlobs {
		blobs = blobs[:maxBlobs]
	}
	return blobs, nil
}

func filterBlobs(ctx context.Context, gitPath, repo string, refs []blobRef, opts scanner.Options) ([]blobRef, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	var input strings.Builder
	for _, r := range refs {
		input.WriteString(r.SHA + "\n")
	}
	cmd := exec.CommandContext(ctx, gitPath, "-C", repo, "cat-file", "--batch-check=%(objecttype) %(objectsize)")
	cmd.Stdin = strings.NewReader(input.String())
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cat-file batch-check: %w", err)
	}
	capBytes := opts.MaxFileSize
	if opts.IncludeBinaries && capBytes < blobHardCap {
		capBytes = blobHardCap
	}
	if capBytes <= 0 {
		capBytes = blobHardCap
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var blobs []blobRef
	for i, ref := range refs {
		if i >= len(lines) {
			break
		}
		fields := strings.Fields(lines[i])
		if len(fields) < 2 || fields[0] != "blob" {
			continue
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || size <= 0 || size > capBytes {
			continue
		}
		ref.Size = size
		blobs = append(blobs, ref)
	}
	return blobs, nil
}

func scanBlobs(ctx context.Context, gitPath, repo string, blobs []blobRef, eng *engine.Engine, opts scanner.Options, jobs int, result *scanner.Result) {
	type outcome struct {
		findings []model.Finding
		bytes    int64
		err      error
		path     string
	}
	work := make(chan blobRef, jobs*4)
	outcomes := make(chan outcome, jobs*4)
	var wg sync.WaitGroup
	for i := 0; i < jobs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for blob := range work {
				if ctx.Err() != nil {
					return
				}
				data, err := readBlob(ctx, gitPath, repo, blob.SHA, opts)
				if err != nil {
					outcomes <- outcome{err: err, path: blob.Path}
					continue
				}
				display := blob.Path
				if len(blob.SHA) >= 12 {
					display = blob.Path + "@" + blob.SHA[:12]
				}
				findings := eng.ScanFile(display, data)
				switch binscan.DetectKind(data) {
				case binscan.KindELF, binscan.KindMachO, binscan.KindPE, binscan.KindClass, binscan.KindWasm:
					findings = append(findings, model.Finding{
						RuleID: "history/binary-blob", Title: "executable binary committed to git history", Severity: model.SeverityMedium,
						Category: "anomaly", Confidence: "high", Scanner: "history", File: display,
						Message: "A compiled binary (" + string(binscan.DetectKind(data)) + ") was committed to this repository's history. Verify its provenance or purge it from history.",
					})
				}
				if int64(len(data)) > 1<<20 {
					findings = append(findings, model.Finding{
						RuleID: "history/large-blob", Title: "oversized blob in git history", Severity: model.SeverityLow,
						Category: "anomaly", Confidence: "medium", Scanner: "history", File: display,
						Message: "Blob exceeds 1 MiB in git history — large committed files often hide payloads or bloat every clone.",
					})
				}
				if opts.IncludeBinaries && binscan.IsBinaryData(data) {
					var mode uint32 = 0o755
					findings = append(findings, binscan.Scan(display, data, mode, int64(len(data)))...)
				}
				outcomes <- outcome{findings: findings, bytes: int64(len(data))}
			}
		}()
	}
	go func() {
		defer close(work)
		for _, b := range blobs {
			select {
			case work <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	collected := make(chan []outcome, 1)
	go func() {
		var all []outcome
		for o := range outcomes {
			all = append(all, o)
		}
		collected <- all
	}()
	wg.Wait()
	close(outcomes)
	for _, o := range <-collected {
		if o.err != nil {
			result.AddError("history", o.path, o.err)
			continue
		}
		result.Findings = append(result.Findings, o.findings...)
		result.Stats.FilesScanned++
		result.Stats.BytesScanned += o.bytes
	}
}

func readBlob(ctx context.Context, gitPath, repo, sha string, opts scanner.Options) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, perBlobTimeout)
	defer cancel()
	capBytes := opts.MaxFileSize
	if opts.IncludeBinaries && capBytes < blobHardCap {
		capBytes = blobHardCap
	}
	if capBytes <= 0 {
		capBytes = blobHardCap
	}
	cmd := exec.CommandContext(ctx, gitPath, "-C", repo, "cat-file", "blob", sha)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(stdout, capBytes+1))
	if err != nil {
		_ = cmd.Wait()
		return nil, err
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	if int64(len(data)) > capBytes {
		return nil, fmt.Errorf("blob exceeds %d bytes", capBytes)
	}
	return data, nil
}
