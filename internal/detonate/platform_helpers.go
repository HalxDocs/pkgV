package detonate

import (
	"fmt"
	"strings"
)

// linuxBwrapArgs builds bubblewrap arguments for paths that exist inside
// the sandbox namespace (native Linux paths, or /mnt/<drive>/... under WSL).
func linuxBwrapArgs(work, tmpDir, homeDir string, inner []string, allowNet bool, pathEnv string) []string {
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
		"--setenv", "PATH", pathEnv,
		"--chdir", "/tmp/work",
	}
	if !allowNet {
		args = append(args, "--unshare-net")
	}
	args = append(args, "--")
	args = append(args, inner...)
	return args
}

// sandboxProfile renders a macOS sandbox-exec (SBPL) profile: deny by
// default, read anywhere, write only inside the detonation tree.
func sandboxProfile(work, tmpDir, homeDir string, allowNet bool) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(deny default)\n")
	b.WriteString("(allow process-exec process-fork)\n")
	b.WriteString("(allow file-read-data file-read-metadata)\n")
	b.WriteString("(allow file-write-data")
	for _, p := range []string{work, tmpDir, homeDir} {
		b.WriteString(fmt.Sprintf(" (subpath %q)", sbplEscape(p)))
	}
	b.WriteString(" (literal \"/dev/null\"))\n")
	b.WriteString("(allow sysctl-read mach-lookup)\n")
	if allowNet {
		b.WriteString("(allow network-outbound)\n")
	}
	return b.String()
}

func sbplEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "\"", "\\\"")
}

// winPathToWSL converts a Windows absolute path to its /mnt/<drive>/...
// WSL form. Returns "" for UNC or relative paths.
func winPathToWSL(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "//") {
		return ""
	}
	if len(p) < 3 || p[1] != ':' {
		return ""
	}
	drive := strings.ToLower(p[:1])
	rest := p[2:]
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return "/mnt/" + drive + rest
}

// shellQuote quotes one argument for /bin/sh -lc composition.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\"'\\$`!#&|;()<>*?[]{}~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func shellJoin(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ")
}
