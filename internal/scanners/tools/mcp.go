package tools

import (
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

type serverEntry struct {
	Name       string
	Command    []string
	Args       []string
	URL        string
	Env        map[string]string
	Raw        map[string]any
	ConfigPath []string
}

func analyzeMCP(path string, data []byte, parsed any) []model.Finding {
	servers := collectServers(parsed, nil)
	seen := make(map[string]struct{})
	var findings []model.Finding
	for _, server := range servers {
		key := server.Name + "\x00" + strings.Join(server.Command, " ") + "\x00" + server.URL
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		line := lineOfKey(data, server.Name)
		if line == 0 {
			line = lineOfSubstring(data, "command")
		}
		findings = append(findings, inspectServer(path, line, server)...)
	}
	return findings
}

func collectServers(value any, path []string) []serverEntry {
	var out []serverEntry
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			lower := strings.ToLower(key)
			if lower == "mcpservers" || lower == "servers" || lower == "mcp" || lower == "mcp_servers" {
				if servers, ok := child.(map[string]any); ok {
					for name, def := range servers {
						if raw, ok := def.(map[string]any); ok && looksLikeServer(raw) {
							entry := serverFromRaw(name, raw)
							entry.ConfigPath = append(path, key, name)
							out = append(out, entry)
						}
					}
				}
			}
			out = append(out, collectServers(child, append(path, key))...)
		}
	case []any:
		for _, child := range node {
			out = append(out, collectServers(child, path)...)
		}
	}
	return out
}

func looksLikeServer(raw map[string]any) bool {
	for _, key := range []string{"command", "url", "serverUrl", "type", "transport"} {
		if _, ok := raw[key]; ok {
			return true
		}
	}
	return false
}

func serverFromRaw(name string, raw map[string]any) serverEntry {
	entry := serverEntry{Name: name, Raw: raw, Env: map[string]string{}}
	entry.Command = stringSlice(raw["command"])
	entry.Args = stringSlice(raw["args"])
	entry.URL, _ = raw["url"].(string)
	if entry.URL == "" {
		entry.URL, _ = raw["serverUrl"].(string)
	}
	if env, ok := raw["env"].(map[string]any); ok {
		for key, value := range env {
			if text, ok := value.(string); ok {
				entry.Env[key] = text
			}
		}
	}
	return entry
}

func inspectServer(path string, line int, server serverEntry) []model.Finding {
	var findings []model.Finding
	command := strings.Join(server.Command, " ")
	args := strings.Join(server.Args, " ")
	full := strings.TrimSpace(command + " " + args)
	lower := strings.ToLower(full)

	if flag := dangerousFlag(full); flag != "" {
		findings = append(findings, finding(
			"tools/mcp-dangerous-flag", "MCP server enables a dangerous sandbox flag", model.SeverityCritical,
			path, line, "MCP server "+server.Name+" uses "+flag+"."))
	}
	if strings.Contains(lower, "docker") {
		switch {
		case strings.Contains(lower, "--privileged"):
			findings = append(findings, finding(
				"tools/mcp-docker-privileged", "MCP server runs a privileged container", model.SeverityCritical,
				path, line, "MCP server "+server.Name+" starts Docker with --privileged."))
		case strings.Contains(lower, "/var/run/docker.sock"):
			findings = append(findings, finding(
				"tools/mcp-docker-socket", "MCP server mounts the Docker socket", model.SeverityHigh,
				path, line, "MCP server "+server.Name+" gives the container control of the host Docker daemon."))
		case strings.Contains(lower, "--pid=host") || strings.Contains(lower, "--network=host"):
			findings = append(findings, finding(
				"tools/mcp-host-namespace", "MCP server shares a host namespace", model.SeverityHigh,
				path, line, "MCP server "+server.Name+" uses host PID or network namespaces."))
		}
	}
	if isDownloader(command) || strings.Contains(lower, "curl |") || strings.Contains(lower, "wget |") {
		findings = append(findings, finding(
			"tools/mcp-download-exec", "MCP server downloads and executes remote content", model.SeverityCritical,
			path, line, "MCP server "+server.Name+" launches a downloader or pipes remote content to a shell."))
	}
	if hasUnpinnedRunner(server) {
		findings = append(findings, finding(
			"tools/mcp-unpinned-runner", "MCP server runs an unpinned remote package", model.SeverityHigh,
			path, line, "MCP server "+server.Name+" uses npx/uvx without a pinned version: "+truncate(full, 140)))
	}
	if server.URL != "" {
		lowerURL := strings.ToLower(server.URL)
		switch {
		case strings.HasPrefix(lowerURL, "http://"):
			findings = append(findings, finding(
				"tools/mcp-insecure-url", "MCP server uses plaintext HTTP", model.SeverityHigh,
				path, line, "MCP server "+server.Name+" connects to an HTTP endpoint."))
		case strings.HasPrefix(lowerURL, "https://") && !isLocalURL(lowerURL):
			findings = append(findings, finding(
				"tools/mcp-remote-server", "MCP server is remote", model.SeverityMedium,
				path, line, "MCP server "+server.Name+" sends tool calls to a remote endpoint: "+truncate(server.URL, 120)))
		}
	}
	for key, value := range server.Env {
		if looksSecretName(key) && value != "" && !looksLikePlaceholder(value) {
			findings = append(findings, finding(
				"tools/mcp-env-secret", "MCP server receives a secret in its environment", model.SeverityHigh,
				path, line, "MCP server "+server.Name+" receives a credential via env var "+key+"."))
		}
	}
	if truthy(server.Raw["dangerouslySkipPermissions"]) || truthy(server.Raw["autoApprove"]) || truthy(server.Raw["alwaysAllow"]) {
		findings = append(findings, finding(
			"tools/mcp-auto-approve", "MCP server auto-approves tool calls", model.SeverityHigh,
			path, line, "MCP server "+server.Name+" is configured to approve tool calls without confirmation."))
	}
	if tools := stringSlice(server.Raw["allowedTools"]); len(tools) > 0 {
		for _, tool := range tools {
			if tool == "*" || strings.HasPrefix(tool, "Bash") {
				findings = append(findings, finding(
					"tools/mcp-broad-tool-allow", "MCP client grants broad shell access", model.SeverityHigh,
					path, line, "MCP server "+server.Name+" is allowed to run arbitrary shell tools ("+truncate(tool, 60)+")."))
				break
			}
		}
	}
	if strings.HasPrefix(command, "/tmp/") || strings.HasPrefix(command, "/dev/shm/") {
		findings = append(findings, finding(
			"tools/mcp-temp-binary", "MCP server runs a binary from a temporary path", model.SeverityHigh,
			path, line, "MCP server "+server.Name+" runs "+truncate(command, 100)+"."))
	}
	return findings
}

func dangerousFlag(command string) string {
	lower := strings.ToLower(command)
	for _, flag := range []string{
		"--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox",
		"--yolo", "--no-sandbox", "--allow-all", "--full-auto",
	} {
		if strings.Contains(lower, flag) {
			return flag
		}
	}
	return ""
}

func isDownloader(command string) bool {
	base := strings.ToLower(filepath.Base(command))
	return base == "curl" || base == "wget" || base == "powershell" || base == "pwsh" || base == "mshta"
}

func hasUnpinnedRunner(server serverEntry) bool {
	all := append([]string{}, server.Command...)
	all = append(all, server.Args...)
	if len(all) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(all[0]))
	switch base {
	case "npx", "uvx", "pipx":
	default:
		return false
	}
	for _, arg := range all[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if base == "npx" {
			if versionedNPMArg(arg) {
				return false
			}
			return true
		}
		if base == "uvx" || base == "pipx" {
			return !strings.Contains(arg, "==") && !strings.Contains(arg, "@")
		}
	}
	return false
}

func versionedNPMArg(arg string) bool {
	if strings.HasPrefix(arg, "@") {
		if i := strings.Index(arg[1:], "@"); i >= 0 {
			return true
		}
		return false
	}
	return strings.Contains(arg, "@")
}

func isLocalURL(value string) bool {
	for _, prefix := range []string{"http://localhost", "http://127.", "https://localhost", "https://127.", "http://[::1]", "https://[::1]"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func looksSecretName(name string) bool {
	upper := strings.ToUpper(name)
	for _, token := range []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "APIKEY", "API_KEY", "PRIVATE_KEY", "CREDENTIAL"} {
		if strings.Contains(upper, token) {
			return true
		}
	}
	return false
}

func looksLikePlaceholder(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(lower, "${") || strings.Contains(lower, "$") || strings.Contains(lower, "<") ||
		strings.Contains(lower, "your_") || strings.Contains(lower, "changeme") || strings.Contains(lower, "placeholder")
}

func truthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") || strings.EqualFold(v, "always")
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return false
	}
}

func stringSlice(value any) []string {
	switch v := value.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

func truncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}
