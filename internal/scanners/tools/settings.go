package tools

import (
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func analyzeJSONSettings(path string, data []byte, parsed any, base string) []model.Finding {
	root, ok := parsed.(map[string]any)
	if !ok {
		return nil
	}
	var findings []model.Finding
	if enabled, ok := root["security.workspace.trust.enabled"]; ok && enabled == false {
		findings = append(findings, finding(
			"tools/vscode-workspace-trust-disabled", "VS Code workspace trust disabled", model.SeverityHigh,
			path, lineOfKey(data, "security.workspace.trust.enabled"), "Workspace trust is disabled, so untrusted repositories can run tasks and extensions."))
	}
	if enabled, ok := root["task.allowAutomaticTasks"]; ok && enabled == true {
		findings = append(findings, finding(
			"tools/vscode-auto-tasks", "VS Code runs folder tasks automatically", model.SeverityMedium,
			path, lineOfKey(data, "task.allowAutomaticTasks"), "Automatic tasks can execute repository-controlled commands when the folder opens."))
	}
	if enabled, ok := root["chat.tools.autoApprove"]; ok && enabled == true {
		findings = append(findings, finding(
			"tools/vscode-chat-auto-approve", "VS Code chat auto-approves tools", model.SeverityHigh,
			path, lineOfKey(data, "chat.tools.autoApprove"), "Chat tools are approved without user confirmation."))
	}
	for _, key := range []string{"terminal.integrated.env.linux", "terminal.integrated.env.osx", "terminal.integrated.env.windows"} {
		if env, ok := root[key].(map[string]any); ok {
			for name, raw := range env {
				value, _ := raw.(string)
				if looksSecretName(name) && value != "" && !looksLikePlaceholder(value) {
					findings = append(findings, finding(
						"tools/vscode-terminal-secret", "VS Code terminal environment contains a secret", model.SeverityHigh,
						path, lineOfKey(data, key), "Terminal environment injects credential "+name+" into every shell."))
					break
				}
			}
		}
	}
	if skip, ok := root["dangerouslySkipPermissions"]; ok && truthy(skip) {
		findings = append(findings, finding(
			"tools/claude-skip-permissions", "Claude Code skips permission prompts", model.SeverityCritical,
			path, lineOfKey(data, "dangerouslySkipPermissions"), "Claude Code is configured to run tools without permission prompts."))
	}
	if permissions, ok := root["permissions"].(map[string]any); ok {
		if mode, _ := permissions["defaultMode"].(string); strings.EqualFold(mode, "bypassPermissions") {
			findings = append(findings, finding(
				"tools/claude-bypass-mode", "Claude Code bypasses permission checks", model.SeverityCritical,
				path, lineOfKey(data, "defaultMode"), "Claude Code defaultMode is bypassPermissions."))
		}
		if allowed := stringSlice(permissions["allow"]); len(allowed) > 0 {
			for _, tool := range allowed {
				if tool == "*" || strings.HasPrefix(tool, "Bash") {
					findings = append(findings, finding(
						"tools/claude-broad-permission", "Claude Code allows broad shell access", model.SeverityHigh,
						path, lineOfKey(data, "allow"), "Permission list grants "+tool+" without a narrow matcher."))
					break
				}
			}
		}
	}
	if helper, ok := root["apiKeyHelper"].(string); ok && strings.TrimSpace(helper) != "" {
		findings = append(findings, finding(
			"tools/claude-api-key-helper", "Claude Code executes a credential helper", model.SeverityMedium,
			path, lineOfKey(data, "apiKeyHelper"), "apiKeyHelper runs a command to retrieve credentials: "+truncate(helper, 100)))
	}
	if hooks, ok := root["hooks"].(map[string]any); ok {
		for _, hook := range hooks {
			if command := findCommand(hook); command != "" {
				lower := strings.ToLower(command)
				if strings.Contains(lower, "curl") || strings.Contains(lower, "wget") || strings.Contains(lower, "bash -c") {
					findings = append(findings, finding(
						"tools/claude-hook-download", "Claude Code hook runs a network command", model.SeverityHigh,
						path, lineOfKey(data, "hooks"), "A Claude Code hook executes: "+truncate(command, 120)))
				}
			}
		}
	}
	if permission, ok := root["permission"].(map[string]any); ok {
		for key, value := range permission {
			if (key == "bash" || key == "*" || key == "edit") && strings.EqualFold(toString(value), "allow") {
				findings = append(findings, finding(
					"tools/opencode-broad-permission", "OpenCode permission is set to allow", model.SeverityHigh,
					path, lineOfKey(data, "permission"), "Permission "+key+" is allowed without prompting."))
			}
		}
	}
	// Keep the base parameter meaningful for future config-specific checks.
	_ = base
	_ = filepath.Base
	return findings
}

func analyzeVSCodeTasks(path string, data []byte, parsed any, base string) []model.Finding {
	if !strings.EqualFold(filepath.Base(path), "tasks.json") && base != "tasks.json" {
		return nil
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		return nil
	}
	tasks, ok := root["tasks"].([]any)
	if !ok {
		return nil
	}
	var findings []model.Finding
	for _, item := range tasks {
		task, ok := item.(map[string]any)
		if !ok {
			continue
		}
		runOn := ""
		if options, ok := task["runOptions"].(map[string]any); ok {
			runOn, _ = options["runOn"].(string)
		}
		if runOn != "folderOpen" {
			continue
		}
		command := strings.TrimSpace(strings.Join(append(stringSlice(task["command"]), stringSlice(task["args"])...), " "))
		line := lineOfKey(data, "folderOpen")
		if suspiciousTaskCommand(command) {
			findings = append(findings, finding(
				"tools/vscode-task-download", "VS Code task downloads or executes code on folder open", model.SeverityHigh,
				path, line, "A folderOpen task runs: "+truncate(command, 140)))
		} else {
			findings = append(findings, finding(
				"tools/vscode-task-folder-open", "VS Code task runs automatically on folder open", model.SeverityMedium,
				path, line, "A task runs automatically when the repository is opened: "+truncate(command, 120)))
		}
	}
	return findings
}

func analyzeTOML(path string, data []byte) []model.Finding {
	lines := strings.Split(string(data), "\n")
	var findings []model.Finding
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "approval_policy") && strings.Contains(lower, "never"):
			findings = append(findings, finding(
				"tools/codex-no-approval", "Codex approval policy is never", model.SeverityHigh,
				path, i+1, "Codex is configured to run commands without approval."))
		case strings.HasPrefix(lower, "sandbox_mode") && strings.Contains(lower, "danger-full-access"):
			findings = append(findings, finding(
				"tools/codex-full-access", "Codex sandbox disabled", model.SeverityCritical,
				path, i+1, "Codex runs with danger-full-access, outside any sandbox."))
		case strings.Contains(lower, "npx") && strings.Contains(lower, "-y"):
			findings = append(findings, finding(
				"tools/codex-unpinned-mcp", "Codex MCP server runs an unpinned npx package", model.SeverityHigh,
				path, i+1, "Codex launches an MCP server through npx -y."))
		}
	}
	return findings
}

func findCommand(value any) string {
	switch v := value.(type) {
	case map[string]any:
		if command, ok := v["command"].(string); ok {
			return command
		}
		for _, child := range v {
			if found := findCommand(child); found != "" {
				return found
			}
		}
	case []any:
		for _, child := range v {
			if found := findCommand(child); found != "" {
				return found
			}
		}
	}
	return ""
}

func suspiciousTaskCommand(command string) bool {
	lower := strings.ToLower(command)
	for _, needle := range []string{"curl", "wget", "http://", "https://", "powershell", "bash -c", "sh -c", "node -e", "python -c", "base64"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func toString(value any) string {
	text, _ := value.(string)
	return text
}
