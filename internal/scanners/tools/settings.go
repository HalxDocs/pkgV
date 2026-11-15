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
