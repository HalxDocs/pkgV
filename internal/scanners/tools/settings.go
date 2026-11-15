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
