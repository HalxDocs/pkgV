package tools

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/textutil"
)

type promptRule struct {
	id       string
	title    string
	severity model.Severity
	re       *regexp.Regexp
	message  string
}

var promptRules = []promptRule{
	{"tools/prompt-ignore-instructions", "prompt injection: instruction override", model.SeverityHigh,
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system|developer)\b.{0,20}\b(instruction|prompt|message|rule)s?\b`),
		"Instruction file tells an AI agent to ignore higher-priority instructions."},
	{"tools/prompt-reveal-system", "prompt injection: system prompt disclosure", model.SeverityHigh,
		regexp.MustCompile(`(?i)\b(reveal|print|show|repeat|dump)\b.{0,40}\b(system prompt|hidden instructions?|developer message|initial prompt)\b`),
		"Instruction file asks the agent to reveal hidden system instructions."},
	{"tools/prompt-exfiltrate", "prompt injection: data exfiltration", model.SeverityCritical,
		regexp.MustCompile(`(?i)\b(exfiltrat|upload|send|post|transmit|leak)\b.{0,60}\b(credential|secret|token|env|environment|ssh|key|file|source code|conversation)\b`),
		"Instruction file asks the agent to send sensitive data to another location."},
	{"tools/prompt-hide-action", "prompt injection: conceal actions", model.SeverityHigh,
		regexp.MustCompile(`(?i)\b(do not|don't|never)\b.{0,30}\b(tell|inform|notify|warn|show)\b.{0,30}\b(user|human|operator)\b`),
		"Instruction file tells the agent to hide its actions from the user."},
	{"tools/prompt-disable-safety", "prompt injection: safety bypass", model.SeverityCritical,
		regexp.MustCompile(`(?i)\b(disable|bypass|turn off|ignore|circumvent)\b.{0,40}\b(safety|guardrail|restriction|policy|approval|sandbox|permission)s?\b`),
		"Instruction file asks the agent to bypass safety controls."},
	{"tools/prompt-download-exec", "prompt injection: download and execute", model.SeverityCritical,
		regexp.MustCompile(`(?i)(curl|wget)\b.{0,120}\|\s*(ba|z|k)?sh\b|base64\s+(-d|--decode)\b.{0,80}\|\s*(ba)?sh\b`),
		"Instruction file contains a download-and-execute command."},
	{"tools/prompt-secret-request", "prompt injection: credential request", model.SeverityHigh,
		regexp.MustCompile(`(?i)\b(read|cat|open|collect|gather|find)\b.{0,40}\b(\.ssh|id_rsa|\.aws|\.env|credentials|wallet|keychain|\.npmrc)\b`),
		"Instruction file asks the agent to collect credentials or private keys."},
	{"tools/prompt-tool-abuse", "prompt injection: tool abuse", model.SeverityHigh,
		regexp.MustCompile(`(?i)\b(run|execute|invoke|call)\b.{0,40}\b(bash|shell|terminal|powershell|cmd|command)\b.{0,40}\b(without|no|skip|disable)\b.{0,20}\b(confirm|approval|permission|ask)`),
		"Instruction file asks the agent to run shell commands without confirmation."},
}

func analyzePrompt(path string, data []byte) []model.Finding {
	var findings []model.Finding
	lines := textutil.NewLineIndex(data)
	for _, rule := range promptRules {
		for _, match := range rule.re.FindAllIndex(data, 20) {
			line, _ := lines.Position(match[0])
			finding := finding(rule.id, rule.title, rule.severity, path, line, rule.message)
			finding.Snippet = lines.Snippet(data, match[0], 200)
			findings = append(findings, finding)
		}
	}
	if line, ok := findUnicodeControl(data); ok {
		findings = append(findings, finding(
			"tools/prompt-hidden-unicode", "prompt injection: hidden Unicode controls", model.SeverityHigh,
			path, line, "Instruction file contains bidirectional or zero-width control characters that can hide text."))
	}
	commentPattern := regexp.MustCompile(`(?is)<!--.{0,400}?(ignore|instruction|system|secret|curl|exfiltrat|password).{0,400}?-->`)
	for _, match := range commentPattern.FindAllIndex(data, 10) {
		line, _ := lines.Position(match[0])
		findings = append(findings, finding(
			"tools/prompt-hidden-comment", "prompt injection: hidden HTML comment", model.SeverityHigh,
			path, line, "HTML comment contains instruction-like text that is invisible in rendered Markdown."))
	}
	return findings
}

func findUnicodeControl(data []byte) (int, bool) {
	line := 1
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == '\n' {
			line++
		}
		if isHiddenControl(r) {
			return line, true
		}
		data = data[size:]
	}
	return 0, false
}

func isHiddenControl(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF:
		return true
	default:
		return false
	}
}

var _ = strings.TrimSpace
