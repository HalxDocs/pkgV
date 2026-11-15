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
