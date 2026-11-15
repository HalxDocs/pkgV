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
