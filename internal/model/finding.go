package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
)

// Finding is one suspicious observation produced by a scanner.
type Finding struct {
	RuleID      string   `json:"rule_id" yaml:"rule_id"`
	Title       string   `json:"title" yaml:"title"`
	Severity    Severity `json:"severity" yaml:"severity"`
	Category    string   `json:"category" yaml:"category"`
	Confidence  string   `json:"confidence,omitempty" yaml:"confidence,omitempty"`
