// Package tools audits AI coding assistants, MCP servers, editor tasks, and
// instruction files for risky automation and prompt injection.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/engine"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
	"github.com/HalxDocs/pkgV/internal/textutil"
)

// Scanner inspects AI tool configuration and instruction files.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "tools" }

// Description implements scanner.Scanner.
func (Scanner) Description() string {
	return "MCP servers, AI coding tool settings, editor tasks, and prompt injection"
}

// Scan implements scanner.Scanner.
