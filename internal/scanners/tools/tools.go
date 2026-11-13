// Package tools audits AI coding assistants, MCP servers, editor tasks, and
// instruction files for risky automation and prompt injection.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
