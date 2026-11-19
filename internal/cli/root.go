// Package cli implements the pkgv command-line interface.
package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/log"
	"github.com/HalxDocs/pkgV/internal/version"
	"github.com/spf13/cobra"
)

// ErrFindings indicates that the scan completed and found issues at or above
// the configured failure threshold.
var ErrFindings = errors.New("findings at or above failure threshold")

// ExitError carries a process exit code through Cobra.
type ExitError struct {
	Code int
	Err  error
}

