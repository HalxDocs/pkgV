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
