// Package version exposes build metadata for pkgV.
package version

import (
	"fmt"
	"runtime"
)

// These values are overridden at build time with -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Info describes the running pkgV build.
