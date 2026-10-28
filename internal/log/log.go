// Package log provides the small amount of diagnostics pkgV needs.
package log

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// Level controls diagnostic verbosity.
type Level int

