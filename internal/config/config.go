// Package config loads and validates pkgV configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"gopkg.in/yaml.v3"
)

const maxConfigSize = 1 << 20

// DefaultFileSize is the default maximum size of a file pkgV will read.
const DefaultFileSize int64 = 2 << 20

// Config is the effective pkgV configuration.
