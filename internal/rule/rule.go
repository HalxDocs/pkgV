// Package rule defines pkgV's portable YAML detection rules.
package rule

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/glob"
	"github.com/HalxDocs/pkgV/internal/model"
)

// Detection types.
