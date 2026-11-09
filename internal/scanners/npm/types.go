// Package npm audits JavaScript and TypeScript projects and installed npm
// packages without executing any project code.
package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

const maxManifestSize = 4 << 20

