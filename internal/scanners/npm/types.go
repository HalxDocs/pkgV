// Package npm audits JavaScript and TypeScript projects and installed npm
// packages without executing any project code.
package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
