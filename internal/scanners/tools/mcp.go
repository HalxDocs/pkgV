package tools

import (
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

type serverEntry struct {
	Name       string
	Command    []string
	Args       []string
	URL        string
	Env        map[string]string
	Raw        map[string]any
	ConfigPath []string
}

