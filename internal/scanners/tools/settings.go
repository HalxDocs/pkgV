package tools

import (
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func analyzeJSONSettings(path string, data []byte, parsed any, base string) []model.Finding {
	root, ok := parsed.(map[string]any)
	if !ok {
		return nil
	}
	var findings []model.Finding
