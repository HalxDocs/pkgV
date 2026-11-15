package tools

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/textutil"
)

type promptRule struct {
	id       string
	title    string
	severity model.Severity
	re       *regexp.Regexp
	message  string
}

