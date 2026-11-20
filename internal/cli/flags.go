package cli

import (
	"fmt"
	"strings"

	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/spf13/cobra"
)

type scanFlags struct {
	format         string
	severity       string
	failOn         string
	scanners       []string
	all            bool
