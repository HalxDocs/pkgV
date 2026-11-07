package output

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

