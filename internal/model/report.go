package model

import (
	"sort"
	"time"
)

// SchemaVersion identifies the JSON report schema.
const SchemaVersion = "1.0"

// ScanError records a non-fatal problem encountered during a scan.
type ScanError struct {
	Scanner string `json:"scanner"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// Stats summarizes scanning work.
