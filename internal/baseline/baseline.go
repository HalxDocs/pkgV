// Package baseline stores accepted finding fingerprints so repeat scans can
// focus on new regressions.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

// Version is the baseline schema version.
const Version = "1"

// Baseline is a set of accepted finding fingerprints.
