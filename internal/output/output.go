// Package output renders pkgV reports in human and machine formats.
package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/HalxDocs/pkgV/internal/model"
)

// Options controls report rendering.
