package npm

import (
	"sort"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

// popularPackages is intentionally small: it catches cheap lookalikes without
// pretending to be a complete registry popularity database.
