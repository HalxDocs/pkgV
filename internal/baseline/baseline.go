// Package baseline stores accepted finding fingerprints so repeat scans can
// focus on new regressions.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
