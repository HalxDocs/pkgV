// Package system audits host-level persistence, shell configuration, cron,
// services, SSH access, PATH, and running processes for compromise indicators.
package system

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
