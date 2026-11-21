package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/HalxDocs/pkgV/internal/baseline"
	"github.com/HalxDocs/pkgV/internal/config"
	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/output"
	"github.com/HalxDocs/pkgV/internal/report"
	"github.com/HalxDocs/pkgV/internal/rules"
