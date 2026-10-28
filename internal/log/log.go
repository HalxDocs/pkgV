// Package log provides the small amount of diagnostics pkgV needs.
package log

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// Level controls diagnostic verbosity.
type Level int

const (
	LevelQuiet Level = iota
	LevelNormal
	LevelVerbose
	LevelDebug
)

// Logger writes human-readable diagnostics to stderr.
type Logger struct {
	mu    sync.Mutex
	out   io.Writer
	level Level
}

// New creates a logger targeting out.
func New(out io.Writer, level Level) *Logger {
	if out == nil {
		out = os.Stderr
	}
	return &Logger{out: out, level: level}
}

// Default is a normal-verbosity stderr logger.
var Default = New(os.Stderr, LevelNormal)

func (l *Logger) log(level Level, prefix, format string, args ...any) {
	if l == nil || level > l.level || l.level == LevelQuiet {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.out, "%s%s\n", prefix, fmt.Sprintf(format, args...))
}

// Infof logs a normal informational message.
func (l *Logger) Infof(format string, args ...any) { l.log(LevelNormal, "", format, args...) }

// Verbosef logs a message only in verbose mode.
func (l *Logger) Verbosef(format string, args ...any) { l.log(LevelVerbose, "pkgv: ", format, args...) }

// Debugf logs a message only in debug mode.
func (l *Logger) Debugf(format string, args ...any) {
	l.log(LevelDebug, "pkgv[debug]: ", format, args...)
}

// Warnf logs a warning even in normal mode.
func (l *Logger) Warnf(format string, args ...any) {
	if l == nil || l.level == LevelQuiet {
		return
	}
	l.log(LevelNormal, "pkgv: warning: ", format, args...)
}
