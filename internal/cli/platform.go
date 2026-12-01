package cli

import (
	"os"
	"runtime"
)

// fullSystemRoot returns the filesystem root for whole-computer scans:
// "/" on Unix, the system drive rooted path on Windows.
func fullSystemRoot() string {
	if runtime.GOOS == "windows" {
		drive := os.Getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		return drive + "\\"
	}
	return "/"
}
