// Command pkgv scans repositories, npm projects, and local tooling for
// malicious or suspicious content.
package main

import (
	"os"

	"github.com/HalxDocs/pkgV/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
