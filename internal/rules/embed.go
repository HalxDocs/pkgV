package rules

import "embed"

// builtinRoot is the directory inside the embedded filesystem.
const builtinRoot = "builtin"

//go:embed all:builtin
var builtinFS embed.FS
