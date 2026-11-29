// Package lang is pkgV's registry of programming languages, file types, and
// package ecosystems. It is data-driven so every scanner agrees on what a
// file is, regardless of the language it was written in.
package lang

import (
	"path/filepath"
	"sort"
	"strings"
)

// Category classifies a file by how pkgV should treat its bytes.
type Category string

const (
	CategorySource  Category = "source"  // text source code
	CategoryScript  Category = "script"  // interpreted scripts & config
	CategoryText    Category = "text"    // docs, data, markup
	CategoryBinary  Category = "binary"  // compiled executables/libraries
	CategoryArchive Category = "archive" // zip/tar/jar/wheel packages
	CategoryUnknown Category = "unknown"
)

// Info describes one recognized language or file type.
type Info struct {
	Name      string
	Exts      []string //extensions incl. dot, lower-case
	Filenames []string //exact base names, lower-case
	Ecosystem string   // package ecosystem: npm, pip, cargo, gem, maven...
	Category  Category
}

// Registry entries. Add a language by adding one row here.
var registry = []Info{
	{Name: "Go", Exts: []string{".go"}, Ecosystem: "go modules", Category: CategorySource},
	{Name: "Rust", Exts: []string{".rs"}, Ecosystem: "cargo", Category: CategorySource},
	{Name: "C", Exts: []string{".c", ".h"}, Ecosystem: "conan/vcpkg", Category: CategorySource},
	{Name: "C++", Exts: []string{".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".inl", ".tpp"}, Ecosystem: "conan/vcpkg", Category: CategorySource},
	{Name: "Objective-C", Exts: []string{".m", ".mm"}, Ecosystem: "cocoapods", Category: CategorySource},
	{Name: "Java", Exts: []string{".java"}, Ecosystem: "maven/gradle", Category: CategorySource},
	{Name: "Kotlin", Exts: []string{".kt", ".kts"}, Ecosystem: "gradle", Category: CategorySource},
	{Name: "Scala", Exts: []string{".scala", ".sc"}, Ecosystem: "sbt", Category: CategorySource},
	{Name: "Groovy", Exts: []string{".groovy"}, Ecosystem: "gradle", Category: CategorySource},
	{Name: "C#", Exts: []string{".cs"}, Ecosystem: "nuget", Category: CategorySource},
	{Name: "F#", Exts: []string{".fs", ".fsx"}, Ecosystem: "nuget", Category: CategorySource},
	{Name: "VB.NET", Exts: []string{".vb"}, Ecosystem: "nuget", Category: CategorySource},
	{Name: "Swift", Exts: []string{".swift"}, Ecosystem: "swiftpm/cocoapods", Category: CategorySource},
	{Name: "Python", Exts: []string{".py", ".pyw", ".pyi"}, Ecosystem: "pip/poetry", Category: CategoryScript},
	{Name: "JavaScript", Exts: []string{".js", ".mjs", ".cjs", ".jsx"}, Ecosystem: "npm", Category: CategoryScript},
	{Name: "TypeScript", Exts: []string{".ts", ".tsx", ".mts", ".cts"}, Ecosystem: "npm", Category: CategoryScript},
	{Name: "Ruby", Exts: []string{".rb", ".rake", ".gemspec", ".ru"}, Ecosystem: "rubygems", Category: CategoryScript},
	{Name: "PHP", Exts: []string{".php", ".phtml"}, Ecosystem: "composer", Category: CategoryScript},
	{Name: "Perl", Exts: []string{".pl", ".pm"}, Ecosystem: "cpan", Category: CategoryScript},
	{Name: "Lua", Exts: []string{".lua"}, Ecosystem: "luarocks", Category: CategoryScript},
	{Name: "Shell", Exts: []string{".sh", ".bash", ".zsh", ".ksh", ".fish"}, Filenames: []string{".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile"}, Ecosystem: "shell", Category: CategoryScript},
	{Name: "PowerShell", Exts: []string{".ps1", ".psm1", ".psd1"}, Ecosystem: "psgallery", Category: CategoryScript},
	{Name: "Batch/CMD", Exts: []string{".bat", ".cmd"}, Ecosystem: "windows", Category: CategoryScript},
	{Name: "Elixir", Exts: []string{".ex", ".exs"}, Ecosystem: "mix/hex", Category: CategorySource},
	{Name: "Erlang", Exts: []string{".erl", ".hrl"}, Ecosystem: "rebar3", Category: CategorySource},
	{Name: "Haskell", Exts: []string{".hs", ".lhs"}, Ecosystem: "cabal/stack", Category: CategorySource},
	{Name: "Julia", Exts: []string{".jl"}, Ecosystem: "julia", Category: CategorySource},
	{Name: "R", Exts: []string{".r"}, Ecosystem: "cran", Category: CategoryScript},
	{Name: "Dart/Flutter", Exts: []string{".dart"}, Ecosystem: "pub", Category: CategorySource},
	{Name: "Zig", Exts: []string{".zig"}, Ecosystem: "zig", Category: CategorySource},
	{Name: "Nim", Exts: []string{".nim", ".nims"}, Ecosystem: "nimble", Category: CategorySource},
	{Name: "Crystal", Exts: []string{".cr"}, Ecosystem: "shards", Category: CategorySource},
	{Name: "D", Exts: []string{".d"}, Ecosystem: "dub", Category: CategorySource},
	{Name: "V", Exts: []string{".v"}, Ecosystem: "vpm", Category: CategorySource},
	{Name: "Assembly", Exts: []string{".asm", ".s", ".S"}, Ecosystem: "", Category: CategorySource},
	{Name: "SQL", Exts: []string{".sql"}, Ecosystem: "db", Category: CategoryScript},
	{Name: "HTML", Exts: []string{".html", ".htm", ".xhtml"}, Category: CategoryText},
	{Name: "Vue", Exts: []string{".vue"}, Ecosystem: "npm", Category: CategorySource},
	{Name: "Svelte", Exts: []string{".svelte"}, Ecosystem: "npm", Category: CategorySource},
	{Name: "CSS", Exts: []string{".css", ".scss", ".sass", ".less"}, Category: CategoryText},
	{Name: "JSON", Exts: []string{".json", ".jsonc"}, Category: CategoryText},
	{Name: "YAML", Exts: []string{".yaml", ".yml"}, Category: CategoryText},
	{Name: "TOML", Exts: []string{".toml"}, Category: CategoryText},
	{Name: "XML", Exts: []string{".xml", ".plist"}, Category: CategoryText},
	{Name: "Markdown", Exts: []string{".md", ".markdown", ".mdc"}, Category: CategoryText},
	{Name: "Dockerfile", Filenames: []string{"dockerfile", "containerfile"}, Category: CategoryScript},
	{Name: "Makefile", Filenames: []string{"makefile", "gnumakefile"}, Category: CategoryScript},
	{Name: "CMake", Filenames: []string{"cmakelists.txt"}, Exts: []string{".cmake"}, Category: CategoryScript},
	{Name: "WebAssembly", Exts: []string{".wasm"}, Category: CategoryBinary},
	{Name: "Java bytecode", Exts: []string{".class"}, Ecosystem: "maven/gradle", Category: CategoryBinary},
	{Name: "Python bytecode", Exts: []string{".pyc", ".pyo"}, Ecosystem: "pip", Category: CategoryBinary},
	{Name: "Native binary", Exts: []string{".exe", ".dll", ".so", ".dylib", ".elf", ".bin", ".o", ".a", ".lib", ".obj", ".sys", ".msi", ".dmg", ".appimage", ".deb", ".rpm", ".apk"}, Filenames: []string{"a.out"}, Category: CategoryBinary},
}

// byExt / byName indexes built once.
var byExt, byName = buildIndexes()

func buildIndexes() (map[string]Info, map[string]Info) {
	e, n := map[string]Info{}, map[string]Info{}
	for _, info := range registry {
		for _, ext := range info.Exts {
			k := strings.ToLower(ext)
			if _, ok := e[k]; !ok {
				e[k] = info
			}
		}
		for _, name := range info.Filenames {
			k := strings.ToLower(name)
			if _, ok := n[k]; !ok {
				n[k] = info
			}
		}
	}
	return e, n
}

// Detect returns the language/file info for a path, if recognized.
func Detect(path string) (Info, bool) {
	base := strings.ToLower(filepath.Base(path))
	if info, ok := byName[base]; ok {
		return info, true
	}
	ext := strings.ToLower(filepath.Ext(base))
	if info, ok := byExt[ext]; ok {
		return info, true
	}
	return Info{}, false
}

// CategoryOf returns the category for a path (CategoryUnknown if no match).
func CategoryOf(path string) Category {
	if info, ok := Detect(path); ok {
		return info.Category
	}
	return CategoryUnknown
}

// IsBinaryName reports whether the name looks like a compiled artifact.
func IsBinaryName(path string) bool { return CategoryOf(path) == CategoryBinary }

// IsArchiveName reports whether the name looks like a package/archive.
func IsArchiveName(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
		".jar", ".war", ".ear", ".nupkg", ".whl", ".gem", ".deb", ".rpm", ".apk", ".ipa":
		return true
	}
	return false
}

// All returns every registry entry in declaration order.
func All() []Info { return append([]Info(nil), registry...) }

// Names returns sorted unique language names in the registry.
func Names() []string {
	seen := map[string]struct{}{}
	for _, info := range registry {
		seen[info.Name] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// EcosystemOf returns the package ecosystem for a path, or "".
func EcosystemOf(path string) string {
	if info, ok := Detect(path); ok {
		return info.Ecosystem
	}
	return ""
}
