package lang

import "testing"

func TestDetectLanguages(t *testing.T) {
	cases := map[string]Category{
		"main.go": CategorySource, "lib.rs": CategorySource, "App.java": CategorySource,
		"Program.cs": CategorySource, "script.rb": CategoryScript, "index.php": CategoryScript,
		"app.py": CategoryScript, "run.sh": CategoryScript, "x.ps1": CategoryScript,
		"main.swift": CategorySource, "main.dart": CategorySource, "lib.ex": CategorySource,
		"tool.exe": CategoryBinary, "libfoo.so": CategoryBinary, "A.class": CategoryBinary,
		"Dockerfile": CategoryScript, "Makefile": CategoryScript,
	}
	for path, want := range cases {
		if got := CategoryOf(path); got != want {
			t.Errorf("%s category=%s want %s", path, got, want)
		}
	}
	if !IsArchiveName("pkg.zip") || !IsArchiveName("lib.jar") || IsArchiveName("main.go") {
		t.Fatal("archive detection")
	}
	if len(Names()) < 35 {
		t.Fatalf("expected 35+ languages, got %d", len(Names()))
	}
	if EcosystemOf("Cargo.toml") != "" && EcosystemOf("x.rs") != "cargo" {
		t.Fatal("rust ecosystem")
	}
}
