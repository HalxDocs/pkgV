package detonate

import (
	"strings"
	"testing"
)

func TestWinPathToWSL(t *testing.T) {
	cases := map[string]string{
		`C:\Users\me\work`:     "/mnt/c/Users/me/work",
		"d:/tmp/x":             "/mnt/d/tmp/x",
		`\\wsl$\Ubuntu\home\x`: "",
		`relative\path`:        "",
		"/already/unix":        "",
	}
	for in, want := range cases {
		if got := winPathToWSL(in); got != want {
			t.Errorf("winPathToWSL(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSandboxProfile(t *testing.T) {
	p := sandboxProfile("/tmp/w", "/tmp/t", "/tmp/h", false)
	for _, want := range []string{"(deny default)", "(subpath \"/tmp/w\")", "(subpath \"/tmp/t\")", "(literal \"/dev/null\")"} {
		if !strings.Contains(p, want) {
			t.Errorf("profile missing %q:\n%s", want, p)
		}
	}
	if strings.Contains(p, "network-outbound") {
		t.Errorf("network should be denied by default:\n%s", p)
	}
	p2 := sandboxProfile("/tmp/w", "/tmp/t", "/tmp/h", true)
	if !strings.Contains(p2, "(allow network-outbound)") {
		t.Errorf("allowNet profile missing network allowance:\n%s", p2)
	}
}

func TestShellJoinQuoting(t *testing.T) {
	got := shellJoin([]string{"bwrap", "--bind", "/mnt/c/my work", "a'b", "$HOME"})
	if !strings.Contains(got, "'/mnt/c/my work'") || !strings.Contains(got, `'\''`) && !strings.Contains(got, "a'\\''b") {
		t.Fatalf("shellJoin=%q", got)
	}
	if shellQuote("") != "''" {
		t.Fatal("empty quote")
	}
}

func TestLinuxBwrapArgsNetToggle(t *testing.T) {
	noNet := linuxBwrapArgs("/w", "/t", "/h", []string{"true"}, false, "/usr/bin")
	hasNet := false
	for _, a := range noNet {
		if a == "--unshare-net" {
			hasNet = true
		}
	}
	if !hasNet {
		t.Fatal("expected --unshare-net by default")
	}
	withNet := linuxBwrapArgs("/w", "/t", "/h", []string{"true"}, true, "/usr/bin")
	for _, a := range withNet {
		if a == "--unshare-net" {
			t.Fatal("network should not be unshared when allowed")
		}
	}
}
