package detonate

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// InstallPlan is a concrete package-manager invocation to install bubblewrap.
type InstallPlan struct {
	Manager string   // apt-get, dnf, pacman, apk, brew
	Args    []string // full argv including sudo where applicable
	Hint    string   // human-readable one-liner for docs/errors
}

func planFor(manager string) (InstallPlan, bool) {
	switch manager {
	case "apt-get":
		return InstallPlan{Manager: manager, Args: []string{"sudo", "apt-get", "install", "-y", "bubblewrap"}, Hint: "sudo apt-get install -y bubblewrap"}, true
	case "dnf":
		return InstallPlan{Manager: manager, Args: []string{"sudo", "dnf", "install", "-y", "bubblewrap"}, Hint: "sudo dnf install -y bubblewrap"}, true
	case "pacman":
		return InstallPlan{Manager: manager, Args: []string{"sudo", "pacman", "-S", "--noconfirm", "bubblewrap"}, Hint: "sudo pacman -S bubblewrap"}, true
	case "apk":
		return InstallPlan{Manager: manager, Args: []string{"sudo", "apk", "add", "bubblewrap"}, Hint: "sudo apk add bubblewrap"}, true
	case "brew":
		return InstallPlan{Manager: manager, Args: []string{"brew", "install", "bubblewrap"}, Hint: "brew install bubblewrap"}, true
	}
	return InstallPlan{}, false
}

var pmPriority = []string{"apt-get", "dnf", "pacman", "apk", "brew"}

// InstallPlanFor detects the first available supported package manager.
func InstallPlanFor(lookPath func(string) (string, error)) (InstallPlan, bool) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	for _, pm := range pmPriority {
		if _, err := lookPath(pm); err == nil {
			return planFor(pm)
		}
	}
	return InstallPlan{}, false
}

// InstallHint returns a one-liner telling the user how to install bubblewrap
// on this machine, or a generic pointer if no known manager is found.
func InstallHint() string {
	if plan, ok := InstallPlanFor(nil); ok {
		return plan.Hint
	}
	return "install bubblewrap with your package manager (apt/dnf/pacman/apk/brew)"
}

// Install runs the detected install command interactively (inherited
// stdio, so a sudo password prompt works). Callers must gate this behind
// an explicit user request (--install-bwrap).
func Install() error {
	if _, err := Available(); err == nil {
		return nil
	}
	plan, ok := InstallPlanFor(nil)
	if !ok {
		return fmt.Errorf("no supported package manager found (looked for apt-get, dnf, pacman, apk, brew); install bubblewrap manually")
	}
	cmd := exec.Command(plan.Args[0], plan.Args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("install bubblewrap via %q: %w", strings.Join(plan.Args, " "), err)
	}
	if _, err := Available(); err != nil {
		return fmt.Errorf("bubblewrap still not available after install: %w", err)
	}
	return nil
}
