package detonate

import (
	"fmt"
	"testing"
)

func fakeLookPath(available map[string]bool) func(string) (string, error) {
	return func(name string) (string, error) {
		if available[name] {
			return "/usr/bin/" + name, nil
		}
		return "", fmt.Errorf("not found")
	}
}

func TestInstallPlanSelection(t *testing.T) {
	plan, ok := InstallPlanFor(fakeLookPath(map[string]bool{"apt-get": true}))
	if !ok || plan.Manager != "apt-get" || plan.Hint != "sudo apt-get install -y bubblewrap" {
		t.Fatalf("apt plan=%+v ok=%v", plan, ok)
	}
	plan, ok = InstallPlanFor(fakeLookPath(map[string]bool{"brew": true}))
	if !ok || plan.Manager != "brew" || len(plan.Args) == 0 || plan.Args[0] != "brew" {
		t.Fatalf("brew plan=%+v ok=%v", plan, ok)
	}
	// priority: apt-get wins over brew when both exist
	plan, _ = InstallPlanFor(fakeLookPath(map[string]bool{"apt-get": true, "brew": true, "dnf": true}))
	if plan.Manager != "apt-get" {
		t.Fatalf("priority broken: %+v", plan)
	}
	if _, ok := InstallPlanFor(fakeLookPath(map[string]bool{})); ok {
		t.Fatal("expected no plan when no manager exists")
	}
}

func TestAvailableOnThisMachine(t *testing.T) {
	// On machines without bwrap this documents the expected error shape.
	p, err := Available()
	if p == "" && err == nil {
		t.Fatal("empty path with nil error")
	}
}
