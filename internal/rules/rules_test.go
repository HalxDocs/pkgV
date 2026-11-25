package rules

import "testing"

func TestLoadBuiltin(t *testing.T) {
	set, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() < 60 {
		t.Fatalf("expected >=60 rules, got %d", set.Len())
	}
	for _, id := range []string{"secrets/aws-access-key", "shell/curl-pipe-shell", "npm/typosquat-dependency"} {
		_ = id // npm rules are scanner-native, not YAML; just check YAML ones below
	}
	for _, id := range []string{"secrets/aws-access-key", "shell/curl-pipe-shell", "crypto/xmrig"} {
		if _, ok := set.Get(id); !ok {
			t.Errorf("missing built-in rule %s", id)
		}
	}
	if len(set.Categories()) == 0 {
		t.Fatal("no categories")
	}
}
