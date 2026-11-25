package rules

import "testing"

func TestLoadBuiltin(t *testing.T) {
	set, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() < 60 {
