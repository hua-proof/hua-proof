package huaproof

import "testing"

const vectorPath = "../../library/vectors/conformance-v1.json"

func TestConformanceVectors(t *testing.T) {
	v, err := LoadVectors(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := RunConformance(v)
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string]int{}
	for _, c := range rep.Cases {
		groups[c.Group]++
		if !c.OK {
			t.Errorf("%s / %s: want %s, got %s", c.Group, c.Label, c.Want, c.Got)
		}
	}
	want := map[string]int{"ed25519.signing": 3, "ed25519.verification": 20, "managedAudience": 3,
		"trust.apply": 17, "trust.packet": 4, "mldsa65.verification": 6,
		"weakKeys.pinning": 7, "weakKeys.trust": 7}
	for g, n := range want {
		if groups[g] != n {
			t.Errorf("group %s: %d cases, want %d", g, groups[g], n)
		}
	}
	passed, failed := rep.Counts()
	if passed != 91 || failed != 0 {
		t.Fatalf("conformance: %d passed, %d failed, want 91/0", passed, failed)
	}
	t.Logf("conformance: %d passed, %d failed", passed, failed)
}
