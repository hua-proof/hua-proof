// Command port-output replays the 91 conformance cases and writes out/port-output.json in the
// format of ports/CONTRACT.md, for the reference to cross-check (library/tools/verify-port-output.mjs).
// Run it from ports/go: go run ./cmd/port-output
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	huaproof "github.com/hua-proof/hua-proof/ports/go"
)

const T = int64(1_800_000_000_000)

type output struct {
	Language    string `json:"language"`
	Conformance struct {
		Passed int `json:"passed"`
		Failed int `json:"failed"`
	} `json:"conformance"`
	Ed25519 struct {
		Signing []string `json:"signing"`
	} `json:"ed25519"`
	MLDSA65 struct {
		ID        string            `json:"id"`
		Role      string            `json:"role"`
		PublicKey string            `json:"publicKey"`
		Token     string            `json:"token"`
		Expected  huaproof.Expected `json:"expected"`
		Now       int64             `json:"now"`
	} `json:"mldsa65"`
	Composite struct {
		ID        string            `json:"id"`
		Role      string            `json:"role"`
		PublicKey string            `json:"publicKey"`
		Token     string            `json:"token"`
		Expected  huaproof.Expected `json:"expected"`
		Now       int64             `json:"now"`
	} `json:"composite"`
	Managed struct {
		Token    string            `json:"token"`
		Expected huaproof.Expected `json:"expected"`
		Now      int64             `json:"now"`
	} `json:"managed"`
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "port-output: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	vectors := flag.String("vectors", "../../library/vectors/conformance-v1.json", "conformance vectors file")
	outPath := flag.String("out", "out/port-output.json", "output file")
	flag.Parse()

	v, err := huaproof.LoadVectors(*vectors)
	if err != nil {
		fail("unreadable vectors: %v", err)
	}
	rep, err := huaproof.RunConformance(v)
	if err != nil {
		fail("replay failed: %v", err)
	}
	var out output
	out.Language = "go"
	out.Conformance.Passed, out.Conformance.Failed = rep.Counts()
	for _, c := range rep.Cases {
		if !c.OK {
			fmt.Fprintf(os.Stderr, "FAIL %s / %s: expected %s, got %s\n", c.Group, c.Label, c.Want, c.Got)
		}
	}
	out.Ed25519.Signing = rep.SigningTokens

	// ML-DSA-65 proof from a fresh port key; checked here before being written.
	pq, err := huaproof.NewPQIdentity("port-pq", "service")
	if err != nil {
		fail("%v", err)
	}
	pqExpected := huaproof.Expected{Subject: "port-pq", Role: "service", Purpose: "door-command", Audience: "lock-17"}
	pqToken, err := huaproof.SignPQ(pq, huaproof.SignOptions{Purpose: pqExpected.Purpose, Audience: pqExpected.Audience,
		Body: []byte("open"), Now: huaproof.Int64(T), TTLMs: huaproof.Int64(60_000)})
	if err != nil {
		fail("%v", err)
	}
	pin, err := huaproof.NewPQPin(pq.ID, pq.Role, pq.PublicKey())
	if err != nil {
		fail("%v", err)
	}
	if r, err := huaproof.VerifyPQ(pqToken, []*huaproof.PQPin{pin}, pqExpected, T); err != nil || r.Status != "accepted" {
		fail("the port's ML-DSA-65 proof does not verify: %v %v", r, err)
	}
	out.MLDSA65.ID, out.MLDSA65.Role, out.MLDSA65.PublicKey = pq.ID, pq.Role, pq.PublicKey()
	out.MLDSA65.Token, out.MLDSA65.Expected, out.MLDSA65.Now = pqToken, pqExpected, T

	// Profile-3 proof (one proof, two signatures) from a fresh port key; checked here before being written.
	both, err := huaproof.NewCompositeIdentity("port-composite", "service")
	if err != nil {
		fail("%v", err)
	}
	cExpected := huaproof.Expected{Subject: "port-composite", Role: "service", Purpose: "door-command", Audience: "lock-17"}
	cToken, err := huaproof.SignComposite(both, huaproof.SignOptions{Purpose: cExpected.Purpose, Audience: cExpected.Audience,
		Body: []byte("open"), Now: huaproof.Int64(T), TTLMs: huaproof.Int64(60_000)})
	if err != nil {
		fail("%v", err)
	}
	cPin, err := huaproof.NewCompositePin(both.ID, both.Role, both.PublicKey())
	if err != nil {
		fail("%v", err)
	}
	if r, err := huaproof.VerifyComposite(cToken, []*huaproof.CompositePin{cPin}, cExpected, T); err != nil || r.Status != "accepted" {
		fail("the port's profile-3 proof does not verify: %v %v", r, err)
	}
	out.Composite.ID, out.Composite.Role, out.Composite.PublicKey = both.ID, both.Role, both.PublicKey()
	out.Composite.Token, out.Composite.Expected, out.Composite.Now = cToken, cExpected, T

	// Managed packet signed with the seeded 'control-service' identity (public test material).
	var seed []byte
	for _, k := range v.Trust.Identities {
		if k.ID == "control-service" {
			seed, err = base64.RawURLEncoding.DecodeString(k.Seed)
			if err != nil {
				fail("%v", err)
			}
		}
	}
	if seed == nil {
		fail("control-service identity missing from the vectors")
	}
	bank, err := huaproof.NewIdentityFromSeed("control-service", "service", seed)
	if err != nil {
		fail("%v", err)
	}
	managedNow := T + 100
	managedExpected := huaproof.Expected{Subject: "control-service", Role: "service", Purpose: "command", Audience: "machine-17"}
	mToken, err := huaproof.SignManagedPacket(bank, v.Trust.Realm, "machine-17", huaproof.SignOptions{Purpose: "command",
		Body: []byte("start from the Go port"), Now: huaproof.Int64(managedNow)})
	if err != nil {
		fail("%v", err)
	}
	// Self-check with the port's own realm, after the first snapshot of the vectors.
	tp := huaproof.TrustPolicy{Realm: v.Trust.Realm, Threshold: v.Trust.Policy.Threshold, MaxAgeMs: v.Trust.Policy.MaxAgeMs, MinSequence: v.Trust.Policy.MinSequence}
	for _, a := range v.Trust.Policy.Authorities {
		raw, _ := base64.RawURLEncoding.DecodeString(a.PublicKey)
		tp.Authorities = append(tp.Authorities, huaproof.Authority{ID: a.ID, PublicKey: raw})
	}
	realm, err := huaproof.NewTrustRealm(tp)
	if err != nil {
		fail("%v", err)
	}
	if r, err := realm.ApplySnapshot(v.Trust.Steps[0].Tokens, v.Trust.Steps[0].Now); err != nil || r.Status != "accepted" {
		fail("first trust snapshot refused: %v %v", r, err)
	}
	if r, err := realm.VerifyManaged(mToken, managedExpected, managedNow); err != nil || r.Status != "accepted" {
		fail("the port's managed packet does not verify: %v %v", r, err)
	}
	out.Managed.Token, out.Managed.Expected, out.Managed.Now = mToken, managedExpected, managedNow

	data, err := json.Marshal(out)
	if err != nil {
		fail("%v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fail("%v", err)
	}
	if err := os.WriteFile(*outPath, append(data, '\n'), 0o644); err != nil {
		fail("%v", err)
	}
	fmt.Printf("conformance: %d passed, %d failed; output written to %s\n", out.Conformance.Passed, out.Conformance.Failed, *outPath)
	if out.Conformance.Failed != 0 {
		os.Exit(1)
	}
}
