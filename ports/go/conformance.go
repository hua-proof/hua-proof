package huaproof

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

// Conformance vectors (library/vectors/conformance-v1.json), as produced by the reference.

type VectorIdentity struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Seed      string `json:"seed"`
	PublicKey string `json:"publicKey"`
	Kid       string `json:"kid"`
}

type vectorSignInput struct {
	Purpose  string `json:"purpose"`
	Audience string `json:"audience"`
	Body     string `json:"body"`
	Now      int64  `json:"now"`
	TTLMs    int64  `json:"ttlMs"`
	ID       string `json:"id"`
}

type Vectors struct {
	Ed25519 struct {
		Identities []VectorIdentity `json:"identities"`
		Revoked    []string         `json:"revoked"`
		Signing    []struct {
			Signer string          `json:"signer"`
			Input  vectorSignInput `json:"input"`
			Token  string          `json:"token"`
		} `json:"signing"`
		Verification []struct {
			Label    string   `json:"label"`
			Token    string   `json:"token"`
			Expected Expected `json:"expected"`
			Now      int64    `json:"now"`
			Status   string   `json:"status"`
			Reason   string   `json:"reason"`
		} `json:"verification"`
	} `json:"ed25519"`
	ManagedAudience []struct {
		Realm    string `json:"realm"`
		Audience string `json:"audience"`
		Value    string `json:"value"`
	} `json:"managedAudience"`
	Trust struct {
		Realm  string `json:"realm"`
		Policy struct {
			Authorities []struct {
				ID        string `json:"id"`
				PublicKey string `json:"publicKey"`
			} `json:"authorities"`
			Threshold   int64 `json:"threshold"`
			MaxAgeMs    int64 `json:"maxAgeMs"`
			MinSequence int64 `json:"minSequence"`
		} `json:"policy"`
		Identities []VectorIdentity `json:"identities"`
		Steps      []struct {
			Kind     string   `json:"kind"`
			Label    string   `json:"label"`
			Tokens   []string `json:"tokens"`
			Token    string   `json:"token"`
			Expected Expected `json:"expected"`
			Now      int64    `json:"now"`
			Status   string   `json:"status"`
			Reason   string   `json:"reason"`
		} `json:"steps"`
	} `json:"trust"`
	MLDSA65 struct {
		Pins []struct {
			ID        string `json:"id"`
			Role      string `json:"role"`
			PublicKey string `json:"publicKey"`
			Kid       string `json:"kid"`
		} `json:"pins"`
		Verification []struct {
			Label    string   `json:"label"`
			Token    string   `json:"token"`
			Expected Expected `json:"expected"`
			Now      int64    `json:"now"`
			Status   string   `json:"status"`
			Reason   string   `json:"reason"`
		} `json:"verification"`
	} `json:"mldsa65"`
	WeakKeys []struct {
		Label     string `json:"label"`
		PublicKey string `json:"publicKey"`
		Pinning   string `json:"pinning"`
		Trust     struct {
			Tokens []string `json:"tokens"`
			Now    int64    `json:"now"`
			Status string   `json:"status"`
			Reason string   `json:"reason"`
		} `json:"trust"`
	} `json:"weakKeys"`
	Composite struct {
		Pins []struct {
			ID        string `json:"id"`
			Role      string `json:"role"`
			PublicKey string `json:"publicKey"`
			Kid       string `json:"kid"`
		} `json:"pins"`
		Verification []struct {
			Label    string   `json:"label"`
			Token    string   `json:"token"`
			Expected Expected `json:"expected"`
			Now      int64    `json:"now"`
			Status   string   `json:"status"`
			Reason   string   `json:"reason"`
		} `json:"verification"`
		WeakKeys []struct {
			Label     string `json:"label"`
			PublicKey string `json:"publicKey"`
			Pinning   string `json:"pinning"`
		} `json:"weakKeys"`
	} `json:"composite"`
}

// LoadVectors reads the conformance vector file.
func LoadVectors(path string) (*Vectors, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v Vectors
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// CaseResult is the outcome of one conformance case.
type CaseResult struct {
	Group string
	Label string
	Want  string
	Got   string
	OK    bool
}

// ConformanceReport lists every case and the tokens produced for the signing cases, in order.
type ConformanceReport struct {
	Cases         []CaseResult
	SigningTokens []string
}

// Counts returns the number of passed and failed cases.
func (r ConformanceReport) Counts() (passed, failed int) {
	for _, c := range r.Cases {
		if c.OK {
			passed++
		} else {
			failed++
		}
	}
	return
}

func dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// vectorIdentity returns the first identity with that id in a list.
func vectorIdentity(list []VectorIdentity, id string) *VectorIdentity {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

// RunConformance replays every case of the vector file in order. An error means the replay itself
// could not run (unreadable vector, integrator error where none is expected).
func RunConformance(v *Vectors) (ConformanceReport, error) {
	var rep ConformanceReport
	add := func(group, label, want, got string) {
		rep.Cases = append(rep.Cases, CaseResult{group, label, want, got, want == got})
	}

	// 1. Deterministic Ed25519 signing.
	for _, c := range v.Ed25519.Signing {
		k := vectorIdentity(v.Ed25519.Identities[:2], c.Signer)
		if k == nil {
			return rep, fmt.Errorf("unknown signer %s", c.Signer)
		}
		seed, err := dec(k.Seed)
		if err != nil {
			return rep, err
		}
		id, err := NewIdentityFromSeed(k.ID, k.Role, seed)
		if err != nil {
			return rep, err
		}
		body, err := dec(c.Input.Body)
		if err != nil {
			return rep, err
		}
		tok, err := SignPacket(id, SignOptions{Purpose: c.Input.Purpose, Audience: c.Input.Audience, Body: body,
			Now: Int64(c.Input.Now), TTLMs: Int64(c.Input.TTLMs), ID: c.Input.ID})
		if err != nil {
			return rep, err
		}
		rep.SigningTokens = append(rep.SigningTokens, tok)
		got := "different token"
		if tok == c.Token {
			got = "identical token"
		}
		add("ed25519.signing", c.Signer+" "+c.Input.Purpose, "identical token", got)
	}

	// 2. Verification with one shared verifier. Only the first three identities are pinned; the
	// fourth reuses the issuer's id with another key and must stay unknown.
	ver := NewVerifier()
	revoked := map[string]bool{}
	for _, r := range v.Ed25519.Revoked {
		revoked[r] = true
	}
	if len(v.Ed25519.Identities) < 4 {
		return rep, fmt.Errorf("expected four Ed25519 identities")
	}
	for _, k := range v.Ed25519.Identities[:3] {
		raw, err := dec(k.PublicKey)
		if err != nil {
			return rep, err
		}
		if err := ver.Pin(k.ID, k.Role, raw, !revoked[k.ID]); err != nil {
			return rep, err
		}
	}
	for _, c := range v.Ed25519.Verification {
		r, err := ver.Verify(c.Token, c.Expected, c.Now)
		got := r.Status + "/" + r.Reason
		if err != nil {
			got = "error: " + err.Error()
		}
		add("ed25519.verification", c.Label, c.Status+"/"+c.Reason, got)
	}

	// 3. Managed audience.
	for _, c := range v.ManagedAudience {
		got, err := ManagedAudience(c.Realm, c.Audience)
		if err != nil {
			got = "error: " + err.Error()
		}
		add("managedAudience", c.Realm+" "+c.Audience, c.Value, got)
	}

	// 4. Distributed trust: one realm, steps in order.
	tp := TrustPolicy{Realm: v.Trust.Realm, Threshold: v.Trust.Policy.Threshold, MaxAgeMs: v.Trust.Policy.MaxAgeMs,
		MinSequence: v.Trust.Policy.MinSequence}
	for _, a := range v.Trust.Policy.Authorities {
		raw, err := dec(a.PublicKey)
		if err != nil {
			return rep, err
		}
		tp.Authorities = append(tp.Authorities, Authority{ID: a.ID, PublicKey: raw})
	}
	realm, err := NewTrustRealm(tp)
	if err != nil {
		return rep, err
	}
	for _, s := range v.Trust.Steps {
		var r Verdict
		var err error
		switch s.Kind {
		case "apply":
			r, err = realm.ApplySnapshot(s.Tokens, s.Now)
		case "packet":
			r, err = realm.VerifyManaged(s.Token, s.Expected, s.Now)
		default:
			return rep, fmt.Errorf("unknown step kind %q", s.Kind)
		}
		got := r.Status + "/" + r.Reason
		if err != nil {
			got = "error: " + err.Error()
		}
		add("trust."+s.Kind, s.Label, s.Status+"/"+s.Reason, got)
	}

	// 5. ML-DSA-65, stateless.
	var pins []*PQPin
	for _, p := range v.MLDSA65.Pins {
		pin, err := NewPQPin(p.ID, p.Role, p.PublicKey)
		if err != nil {
			return rep, err
		}
		if pin.Kid != p.Kid {
			return rep, fmt.Errorf("ML-DSA-65 fingerprint differs from the reference")
		}
		pins = append(pins, pin)
	}
	for _, c := range v.MLDSA65.Verification {
		r, err := VerifyPQ(c.Token, pins, c.Expected, c.Now)
		got := r.Status + "/" + r.Reason
		if err != nil {
			got = "error: " + err.Error()
		}
		add("mldsa65.verification", c.Label, c.Status+"/"+c.Reason, got)
	}

	// 6. Weak Ed25519 keys: pinning must fail, and a signed snapshot carrying the key is refused
	// by a fresh realm.
	for _, c := range v.WeakKeys {
		raw, err := dec(c.PublicKey)
		if err != nil {
			return rep, err
		}
		got := "accepted"
		if err := NewVerifier().Pin("weak-key", "device", raw, true); err != nil {
			got = "error"
		}
		add("weakKeys.pinning", c.Label, c.Pinning, got)
		fresh, err := NewTrustRealm(tp)
		if err != nil {
			return rep, err
		}
		r, err := fresh.ApplySnapshot(c.Trust.Tokens, c.Trust.Now)
		got = r.Status + "/" + r.Reason
		if err != nil {
			got = "error: " + err.Error()
		}
		add("weakKeys.trust", c.Label, c.Trust.Status+"/"+c.Trust.Reason, got)
	}

	// 7. Profile 3 (RFC 10073 composite ML-DSA-65 + Ed25519), stateless, then composite keys with a weak
	// Ed25519 half, which must never be pinned.
	if len(v.Composite.Pins) == 0 || len(v.Composite.Verification) == 0 || len(v.Composite.WeakKeys) == 0 {
		return rep, fmt.Errorf("the vectors have no profile 3 section")
	}
	var cpins []*CompositePin
	for _, p := range v.Composite.Pins {
		pin, err := NewCompositePin(p.ID, p.Role, p.PublicKey)
		if err != nil {
			return rep, err
		}
		if pin.Kid != p.Kid {
			return rep, fmt.Errorf("composite fingerprint differs from the reference")
		}
		cpins = append(cpins, pin)
	}
	for _, c := range v.Composite.Verification {
		r, err := VerifyComposite(c.Token, cpins, c.Expected, c.Now)
		got := r.Status + "/" + r.Reason
		if err != nil {
			got = "error: " + err.Error()
		}
		add("composite.verification", c.Label, c.Status+"/"+c.Reason, got)
	}
	for _, c := range v.Composite.WeakKeys {
		got := "accepted"
		if _, err := NewCompositePin("weak-key", "device", c.PublicKey); err != nil {
			got = "error"
		}
		add("composite.weakKeys", c.Label, c.Pinning, got)
	}
	return rep, nil
}
