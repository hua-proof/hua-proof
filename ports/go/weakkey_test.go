package huaproof

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

var identityPoint = append([]byte{1}, make([]byte, 31)...)

// forgeWithIdentityKey builds a v1 token "signed" by the identity-point key: R = B, s = 1 satisfies
// [s]B = R + [k]A for every message, without any private key.
func forgeWithIdentityKey(t *testing.T, subject, role, audience string) string {
	t.Helper()
	signed, err := prepareSign(1, headerV1+digest(identityPoint)+`"}`, subject, role,
		SignOptions{Purpose: "door-command", Audience: audience, Body: []byte("forged"), Now: Int64(T), TTLMs: Int64(60_000)}, false)
	if err != nil {
		t.Fatal(err)
	}
	sig := append(edwards25519.NewGeneratorPoint().Bytes(), append([]byte{1}, make([]byte, 31)...)...)
	// The threat is real: a verifier without the key check accepts the forgery.
	if !ed25519.Verify(ed25519.PublicKey(identityPoint), []byte(signed), sig) {
		t.Fatal("test setup: the forgery should pass a plain Ed25519 verification")
	}
	return signed + "." + b64(sig)
}

func TestWeakKeysRefusedOnEntry(t *testing.T) {
	v := mustVectors(t)
	if len(v.WeakKeys) != 7 {
		t.Fatalf("expected 7 weak keys, got %d", len(v.WeakKeys))
	}
	for _, c := range v.WeakKeys {
		raw, _ := dec(c.PublicKey)
		if err := NewVerifier().Pin("x", "device", raw, true); err == nil {
			t.Errorf("%s: pinning must fail", c.Label)
		}
		if err := NewVerifier().Pin("x", "device", raw, false); err == nil {
			t.Errorf("%s: pinning inactive must fail too", c.Label)
		}
		good, _ := dec(v.Trust.Policy.Authorities[0].PublicKey)
		if _, err := NewTrustRealm(TrustPolicy{Realm: "r", Threshold: 1, Authorities: []Authority{{"a", good}, {"b", raw}}}); err == nil {
			t.Errorf("%s: a weak authority key must be an error", c.Label)
		}
	}
	// Every genuine key of the vectors is admitted.
	for _, k := range append(append([]VectorIdentity{}, v.Ed25519.Identities...), v.Trust.Identities...) {
		raw, _ := dec(k.PublicKey)
		if err := checkStrongEd25519(raw); err != nil {
			t.Errorf("%s: genuine key refused: %v", k.ID, err)
		}
	}
}

func TestWeakKeyInheritedFromOldVerifierState(t *testing.T) {
	tok := forgeWithIdentityKey(t, "weak-dev", "device", "lock-17")
	old := `{"format":"hua-proof-go-verifier-state-v1","pins":[{"id":"weak-dev","role":"device","publicKey":"` + b64(identityPoint) + `","active":true}],"receipts":[],"clock":null}`
	ver, err := ImportVerifier([]byte(old))
	if err != nil {
		t.Fatalf("an older state must stay loadable: %v", err)
	}
	r, err := ver.Verify(tok, Expected{Subject: "weak-dev", Role: "device", Purpose: "door-command", Audience: "lock-17"}, T)
	if err != nil || r.Status != "refused" || r.Reason != "invalid_signature" {
		t.Fatalf("inherited weak key must never verify: %v %v", r, err)
	}
}

func TestWeakKeyInheritedFromOldRealmState(t *testing.T) {
	v := mustVectors(t)
	realm := vectorRealm(t, v)
	if r, _ := realm.ApplySnapshot(v.Trust.Steps[0].Tokens, v.Trust.Steps[0].Now); r.Status != "accepted" {
		t.Fatalf("first snapshot: %v", r)
	}
	state, _ := realm.Export()
	var s map[string]any
	_ = json.Unmarshal(state, &s)
	body, _ := dec(s["snapshotBody"].(string))
	weak := b64(identityPoint)
	// Replace machine-17's row by a weak key, as an older release could have stored it.
	var rows []any
	_ = json.Unmarshal(body, &rows)
	entries := rows[5].([]any)
	machine := entries[1].([]any)
	oldKey := machine[2].(string)
	machine[2] = weak
	newBody, _ := json.Marshal(rows)
	if bytes.Equal(newBody, body) {
		t.Fatal("test setup: body unchanged")
	}
	s["snapshotBody"] = b64(newBody)
	fixed := strings.ReplaceAll(string(mustJSON(t, s)), oldKey, weak)
	imported, err := ImportTrustRealm([]byte(fixed))
	if err != nil {
		t.Fatalf("an older state must stay loadable: %v", err)
	}
	aud, _ := ManagedAudience(v.Trust.Realm, "control-service")
	tok := forgeWithIdentityKey(t, "machine-17", "installation", aud)
	r, err := imported.VerifyManaged(tok, Expected{Subject: "machine-17", Role: "installation", Purpose: "door-command", Audience: "control-service"}, T+100)
	if err != nil || r.Status != "not_established" || r.Reason != "unknown_signer" {
		t.Fatalf("inherited weak snapshot key must never be a pin: %v %v", r, err)
	}
	// A new snapshot carrying the same weak key is refused.
	if _, err := bodySnapshot(newBody, false); err == nil {
		t.Fatal("a weak key in a new snapshot must be refused")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Every noncanonical encoding is refused. There are exactly 38 with y >= p (y = p+0 .. p+18, two
// signs) plus x = 0 with the sign bit (y = 1 and y = p-1). None of them denotes a prime-order point,
// so the canonical check and the order check each refuse them independently.
func TestEveryNoncanonicalEncodingRefused(t *testing.T) {
	enc := func(y [32]byte, sign bool) []byte {
		b := append([]byte(nil), y[:]...)
		if sign {
			b[31] |= 0x80
		}
		return b
	}
	n := 0
	for k := 0; k < 19; k++ {
		var y [32]byte // p + k = 2^255 - 19 + k, little-endian
		y[0] = byte(0xed + k)
		for i := 1; i < 31; i++ {
			y[i] = 0xff
		}
		y[31] = 0x7f
		for _, s := range []bool{false, true} {
			if err := checkStrongEd25519(enc(y, s)); err == nil {
				t.Errorf("noncanonical y = p+%d (sign %v) admitted", k, s)
			}
			n++
		}
	}
	one := [32]byte{1}
	var pMinusOne [32]byte
	pMinusOne[0] = 0xec
	for i := 1; i < 31; i++ {
		pMinusOne[i] = 0xff
	}
	pMinusOne[31] = 0x7f
	for _, y := range [][32]byte{one, pMinusOne} {
		if err := checkStrongEd25519(enc(y, true)); err == nil {
			t.Errorf("x = 0 with the sign bit admitted: %x", y)
		}
		n++
	}
	if n != 40 {
		t.Fatalf("checked %d encodings, want 40", n)
	}
}
