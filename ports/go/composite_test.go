package huaproof

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The official vector of RFC 10073 for id-MLDSA65-Ed25519-SHA512, extracted by library/tools/extract-rfc10073.mjs.
type rfc10073Vector struct {
	Message              string `json:"message"`
	Context              string `json:"context"`
	PublicKey            string `json:"publicKey"`
	PrivateKey           string `json:"privateKey"`
	Signature            string `json:"signature"`
	SignatureWithContext string `json:"signatureWithContext"`
}

func loadRFC10073(t *testing.T) (m, ctx, pk, sk, s, sc []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "library", "test", "vectors-real", "rfc10073", "mldsa65-ed25519.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v rfc10073Vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	out := make([][]byte, 6)
	for i, x := range []string{v.Message, v.Context, v.PublicKey, v.PrivateKey, v.Signature, v.SignatureWithContext} {
		if out[i], err = base64.StdEncoding.DecodeString(x); err != nil {
			t.Fatal(err)
		}
	}
	return out[0], out[1], out[2], out[3], out[4], out[5]
}

func TestRFC10073OfficialVector(t *testing.T) {
	m, ctx, pk, sk, s, sc := loadRFC10073(t)
	pin, err := NewCompositePin("rfc-vector", "service", b64(pk))
	if err != nil {
		t.Fatal(err)
	}
	if !compositeVerify(pin.ml, pin.ed, m, s, nil) || !compositeVerify(pin.ml, pin.ed, m, sc, ctx) {
		t.Fatal("the official signatures of RFC 10073 must verify, each under its own context")
	}
	if compositeVerify(pin.ml, pin.ed, m, s, ctx) || compositeVerify(pin.ml, pin.ed, m, sc, nil) {
		t.Fatal("a signature must not verify under another context")
	}
	if compositeVerify(pin.ml, pin.ed, m, s, compositeContext) {
		t.Fatal("the profile context is never the empty one")
	}
	id, err := NewCompositeIdentityFromKey("rfc-vector", "service", sk)
	if err != nil {
		t.Fatal(err)
	}
	if id.PublicKey() != b64(pk) || id.Kid() != pin.Kid {
		t.Fatal("the RFC 10073 private key must give the RFC 10073 public key")
	}
	if b64(id.PrivateKey()) != b64(sk) {
		t.Fatal("the private key must be kept in the RFC 10073 form")
	}
}

func TestCompositeRoundTripAndRefusals(t *testing.T) {
	id, err := NewCompositeIdentity("agent-a", "agent")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := NewCompositePin(id.ID, id.Role, id.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	e := Expected{Subject: "agent-a", Role: "agent", Purpose: "order", Audience: "shop"}
	T := int64(1_800_000_000_000)
	token, err := SignComposite(id, SignOptions{Purpose: e.Purpose, Audience: e.Audience, Body: []byte("x"), Now: &T})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := VerifyComposite(token, []*CompositePin{pin}, e, T); err != nil || r.Status != "accepted" || string(r.Body) != "x" {
		t.Fatalf("own proof refused: %v %v", r, err)
	}
	parts := strings.Split(token, ".")
	sig, _ := canonicalB64(parts[2], compositeSigSize, compositeSigSize)
	for _, at := range []int{0, pqSigSize - 1, pqSigSize, compositeSigSize - 1} {
		bad := append([]byte(nil), sig...)
		bad[at] ^= 1
		if r, _ := VerifyComposite(parts[0]+"."+parts[1]+"."+b64(bad), []*CompositePin{pin}, e, T); r.Reason != "invalid_signature" {
			t.Fatalf("one altered byte at %d must be refused, got %v", at, r)
		}
	}
	if _, err := NewCompositePin("x", "agent", id.PublicKey()[:100]); err == nil {
		t.Fatal("a truncated composite key must be refused")
	}
	if _, err := NewCompositeIdentityFromKey("x", "agent", make([]byte, 63)); err == nil {
		t.Fatal("a composite private key is 64 bytes")
	}
}
