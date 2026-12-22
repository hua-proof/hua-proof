package huaproof

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"strings"
	"sync"
	"testing"
)

const T = int64(1_800_000_000_000)

func mustVectors(t *testing.T) *Vectors {
	t.Helper()
	v, err := LoadVectors(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func seededIdentity(t *testing.T, list []VectorIdentity, index int) *Identity {
	t.Helper()
	k := list[index]
	seed, err := dec(k.Seed)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewIdentityFromSeed(k.ID, k.Role, seed)
	if err != nil {
		t.Fatal(err)
	}
	if b64(id.PublicKey()) != k.PublicKey || id.Kid() != k.Kid {
		t.Fatalf("seeded key %s differs from the reference", k.ID)
	}
	return id
}

func vectorRealm(t *testing.T, v *Vectors) *TrustRealm {
	t.Helper()
	tp := TrustPolicy{Realm: v.Trust.Realm, Threshold: v.Trust.Policy.Threshold, MaxAgeMs: v.Trust.Policy.MaxAgeMs, MinSequence: v.Trust.Policy.MinSequence}
	for _, a := range v.Trust.Policy.Authorities {
		raw, _ := dec(a.PublicKey)
		tp.Authorities = append(tp.Authorities, Authority{ID: a.ID, PublicKey: raw})
	}
	r, err := NewTrustRealm(tp)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var doorCtx = Expected{Subject: "atlas-synthetic", Role: "service", Purpose: "door-command", Audience: "lock-17"}

// ---- differential cases computed by the reference (testdata/differential.json)

type diffCase struct {
	Label    string   `json:"label"`
	Token    string   `json:"token"`
	Tokens   []string `json:"tokens"`
	Expected Expected `json:"expected"`
	Now      int64    `json:"now"`
	Status   string   `json:"status"`
	Reason   string   `json:"reason"`
}

func TestDifferentialAgainstReference(t *testing.T) {
	v := mustVectors(t)
	data, err := os.ReadFile("testdata/differential.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct{ Packets, Roster, Bodies []diffCase }
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Packets)+len(d.Roster)+len(d.Bodies) != 96 {
		t.Fatalf("expected 96 differential cases")
	}
	issuer := seededIdentity(t, v.Ed25519.Identities, 0)
	for _, c := range d.Packets {
		ver := NewVerifier()
		if err := ver.Pin(issuer.ID, issuer.Role, issuer.PublicKey(), true); err != nil {
			t.Fatal(err)
		}
		r, err := ver.Verify(c.Token, c.Expected, c.Now)
		if err != nil || r.Status != c.Status || r.Reason != c.Reason {
			t.Errorf("packet %q: want %s/%s, got %s/%s (%v)", c.Label, c.Status, c.Reason, r.Status, r.Reason, err)
		}
	}
	for _, group := range [][]diffCase{d.Roster, d.Bodies} {
		for _, c := range group {
			realm := vectorRealm(t, v)
			r, err := realm.ApplySnapshot(c.Tokens, c.Now)
			if err != nil || r.Status != c.Status || r.Reason != c.Reason {
				t.Errorf("apply %q: want %s/%s, got %s/%s (%v)", c.Label, c.Status, c.Reason, r.Status, r.Reason, err)
			}
		}
	}
}

// ---- replay, clock and persistence

func TestClockRewindAndSlack(t *testing.T) {
	v := mustVectors(t)
	issuer := seededIdentity(t, v.Ed25519.Identities, 0)
	ver := NewVerifier()
	_ = ver.Pin(issuer.ID, issuer.Role, issuer.PublicKey(), true)
	tok, err := SignPacket(issuer, SignOptions{Purpose: "door-command", Audience: "lock-17", Body: []byte("x"), Now: Int64(T), TTLMs: Int64(60_000)})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := ver.Verify("garbage", doorCtx, T+40_000); err != nil || r.Reason != "malformed" {
		t.Fatalf("clock not moved: %v %v", r, err)
	}
	// 30 000 ms back is evaluated at the last seen time.
	if r, err := ver.Verify(tok, doorCtx, T+10_000); err != nil || r.Status != "accepted" {
		t.Fatalf("30 s rewind must be evaluated at the last seen time: %v %v", r, err)
	}
	// 30 001 ms back is an error, not a verdict.
	if _, err := ver.Verify(tok, doorCtx, T+40_000-30_001); !errors.Is(err, ErrClockRewind) {
		t.Fatalf("a 30 001 ms rewind must be an error, got %v", err)
	}
	realm := vectorRealm(t, v)
	if _, err := realm.ApplySnapshot(nil, T+100_000); err != nil {
		t.Fatal(err)
	}
	if _, err := realm.ApplySnapshot(nil, T+100_000-30_001); !errors.Is(err, ErrClockRewind) {
		t.Fatalf("realm: a 30 001 ms rewind must be an error, got %v", err)
	}
	if _, err := realm.VerifyManaged("x", doorCtx, T+100_000-30_001); !errors.Is(err, ErrClockRewind) {
		t.Fatalf("realm verify: a 30 001 ms rewind must be an error, got %v", err)
	}
	if r, err := realm.VerifyManaged("x", doorCtx, T+100_000-30_000); err != nil || r.Status != "not_established" {
		t.Fatalf("realm verify: 30 000 ms rewind must give a verdict, got %v %v", r, err)
	}
}

func TestExportImportKeepsReplayRefusal(t *testing.T) {
	v := mustVectors(t)
	issuer := seededIdentity(t, v.Ed25519.Identities, 0)
	ver := NewVerifier()
	_ = ver.Pin(issuer.ID, issuer.Role, issuer.PublicKey(), true)
	tok, _ := SignPacket(issuer, SignOptions{Purpose: "door-command", Audience: "lock-17", Body: []byte("x"), Now: Int64(T), TTLMs: Int64(60_000)})
	if r, _ := ver.Verify(tok, doorCtx, T); r.Status != "accepted" {
		t.Fatalf("first delivery: %v", r)
	}
	state, err := ver.Export()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(state, issuer.Seed()) || strings.Contains(string(state), b64(issuer.Seed())) {
		t.Fatal("export must never contain a private key")
	}
	again, err := ImportVerifier(state)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := again.Verify(tok, doorCtx, T+1); err != nil || r.Reason != "already_received" {
		t.Fatalf("replay after import: %v %v", r, err)
	}
	if _, err := again.Verify(tok, doorCtx, T-30_001); !errors.Is(err, ErrClockRewind) {
		t.Fatalf("clock must survive the import, got %v", err)
	}
	// The same check fails on a fresh verifier: the refusal comes from the imported receipts.
	fresh := NewVerifier()
	_ = fresh.Pin(issuer.ID, issuer.Role, issuer.PublicKey(), true)
	if r, _ := fresh.Verify(tok, doorCtx, T+1); r.Status != "accepted" {
		t.Fatalf("control: fresh verifier must accept, got %v", r)
	}
	// Trust realm: snapshot, history, receipts and clock survive.
	realm := vectorRealm(t, v)
	steps := v.Trust.Steps
	for _, s := range steps[:10] { // up to and including "machine removed (revocation)"
		if s.Kind == "apply" {
			_, _ = realm.ApplySnapshot(s.Tokens, s.Now)
		} else {
			_, _ = realm.VerifyManaged(s.Token, s.Expected, s.Now)
		}
	}
	rs, err := realm.Export()
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ImportTrustRealm(rs)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := r2.VerifyManaged(steps[1].Token, steps[1].Expected, steps[9].Now); got.Reason != "already_received" {
		t.Fatalf("managed replay after import: %v", got)
	}
	for _, s := range steps[10:] {
		var got Verdict
		if s.Kind == "apply" {
			got, err = r2.ApplySnapshot(s.Tokens, s.Now)
		} else {
			got, err = r2.VerifyManaged(s.Token, s.Expected, s.Now)
		}
		if err != nil || got.Status != s.Status || got.Reason != s.Reason {
			t.Errorf("after import, step %q: want %s/%s, got %s/%s (%v)", s.Label, s.Status, s.Reason, got.Status, got.Reason, err)
		}
	}
	// Incoherent state is refused: the current snapshot's key marked retired.
	var raw map[string]any
	_ = json.Unmarshal(rs, &raw)
	bank := ""
	for _, a := range raw["actors"].([]any) {
		if a.(map[string]any)["subject"] == "control-service" {
			bank = a.(map[string]any)["lastKey"].(string)
		}
	}
	for _, k := range raw["keyHistory"].([]any) {
		if k.(map[string]any)["publicKey"] == bank {
			k.(map[string]any)["retired"] = true
		}
	}
	bad, _ := json.Marshal(raw)
	if bank == "" || string(bad) == string(rs) {
		t.Fatal("test setup: current key not found in the export")
	}
	if _, err := ImportTrustRealm(bad); err == nil {
		t.Fatal("a current snapshot key marked retired must be refused")
	}
	if _, err := ImportTrustRealm([]byte(strings.Replace(string(rs), `"format"`, `"extra":1,"format"`, 1))); err == nil {
		t.Fatal("unknown fields must be refused")
	}
	if _, err := ImportVerifier([]byte(`{"format":"hua-proof-go-verifier-state-v1","pins":[],"receipts":[],"clock":1.5}`)); err == nil {
		t.Fatal("a fractional clock must be refused")
	}
	if _, err := ImportVerifier([]byte(`{"format":"hua-proof-go-verifier-state-v1","pins":[],"receipts":[],"clock":9007199254740992}`)); err == nil {
		t.Fatal("an unsafe clock must be refused")
	}
}

// ---- integrator misuse is an error

func TestIntegratorMisuse(t *testing.T) {
	ver := NewVerifier()
	if _, err := ver.Verify("x", Expected{Subject: "-bad", Role: "service", Purpose: "p", Audience: "a"}, T); err == nil {
		t.Fatal("invalid expected subject must be an error")
	}
	if _, err := ver.Verify("x", Expected{Subject: "a", Role: "root", Purpose: "p", Audience: "a"}, T); err == nil {
		t.Fatal("invalid expected role must be an error")
	}
	if _, err := ver.Verify("x", doorCtx, -1); err == nil {
		t.Fatal("negative time must be an error")
	}
	if _, err := ver.Verify("x", doorCtx, MaxSafeInteger+1); err == nil {
		t.Fatal("unsafe time must be an error")
	}
	if err := ver.Pin("a", "service", make([]byte, 31), true); err == nil {
		t.Fatal("short key must be an error")
	}
	if _, err := ManagedAudience("", "x"); err == nil {
		t.Fatal("invalid realm must be an error")
	}
	if _, err := NewTrustRealm(TrustPolicy{Realm: "r"}); err == nil {
		t.Fatal("empty roster must be an error")
	}
	id, _ := NewIdentity("a", "service")
	for _, o := range []SignOptions{
		{Purpose: "p", Audience: "a", Body: nil},
		{Purpose: "p", Audience: "a", Body: make([]byte, 65_537)},
		{Purpose: "p", Audience: "a", Body: []byte("x"), TTLMs: Int64(0)},
		{Purpose: "p", Audience: "a", Body: []byte("x"), TTLMs: Int64(86_400_001)},
		{Purpose: "p", Audience: "a", Body: []byte("x"), Now: Int64(MaxSafeInteger)},
		{Purpose: "p", Audience: "a", Body: []byte("x"), ID: "short"},
		{Purpose: " p", Audience: "a", Body: []byte("x")},
	} {
		if _, err := SignPacket(id, o); err == nil {
			t.Fatalf("signing must refuse %+v", o)
		}
	}
}

// ---- ML-DSA-65

func TestMLDSA65RoundTrip(t *testing.T) {
	id, err := NewPQIdentity("port-pq", "service")
	if err != nil {
		t.Fatal(err)
	}
	if len(id.SPKI()) != 1974 {
		t.Fatalf("SPKI is %d bytes", len(id.SPKI()))
	}
	pin, err := NewPQPin(id.ID, id.Role, id.PublicKey())
	if err != nil || pin.Kid != id.Kid() {
		t.Fatalf("pin: %v", err)
	}
	e := Expected{Subject: "port-pq", Role: "service", Purpose: "door-command", Audience: "lock-17"}
	tok, err := SignPQ(id, SignOptions{Purpose: e.Purpose, Audience: e.Audience, Body: []byte("open"), Now: Int64(T)})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := dec(tok[strings.LastIndexByte(tok, '.')+1:])
	if len(sig) != 3309 {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	if r, _ := VerifyPQ(tok, []*PQPin{pin}, e, T); r.Status != "accepted" || r.Reason != "verified" {
		t.Fatalf("own token: %v", r)
	}
	flipped := []byte(tok)
	flipped[len(flipped)-10] ^= 1
	if r, _ := VerifyPQ(string(flipped), []*PQPin{pin}, e, T); r.Status == "accepted" {
		t.Fatal("tampered token accepted")
	}
	again, _ := NewPQIdentityFromSeed(id.ID, id.Role, id.Seed())
	if again.Kid() != id.Kid() {
		t.Fatal("seed does not rebuild the same key")
	}
	if _, err := NewPQPin("x", "service", id.PublicKey()[:100]); err == nil {
		t.Fatal("truncated SPKI must be refused")
	}
}

// ---- hostile input never panics

func TestHostileTokensNeverPanic(t *testing.T) {
	v := mustVectors(t)
	rng := rand.New(rand.NewSource(1))
	var seeds []string
	for _, c := range v.Ed25519.Verification {
		seeds = append(seeds, c.Token)
	}
	for _, s := range v.Trust.Steps {
		if s.Token != "" {
			seeds = append(seeds, s.Token)
		}
		seeds = append(seeds, s.Tokens...)
	}
	for _, c := range v.MLDSA65.Verification {
		seeds = append(seeds, c.Token)
	}
	mutate := func(s string) string {
		b := []byte(s)
		switch rng.Intn(6) {
		case 0:
			if len(b) > 0 {
				b[rng.Intn(len(b))] ^= byte(1 << rng.Intn(8))
			}
		case 1:
			b = b[:rng.Intn(len(b)+1)]
		case 2:
			i := rng.Intn(len(b) + 1)
			const extra = "=.\"\\\x00\xff{}[]"
			b = append(b[:i], append([]byte{extra[rng.Intn(len(extra))]}, b[i:]...)...)
		case 3:
			parts := strings.Split(s, ".")
			if len(parts) > 1 {
				raw, err := dec(parts[rng.Intn(2)])
				if err == nil && len(raw) > 0 {
					const chars = "0123456789,[]\" .eE-n{}"
					raw[rng.Intn(len(raw))] = chars[rng.Intn(len(chars))]
					parts[rng.Intn(2)] = b64(raw)
				}
			}
			return strings.Join(parts, ".")
		case 4:
			return strings.Repeat(".", rng.Intn(5))
		default:
			return string(b) + string(b[:rng.Intn(len(b)+1)])
		}
		return string(b)
	}
	pins := []*PQPin{}
	for _, p := range v.MLDSA65.Pins {
		pin, _ := NewPQPin(p.ID, p.Role, p.PublicKey)
		pins = append(pins, pin)
	}
	ver := NewVerifier()
	for _, k := range v.Ed25519.Identities[:3] {
		raw, _ := dec(k.PublicKey)
		_ = ver.Pin(k.ID, k.Role, raw, true)
	}
	realm := vectorRealm(t, v)
	_, _ = realm.ApplySnapshot(v.Trust.Steps[0].Tokens, v.Trust.Steps[0].Now)
	for i := 0; i < 4000; i++ {
		tok := mutate(seeds[rng.Intn(len(seeds))])
		if r, err := ver.Verify(tok, doorCtx, T); err != nil || r.Status == "" {
			t.Fatalf("verifier: %v %v", r, err)
		}
		if r, err := realm.VerifyManaged(tok, doorCtx, T+100); err != nil || r.Status == "" {
			t.Fatalf("realm: %v %v", r, err)
		}
		if r, err := realm.ApplySnapshot([]string{tok, mutate(tok)}, T+100); err != nil || r.Status == "" {
			t.Fatalf("apply: %v %v", r, err)
		}
		if r, err := VerifyPQ(tok, pins, doorCtx, T); err != nil || r.Status == "" {
			t.Fatalf("pq: %v %v", r, err)
		}
	}
}

// ---- concurrency: one receipt, many goroutines, exactly one acceptance

func TestConcurrentSingleAcceptance(t *testing.T) {
	v := mustVectors(t)
	issuer := seededIdentity(t, v.Ed25519.Identities, 0)
	ver := NewVerifier()
	_ = ver.Pin(issuer.ID, issuer.Role, issuer.PublicKey(), true)
	tok, _ := SignPacket(issuer, SignOptions{Purpose: "door-command", Audience: "lock-17", Body: []byte("x"), Now: Int64(T), TTLMs: Int64(60_000)})
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, _ := ver.Verify(tok, doorCtx, T); r.Status == "accepted" {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("%d acceptances, want exactly 1", accepted)
	}
}
