package huaproof

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
)

// The host must store these exports in a private location, atomically. Restoring an older export
// reopens the replay window, exactly like restoring an older SQLite store of the reference.

const (
	verifierFormat = "hua-proof-go-verifier-state-v1"
	realmFormat    = "hua-proof-go-trust-realm-state-v1"
)

type receiptJSON struct {
	Subject   string `json:"subject"`
	Audience  string `json:"audience"`
	ID        string `json:"id"`
	ExpiresAt int64  `json:"expiresAt"`
}

type pinJSON struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	PublicKey string `json:"publicKey"`
	Active    bool   `json:"active"`
}

type verifierJSON struct {
	Format   string        `json:"format"`
	Pins     []pinJSON     `json:"pins"`
	Receipts []receiptJSON `json:"receipts"`
	Clock    *int64        `json:"clock"`
}

type authorityJSON struct {
	ID        string `json:"id"`
	PublicKey string `json:"publicKey"`
}

type policyJSON struct {
	Authorities []authorityJSON `json:"authorities"`
	Threshold   int64           `json:"threshold"`
	MinSequence int64           `json:"minSequence"`
	MaxAgeMs    int64           `json:"maxAgeMs"`
}

type actorJSON struct {
	Subject string  `json:"subject"`
	Role    string  `json:"role"`
	Issuer  *string `json:"issuer"`
	LastKey string  `json:"lastKey"`
}

type keyJSON struct {
	PublicKey string `json:"publicKey"`
	Subject   string `json:"subject"`
	Retired   bool   `json:"retired"`
}

type realmJSON struct {
	Format            string        `json:"format"`
	Realm             string        `json:"realm"`
	Policy            policyJSON    `json:"policy"`
	SnapshotBody      *string       `json:"snapshotBody"`
	AuthorityIDsSeen  []string      `json:"authorityIdsSeen"`
	AuthorityKeysSeen []string      `json:"authorityKeysSeen"`
	Actors            []actorJSON   `json:"actors"`
	Closed            []string      `json:"closed"`
	KeyHistory        []keyJSON     `json:"keyHistory"`
	Receipts          []receiptJSON `json:"receipts"`
	Clock             *int64        `json:"clock"`
}

func strictDecode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("huaproof: invalid state: " + err.Error())
	}
	if d.More() {
		return errors.New("huaproof: invalid state: trailing data")
	}
	return nil
}

func bad(what string) error { return errors.New("huaproof: invalid state: " + what) }

func rawKey(s string) ([]byte, error) {
	b, err := canonicalB64(s, 32, 32)
	if err != nil {
		return nil, bad("public key")
	}
	return b, nil
}

func exportReplay(r *replayState) ([]receiptJSON, *int64) {
	out := make([]receiptJSON, 0, len(r.receipts))
	for k, exp := range r.receipts {
		out = append(out, receiptJSON{k.subject, k.audience, k.nonce, exp})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		if a.Audience != b.Audience {
			return a.Audience < b.Audience
		}
		return a.ID < b.ID
	})
	var clock *int64
	if r.hasSeen {
		c := r.seen
		clock = &c
	}
	return out, clock
}

func importReplay(receipts []receiptJSON, clock *int64) (replayState, error) {
	r := newReplayState()
	for _, x := range receipts {
		// Managed audiences ("managed-v1:" + 43 base64url characters) are identifiers as well.
		if !isIdentifier(x.Subject) || !isIdentifier(x.Audience) || millis(x.ExpiresAt, "") != nil {
			return r, bad("receipt")
		}
		if _, err := canonicalB64(x.ID, 24, 24); err != nil {
			return r, bad("receipt nonce")
		}
		k := receiptKey{x.Subject, x.Audience, x.ID}
		if _, dup := r.receipts[k]; dup {
			return r, bad("duplicate receipt")
		}
		r.receipts[k] = x.ExpiresAt
	}
	if clock != nil {
		if millis(*clock, "") != nil {
			return r, bad("clock")
		}
		r.seen, r.hasSeen = *clock, true
	}
	return r, nil
}

// Export returns the whole verifier state (pins, receipts, clock) as JSON.
func (v *Verifier) Export() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s := verifierJSON{Format: verifierFormat, Pins: []pinJSON{}}
	for _, p := range v.pins {
		s.Pins = append(s.Pins, pinJSON{p.id, p.role, b64(p.raw), p.active})
	}
	sort.Slice(s.Pins, func(i, j int) bool { return s.Pins[i].PublicKey < s.Pins[j].PublicKey })
	s.Receipts, s.Clock = exportReplay(&v.replay)
	return json.Marshal(s)
}

// ImportVerifier rebuilds a verifier from Export output, checking every field.
func ImportVerifier(data []byte) (*Verifier, error) {
	var s verifierJSON
	if err := strictDecode(data, &s); err != nil {
		return nil, err
	}
	if s.Format != verifierFormat {
		return nil, bad("format")
	}
	v := NewVerifier()
	for _, p := range s.Pins {
		raw, err := rawKey(p.PublicKey)
		if err != nil {
			return nil, err
		}
		if err := v.addPin(p.ID, p.Role, raw, p.Active, true); err != nil {
			return nil, err
		}
	}
	r, err := importReplay(s.Receipts, s.Clock)
	if err != nil {
		return nil, err
	}
	v.replay = r
	return v, nil
}

// Export returns the whole realm state (policy, snapshot, history, receipts, clock) as JSON.
func (t *TrustRealm) Export() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := realmJSON{Format: realmFormat, Realm: t.realm,
		Policy:           policyJSON{Authorities: []authorityJSON{}, Threshold: t.pol.threshold, MinSequence: t.pol.minSequence, MaxAgeMs: t.pol.maxAgeMs},
		AuthorityIDsSeen: []string{}, AuthorityKeysSeen: []string{}, Actors: []actorJSON{}, Closed: []string{}, KeyHistory: []keyJSON{}}
	for _, a := range t.pol.a {
		s.Policy.Authorities = append(s.Policy.Authorities, authorityJSON{a[0], a[1]})
	}
	if t.snap != nil {
		b := b64(t.snap.body)
		s.SnapshotBody = &b
	}
	for id := range t.seenIDs {
		s.AuthorityIDsSeen = append(s.AuthorityIDsSeen, id)
	}
	for k := range t.seenKeys {
		s.AuthorityKeysSeen = append(s.AuthorityKeysSeen, k)
	}
	for id, a := range t.actors {
		s.Actors = append(s.Actors, actorJSON{id, a.role, a.issuer, a.lastKey})
	}
	for id := range t.closed {
		s.Closed = append(s.Closed, id)
	}
	for k, h := range t.keys {
		s.KeyHistory = append(s.KeyHistory, keyJSON{k, h.subject, h.retired})
	}
	sort.Strings(s.AuthorityIDsSeen)
	sort.Strings(s.AuthorityKeysSeen)
	sort.Strings(s.Closed)
	sort.Slice(s.Actors, func(i, j int) bool { return s.Actors[i].Subject < s.Actors[j].Subject })
	sort.Slice(s.KeyHistory, func(i, j int) bool { return s.KeyHistory[i].PublicKey < s.KeyHistory[j].PublicKey })
	s.Receipts, s.Clock = exportReplay(&t.replay)
	return json.Marshal(s)
}

// ImportTrustRealm rebuilds a realm from Export output, checking every field. The snapshot is
// re-read from its signed body, so its digest and structure are checked again.
func ImportTrustRealm(data []byte) (*TrustRealm, error) {
	var s realmJSON
	if err := strictDecode(data, &s); err != nil {
		return nil, err
	}
	if s.Format != realmFormat || !isIdentifier(s.Realm) {
		return nil, bad("format or realm")
	}
	tp := TrustPolicy{Realm: s.Realm, Threshold: s.Policy.Threshold, MinSequence: s.Policy.MinSequence, MaxAgeMs: s.Policy.MaxAgeMs}
	if tp.Threshold == 0 || tp.MinSequence == 0 || tp.MaxAgeMs == 0 {
		return nil, bad("policy")
	}
	for _, a := range s.Policy.Authorities {
		raw, err := rawKey(a.PublicKey)
		if err != nil {
			return nil, err
		}
		tp.Authorities = append(tp.Authorities, Authority{ID: a.ID, PublicKey: raw})
	}
	pol, err := makePolicy(tp, true)
	if err != nil {
		return nil, err
	}
	t := newTrustRealm(s.Realm, pol)
	for _, a := range pol.a {
		t.seenIDs[a[0]], t.seenKeys[a[1]] = true, true
	}
	if s.SnapshotBody != nil {
		body, err := base64.RawURLEncoding.DecodeString(*s.SnapshotBody)
		if err != nil || b64(body) != *s.SnapshotBody {
			return nil, bad("snapshot body")
		}
		snap, err := bodySnapshot(body, true)
		if err != nil || snap.realm != s.Realm {
			return nil, bad("snapshot")
		}
		t.snap = snap
	}
	for _, id := range s.AuthorityIDsSeen {
		if !isIdentifier(id) {
			return nil, bad("authority history")
		}
		t.seenIDs[id] = true
	}
	for _, k := range s.AuthorityKeysSeen {
		if _, err := rawKey(k); err != nil {
			return nil, err
		}
		t.seenKeys[k] = true
	}
	for _, a := range s.Actors {
		if !isIdentifier(a.Subject) || !isRole(a.Role) || (a.Issuer != nil && !isIdentifier(*a.Issuer)) || t.actors[a.Subject] != nil {
			return nil, bad("actor")
		}
		if _, err := rawKey(a.LastKey); err != nil {
			return nil, err
		}
		t.actors[a.Subject] = &actor{role: a.Role, issuer: a.Issuer, lastKey: a.LastKey}
	}
	for _, id := range s.Closed {
		if !isIdentifier(id) {
			return nil, bad("closed subject")
		}
		t.closed[id] = true
	}
	for _, k := range s.KeyHistory {
		if !isIdentifier(k.Subject) || t.keys[k.PublicKey] != nil {
			return nil, bad("key history")
		}
		if _, err := rawKey(k.PublicKey); err != nil {
			return nil, err
		}
		t.keys[k.PublicKey] = &keyHistory{subject: k.Subject, retired: k.Retired}
	}
	if t.snap != nil {
		// Every workload of the current snapshot must be in the history written by commit.
		for _, e := range t.snap.entries {
			a, h := t.actors[e.ID], t.keys[e.PublicKey]
			if a == nil || a.role != e.Role || !sameIssuer(a.issuer, e.Issuer) || a.lastKey != e.PublicKey || h == nil || h.subject != e.ID || h.retired {
				return nil, bad("snapshot and history disagree")
			}
		}
		for _, id := range t.snap.closed {
			if !t.closed[id] {
				return nil, bad("snapshot and history disagree")
			}
		}
	}
	r, err := importReplay(s.Receipts, s.Clock)
	if err != nil {
		return nil, err
	}
	t.replay = r
	return t, nil
}
