package huaproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"sort"
	"strings"
	"sync"
)

const (
	trustPurpose = "distributed-trust-snapshot-v1"
	maxEntries   = 256
	maxKeys      = 7
)

// ManagedAudience returns "managed-v1:" + base64url(SHA-256(JSON.stringify([realm,audience]))).
func ManagedAudience(realm, audience string) (string, error) {
	if err := identifier(realm, "identifier"); err != nil {
		return "", err
	}
	if err := identifier(audience, "identifier"); err != nil {
		return "", err
	}
	// Identifiers are ASCII without quote or backslash: JSON.stringify adds no escape.
	h := sha256.Sum256([]byte(`["` + realm + `","` + audience + `"]`))
	return "managed-v1:" + b64(h[:]), nil
}

// Authority is a pinned snapshot authority: an identifier and its raw Ed25519 public key.
type Authority struct {
	ID        string
	PublicKey []byte
}

// TrustPolicy configures a realm. A zero Threshold, MinSequence or MaxAgeMs takes the reference
// default (2, 1 and 900 000 ms); explicit values are checked with the reference bounds.
type TrustPolicy struct {
	Realm       string
	Authorities []Authority
	Threshold   int64
	MinSequence int64
	MaxAgeMs    int64
}

type policy struct {
	a           [][2]string // sorted [id, base64url key]
	threshold   int64
	minSequence int64
	maxAgeMs    int64
}

// TrustEntry is a workload of a trust snapshot.
type TrustEntry struct {
	ID        string  `json:"id"`
	Role      string  `json:"role"`
	PublicKey string  `json:"publicKey"`
	Issuer    *string `json:"issuer"`
}

type snapshot struct {
	realm     string
	sequence  int64
	issuedAt  int64
	expiresAt int64
	entries   []TrustEntry
	closed    []string
	digest    string
	body      []byte
}

type actor struct {
	role    string
	issuer  *string
	lastKey string
}

type keyHistory struct {
	subject string
	retired bool
}

// TrustRealm applies quorum-signed snapshots and verifies managed packets for one realm. Its
// receipts and clock are shared between applying and verifying, like the reference store. It is
// safe for concurrent use.
type TrustRealm struct {
	mu       sync.Mutex
	realm    string
	pol      policy
	snap     *snapshot
	seenIDs  map[string]bool // trust_authorities_seen, by authority
	seenKeys map[string]bool // trust_authorities_seen, by public key
	actors   map[string]*actor
	closed   map[string]bool
	keys     map[string]*keyHistory
	replay   replayState
}

func intIn(n, lo, hi int64, label string) error {
	if n < lo || n > hi {
		return errors.New("huaproof: invalid " + label)
	}
	return nil
}

// legacy is true only when importing an older state: weak authority keys are kept but never match.
func makePolicy(p TrustPolicy, legacy bool) (policy, error) {
	if len(p.Authorities) > maxKeys {
		return policy{}, errors.New("huaproof: invalid authority roster")
	}
	a := make([][2]string, 0, len(p.Authorities))
	for _, x := range p.Authorities {
		if err := identifier(x.ID, "identifier"); err != nil {
			return policy{}, err
		}
		if len(x.PublicKey) != ed25519.PublicKeySize {
			return policy{}, errors.New("huaproof: expected Ed25519 public key")
		}
		if err := checkStrongEd25519(x.PublicKey); err != nil && !legacy {
			return policy{}, err
		}
		a = append(a, [2]string{x.ID, b64(x.PublicKey)})
	}
	sort.SliceStable(a, func(i, j int) bool { return a[i][0] < a[j][0] })
	out := policy{a: a, threshold: p.Threshold, minSequence: p.MinSequence, maxAgeMs: p.MaxAgeMs}
	if out.threshold == 0 {
		out.threshold = 2
	}
	if out.minSequence == 0 {
		out.minSequence = 1
	}
	if out.maxAgeMs == 0 {
		out.maxAgeMs = 900_000
	}
	if err := intIn(out.threshold, 1, int64(len(a)), "threshold"); err != nil {
		return policy{}, err
	}
	ids, keys := map[string]bool{}, map[string]bool{}
	for _, x := range a {
		if ids[x[0]] || keys[x[1]] {
			return policy{}, errors.New("huaproof: authority roles must use distinct identities and keys")
		}
		ids[x[0]], keys[x[1]] = true, true
	}
	if err := intIn(out.minSequence, 1, MaxSafeInteger, "sequence floor"); err != nil {
		return policy{}, err
	}
	if err := intIn(out.maxAgeMs, 1000, 1_800_000, "maximum trust document age"); err != nil {
		return policy{}, err
	}
	return out, nil
}

// NewTrustRealm configures a realm (configureTrustRealm).
func NewTrustRealm(p TrustPolicy) (*TrustRealm, error) {
	if err := identifier(p.Realm, "realm"); err != nil {
		return nil, err
	}
	pol, err := makePolicy(p, false)
	if err != nil {
		return nil, err
	}
	t := newTrustRealm(p.Realm, pol)
	for _, x := range pol.a {
		t.seenIDs[x[0]], t.seenKeys[x[1]] = true, true
	}
	return t, nil
}

func newTrustRealm(realm string, pol policy) *TrustRealm {
	return &TrustRealm{realm: realm, pol: pol, seenIDs: map[string]bool{}, seenKeys: map[string]bool{},
		actors: map[string]*actor{}, closed: map[string]bool{}, keys: map[string]*keyHistory{}, replay: newReplayState()}
}

// Realm returns the realm name.
func (t *TrustRealm) Realm() string { return t.realm }

// ---- snapshot body (bodySnapshot, rowsFromWire, closedSubjects)

func rowsFromWire(v jv, legacy bool) ([]TrustEntry, error) {
	if v.kind != jvArray || len(v.a) > maxEntries {
		return nil, errFormat
	}
	out := make([]TrustEntry, 0, len(v.a))
	prev, hasPrev := "", false
	publicKeys, known := map[string]bool{}, map[string]string{}
	for _, row := range v.a {
		if row.kind != jvArray || len(row.a) != 4 {
			return nil, errFormat
		}
		id, role, key, iss := row.a[0], row.a[1], row.a[2], row.a[3]
		if id.kind != jvString || !isIdentifier(id.s) || role.kind != jvString || !isRole(role.s) || key.kind != jvString {
			return nil, errFormat
		}
		rawKey, err := canonicalB64(key.s, 32, 32)
		if err != nil {
			return nil, err
		}
		if err := checkStrongEd25519(rawKey); err != nil && !legacy {
			return nil, err
		}
		var issuer *string
		if iss.kind != jvNull {
			if iss.kind != jvString || !isIdentifier(iss.s) {
				return nil, errFormat
			}
			s := iss.s
			issuer = &s
		}
		if (hasPrev && prev >= id.s) || publicKeys[key.s] {
			return nil, errors.New("huaproof: duplicate or unordered entry")
		}
		if (issuer != nil && *issuer == id.s) || (role.s == "service" && issuer != nil) {
			return nil, errors.New("huaproof: invalid issuer")
		}
		prev, hasPrev = id.s, true
		publicKeys[key.s], known[id.s] = true, role.s
		out = append(out, TrustEntry{ID: id.s, Role: role.s, PublicKey: key.s, Issuer: issuer})
	}
	for _, e := range out {
		if e.Issuer != nil && known[*e.Issuer] != "service" {
			return nil, errors.New("huaproof: issuer not active in snapshot")
		}
	}
	return out, nil
}

func closedSubjects(v jv) ([]string, error) {
	if v.kind != jvArray || len(v.a) > 256 {
		return nil, errFormat
	}
	out := make([]string, 0, len(v.a))
	for i, s := range v.a {
		if s.kind != jvString || !isIdentifier(s.s) {
			return nil, errFormat
		}
		if i > 0 && out[i-1] >= s.s {
			return nil, errors.New("huaproof: duplicate or unordered closed subject")
		}
		out = append(out, s.s)
	}
	return out, nil
}

func bodySnapshot(body []byte, legacy bool) (*snapshot, error) {
	v, err := parseCanonical(body, 3)
	if err != nil || v.kind != jvArray || len(v.a) != 7 || v.a[0].kind != jvInt || v.a[0].i != 1 {
		return nil, errFormat
	}
	a := v.a
	if a[1].kind != jvString || !isIdentifier(a[1].s) || a[2].kind != jvInt || a[3].kind != jvInt || a[4].kind != jvInt {
		return nil, errFormat
	}
	if err := intIn(a[2].i, 1, MaxSafeInteger, "sequence"); err != nil {
		return nil, err
	}
	if err := intIn(a[4].i-a[3].i, 1000, 1_800_000, "trust lifetime"); err != nil {
		return nil, err
	}
	entries, err := rowsFromWire(a[5], legacy)
	if err != nil {
		return nil, err
	}
	closed, err := closedSubjects(a[6])
	if err != nil {
		return nil, err
	}
	return &snapshot{realm: a[1].s, sequence: a[2].i, issuedAt: a[3].i, expiresAt: a[4].i,
		entries: entries, closed: closed, digest: digest(body), body: append([]byte(nil), body...)}, nil
}

// ---- quorum (signedByRoster)

func authorityPins(a [][2]string) map[string]*pinRecord {
	m := map[string]*pinRecord{}
	for _, x := range a {
		raw, err := canonicalB64(x[1], 32, 32)
		if err != nil || !isStrongEd25519(raw) {
			continue // a weak key inherited from an older state is never a usable pin
		}
		m[digest(raw)] = &pinRecord{id: x[0], role: "service", raw: raw, active: true, strong: true}
	}
	return m
}

func firstSegment(token string) string {
	if i := strings.IndexByte(token, '.'); i >= 0 {
		return token[:i]
	}
	return token
}

func signedByRoster(tokens []string, a [][2]string, threshold int64, purpose, realm string, now int64) (Verdict, []byte, *Proof) {
	if int64(len(tokens)) < threshold || len(tokens) > maxKeys || threshold < 1 {
		return verdict("not_established", "insufficient_authority_signatures"), nil, nil
	}
	p := authorityPins(a)
	subjects := map[string]bool{}
	var body []byte
	var first *Proof
	for _, token := range tokens {
		if utf16Len(token) > 120_000 {
			return verdict("refused", "malformed_authority_proof"), nil, nil
		}
		hb, err := canonicalB64(firstSegment(token), 1, 256)
		if err != nil {
			return verdict("refused", "malformed_authority_proof"), nil, nil
		}
		res, kid := headerKid(hb)
		if res == kidThrows {
			return verdict("refused", "malformed_authority_proof"), nil, nil
		}
		var act *pinRecord
		if res == kidString {
			act = p[kid]
		}
		if act == nil {
			return verdict("refused", "unapproved_authority"), nil, nil
		}
		v, proof := inspect(func(k string) *pinRecord { return p[k] }, token,
			Expected{Subject: act.id, Role: "service", Purpose: purpose, Audience: realm}, now)
		if v.Status != "accepted" {
			return v, nil, nil
		}
		if subjects[act.id] {
			return verdict("refused", "duplicate_authority"), nil, nil
		}
		if body != nil && (string(body) != string(proof.Body) || first.IssuedAt != proof.IssuedAt || first.ExpiresAt != proof.ExpiresAt) {
			return verdict("refused", "authority_payloads_disagree"), nil, nil
		}
		body = proof.Body
		if first == nil {
			first = proof
		}
		subjects[act.id] = true
	}
	if int64(len(subjects)) < threshold {
		return verdict("not_established", "insufficient_authority_signatures"), nil, nil
	}
	return verdict("accepted", "authority_quorum"), body, first
}

// ---- commitSnapshot

func (t *TrustRealm) wasAuthority(id, key string) bool { return t.seenIDs[id] || t.seenKeys[key] }

func sameIssuer(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (t *TrustRealm) commit(tokens []string, now int64) Verdict {
	v, body, proof := signedByRoster(tokens, t.pol.a, t.pol.threshold, trustPurpose, t.realm, now)
	if v.Status != "accepted" {
		return v
	}
	s, err := bodySnapshot(body, false)
	if err != nil {
		return verdict("refused", "invalid_trust_metadata")
	}
	if s.realm != t.realm || s.issuedAt > now || s.expiresAt <= now || s.expiresAt-s.issuedAt > t.pol.maxAgeMs ||
		s.issuedAt != proof.IssuedAt || s.expiresAt != proof.ExpiresAt {
		return verdict("refused", "unacceptable_trust_validity")
	}
	old := t.snap
	if s.sequence < t.pol.minSequence || (old != nil && s.sequence < old.sequence) {
		return verdict("refused", "trust_rollback")
	}
	if old != nil && s.sequence == old.sequence {
		if s.digest == old.digest {
			r := verdict("accepted", "trust_already_current")
			r.Sequence = s.sequence
			return r
		}
		return verdict("refused", "conflicting_trust_sequence")
	}
	if old != nil && s.issuedAt < old.issuedAt {
		return verdict("refused", "trust_issued_before_previous")
	}
	actors, keys := map[string]bool{}, map[string]bool{}
	for _, x := range t.pol.a {
		actors[x[0]], keys[x[1]] = true, true
	}
	latest, closed := map[string]bool{}, map[string]bool{}
	for _, e := range s.entries {
		latest[e.PublicKey] = true
	}
	for _, id := range s.closed {
		closed[id] = true
	}
	if old != nil {
		for _, id := range old.closed {
			if !closed[id] {
				return verdict("refused", "closed_history_rollback")
			}
		}
	}
	for _, e := range s.entries {
		if closed[e.ID] || t.closed[e.ID] {
			return verdict("refused", "trust_subject_permanently_closed")
		}
		if actors[e.ID] || keys[e.PublicKey] || t.wasAuthority(e.ID, e.PublicKey) {
			return verdict("refused", "authority_key_used_as_workload")
		}
		if r := t.keys[e.PublicKey]; r != nil && (r.retired || r.subject != e.ID) {
			return verdict("refused", "retired_or_reassigned_trust_key")
		}
		if k := t.actors[e.ID]; k != nil && (k.role != e.Role || !sameIssuer(k.issuer, e.Issuer)) {
			return verdict("refused", "trust_subject_changed_role_or_issuer")
		}
	}
	if old != nil {
		for _, e := range old.entries {
			if !latest[e.PublicKey] {
				if r := t.keys[e.PublicKey]; r != nil {
					r.retired = true
				}
			}
		}
	}
	for _, id := range s.closed {
		t.closed[id] = true
	}
	for _, e := range s.entries {
		if k := t.actors[e.ID]; k != nil {
			k.lastKey = e.PublicKey
		} else {
			t.actors[e.ID] = &actor{role: e.Role, issuer: e.Issuer, lastKey: e.PublicKey}
		}
		if t.keys[e.PublicKey] == nil {
			t.keys[e.PublicKey] = &keyHistory{subject: e.ID}
		}
	}
	t.snap = s
	r := verdict("accepted", "trust_updated")
	r.Sequence, r.ExpiresAt = s.sequence, s.expiresAt
	return r
}

// ApplySnapshot applies a quorum-signed snapshot (applyTrustSnapshot). A verdict describes the
// tokens; an error means integrator misuse or a clock rewind beyond 30 s.
func (t *TrustRealm) ApplySnapshot(tokens []string, now int64) (Verdict, error) {
	if err := millis(now, "time"); err != nil {
		return Verdict{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now, err := t.replay.clock(now)
	if err != nil {
		return Verdict{}, err
	}
	return t.commit(tokens, now), nil
}

// ---- managed packets (trustState, assessManaged, verifyManagedPacket)

func (t *TrustRealm) trustState(now, minSequence int64) Verdict {
	s := t.snap
	floor := t.pol.minSequence
	if minSequence > floor {
		floor = minSequence
	}
	if s == nil || s.sequence < floor || s.issuedAt > now || s.expiresAt <= now {
		return verdict("not_established", "trust_state_missing_or_stale")
	}
	return verdict("accepted", "trust_fresh")
}

// VerifyManaged verifies a managed packet against the current snapshot and consumes it.
func (t *TrustRealm) VerifyManaged(token string, e Expected, now int64) (Verdict, error) {
	return t.verifyManaged(token, e, 1, now)
}

// VerifyManagedWithMinSequence is VerifyManaged with a caller sequence floor (input.minSequence).
func (t *TrustRealm) VerifyManagedWithMinSequence(token string, e Expected, minSequence, now int64) (Verdict, error) {
	if err := intIn(minSequence, 1, MaxSafeInteger, "sequence floor"); err != nil {
		return Verdict{}, err
	}
	return t.verifyManaged(token, e, minSequence, now)
}

func (t *TrustRealm) verifyManaged(token string, e Expected, minSequence, now int64) (Verdict, error) {
	if err := validateExpected(e); err != nil {
		return Verdict{}, err
	}
	if err := millis(now, "time"); err != nil {
		return Verdict{}, err
	}
	audience, err := ManagedAudience(t.realm, e.Audience)
	if err != nil {
		return Verdict{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now, err = t.replay.clock(now)
	if err != nil {
		return Verdict{}, err
	}
	if st := t.trustState(now, minSequence); st.Status != "accepted" {
		return st, nil
	}
	pins := map[string]*pinRecord{}
	for _, x := range t.snap.entries {
		raw, err := canonicalB64(x.PublicKey, 32, 32)
		if err != nil || !isStrongEd25519(raw) {
			continue // a weak key inherited from an older state is never a usable pin
		}
		pins[digest(raw)] = &pinRecord{id: x.ID, role: x.Role, raw: raw, active: true, strong: true}
	}
	v, p := inspect(func(k string) *pinRecord { return pins[k] }, token,
		Expected{Subject: e.Subject, Role: e.Role, Purpose: e.Purpose, Audience: audience}, now)
	if v.Status != "accepted" {
		return v, nil
	}
	if !t.replay.consume(p, now) {
		return verdict("refused", "already_received"), nil
	}
	r := verdict("accepted", "verified_with_fresh_trust")
	r.Subject, r.Role, r.Purpose, r.Audience, r.ID, r.Body = p.Subject, p.Role, p.Purpose, e.Audience, p.ID, p.Body
	return r, nil
}

// SignManagedPacket signs a v1 packet whose audience is ManagedAudience(realm, audience).
func SignManagedPacket(identity *Identity, realm, audience string, o SignOptions) (string, error) {
	a, err := ManagedAudience(realm, audience)
	if err != nil {
		return "", err
	}
	o.Audience = a
	return SignPacket(identity, o)
}

// SnapshotInfo describes the current snapshot.
type SnapshotInfo struct {
	Sequence  int64        `json:"sequence"`
	IssuedAt  int64        `json:"issuedAt"`
	ExpiresAt int64        `json:"expiresAt"`
	Digest    string       `json:"digest"`
	Entries   []TrustEntry `json:"entries"`
	Closed    []string     `json:"closed"`
}

// Snapshot returns a copy of the current snapshot, or nil.
func (t *TrustRealm) Snapshot() *SnapshotInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.snap == nil {
		return nil
	}
	return &SnapshotInfo{Sequence: t.snap.sequence, IssuedAt: t.snap.issuedAt, ExpiresAt: t.snap.expiresAt,
		Digest: t.snap.digest, Entries: append([]TrustEntry(nil), t.snap.entries...), Closed: append([]string(nil), t.snap.closed...)}
}
