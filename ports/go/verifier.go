package huaproof

import (
	"crypto/ed25519"
	"errors"
	"sync"
)

// ErrClockRewind is returned when the decision time moves back by more than 30 000 ms.
var ErrClockRewind = errors.New("huaproof: verification clock moved backwards")

type receiptKey struct{ subject, audience, nonce string }

// replayState holds the receipts and the monotonic clock, like the clock and receipts tables of
// the reference store.
type replayState struct {
	seen     int64
	hasSeen  bool
	receipts map[receiptKey]int64
}

func newReplayState() replayState { return replayState{receipts: map[receiptKey]int64{}} }

// clock mirrors store.mjs tx.clock: a step back of at most 30 s is evaluated at the latest time
// already observed; a larger rewind is an error, not a verdict.
func (r *replayState) clock(now int64) (int64, error) {
	if err := millis(now, "time"); err != nil {
		return 0, err
	}
	if r.hasSeen && now < r.seen {
		if r.seen-now > clockSlack {
			return 0, ErrClockRewind
		}
		return r.seen, nil
	}
	r.seen, r.hasSeen = now, true
	return now, nil
}

// consume mirrors store.mjs tx.consume: purge expired receipts, then insert if absent.
func (r *replayState) consume(p *Proof, now int64) bool {
	for k, exp := range r.receipts {
		if exp <= now {
			delete(r.receipts, k)
		}
	}
	k := receiptKey{p.Subject, p.Audience, p.ID}
	if _, ok := r.receipts[k]; ok {
		return false
	}
	r.receipts[k] = p.ExpiresAt
	return true
}

// Verifier verifies profile 1 packets against pinned keys, with replay protection and a
// monotonic clock. It is safe for concurrent use.
type Verifier struct {
	mu     sync.Mutex
	pins   map[string]*pinRecord // by kid
	replay replayState
}

// NewVerifier returns an empty verifier.
func NewVerifier() *Verifier {
	return &Verifier{pins: map[string]*pinRecord{}, replay: newReplayState()}
}

// legacy is true only when importing an older state: a weak key is then kept but never verifies.
func (v *Verifier) addPin(id, role string, raw []byte, active, legacy bool) error {
	if err := identifier(id, "identifier"); err != nil {
		return err
	}
	if err := roleName(role); err != nil {
		return err
	}
	if len(raw) != ed25519.PublicKeySize {
		return errors.New("huaproof: invalid Ed25519 key length")
	}
	strong := isStrongEd25519(raw)
	if !strong && !legacy {
		return checkStrongEd25519(raw)
	}
	kid := digest(raw)
	if _, ok := v.pins[kid]; ok {
		return errors.New("huaproof: key already pinned")
	}
	for _, p := range v.pins {
		if p.id == id && p.role != role {
			return errors.New("huaproof: identity already pinned with another role")
		}
		if p.id == id && p.active && active {
			return errors.New("huaproof: identity already has an active key")
		}
	}
	v.pins[kid] = &pinRecord{id: id, role: role, raw: append([]byte(nil), raw...), active: active, strong: strong}
	return nil
}

// Pin adds a pinned key (raw 32-byte Ed25519 public key). A weak key (noncanonical, off the curve or
// not of prime order) is an error. An identity has at most one active key
// and a single role, as in the reference store.
func (v *Verifier) Pin(id, role string, raw []byte, active bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.addPin(id, role, raw, active, false)
}

// Revoke marks every key of an identity inactive. It reports whether an active key was found.
func (v *Verifier) Revoke(id string) (bool, error) {
	if err := identifier(id, "identifier"); err != nil {
		return false, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	changed := false
	for _, p := range v.pins {
		if p.id == id && p.active {
			p.active, changed = false, true
		}
	}
	return changed, nil
}

// Verify mirrors verifyPacket: strict reading, pin, signature, identity, context, validity
// window, then consumption of the receipt. Integrator misuse and a clock rewind beyond 30 s are
// errors; a hostile token always yields a verdict.
func (v *Verifier) Verify(token string, e Expected, now int64) (Verdict, error) {
	if err := validateExpected(e); err != nil {
		return Verdict{}, err
	}
	if err := millis(now, "time"); err != nil {
		return Verdict{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now, err := v.replay.clock(now)
	if err != nil {
		return Verdict{}, err
	}
	r, p := inspect(func(k string) *pinRecord { return v.pins[k] }, token, e, now)
	if r.Status != "accepted" {
		return r, nil
	}
	if !v.replay.consume(p, now) {
		return verdict("refused", "already_received"), nil
	}
	r.Subject, r.Role, r.Purpose, r.Audience, r.ID, r.Body = p.Subject, p.Role, p.Purpose, p.Audience, p.ID, p.Body
	return r, nil
}
