package huaproof

// Verification of an exported traceability journal and of its signed checkpoint (reference: library/JOURNAL.md).
// The port verifies a journal produced by the reference; it does not write one.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const (
	journalFormat    = "hua-proof-journal-v1"
	checkpointFormat = "hua-proof-checkpoint-v1"
	maxJournalExport = 1_000_000
	maxSafeInteger   = 9_007_199_254_740_991
)

var (
	journalReasonRE = regexp.MustCompile(`^[a-z0-9_]{1,96}$`)
	journalHashRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	journalIDRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
	journalKinds    = map[string]bool{"packet": true, "managed": true, "agile": true, "media": true, "artifact": true,
		"enrollment-endorsement": true, "enrollment-possession": true, "device-binding": true, "quorum-document": true, "proof": true}
	journalStatus = map[string]bool{"accepted": true, "refused": true, "not_established": true, "issued": true}
	// ErrInvalidJournalExport is returned when the input is not a journal export at all.
	ErrInvalidJournalExport = errors.New("invalid journal export")
	// ErrInvalidCheckpoint is returned by ReadCheckpoint for anything that is not exactly canonical.
	ErrInvalidCheckpoint = errors.New("invalid checkpoint")
)

// JournalState is one of three states: "intact" (matches the signed checkpoint), "broken" (alteration proven, Seq
// gives the line) or "not_evaluated" (nothing trustworthy to compare with).
type JournalState struct {
	Status, Reason string
	Seq            int64 // broken only
	Entries, Head  int64 // intact and not_evaluated
	SealedThrough  int64 // intact only
	Signer         string
}

// Checkpoint is a signed statement of the journal holder about the end of the journal at one moment.
type Checkpoint struct {
	ID, Hash, Signer, Kid string
	Seq, At               int64
	signed, signature     []byte
}

type journalLine struct {
	seq, at, profile                                                                          int64
	direction, kind, subject, role, purpose, audience, kid, status, reason, proof, prev, hash string
}

func journalSHA(text string) string {
	sum := sha256.Sum256([]byte(text))
	return b64(sum[:])
}

func journalGenesis(id string) string {
	return journalSHA(`["` + journalFormat + `","genesis","` + id + `"]`)
}

// lineHash covers every field, the format label and the hash of the previous line. Every string has been checked
// against a pattern made of characters that JSON never escapes.
func (l *journalLine) lineHash() string {
	q := func(s string) string { return `"` + s + `"` }
	n := func(v int64) string { return strconv.FormatInt(v, 10) }
	return journalSHA("[" + strings.Join([]string{q(journalFormat), n(l.seq), n(l.at), q(l.direction), q(l.kind), q(l.subject),
		q(l.role), q(l.purpose), q(l.audience), n(l.profile), q(l.kid), q(l.status), q(l.reason), q(l.proof), q(l.prev)}, ",") + "]")
}

// natural reads a JSON number as a non-negative safe integer, like Number.isSafeInteger(x) && x >= 0.
func natural(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || f != math.Trunc(f) || f < 0 || f > maxSafeInteger {
		return 0, false
	}
	return int64(f), true
}

func journalText(v any, ok func(string) bool) (string, bool) {
	s, is := v.(string)
	return s, is && ok(s)
}

func wellFormedLine(v any) (*journalLine, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	l, good := &journalLine{}, true
	num := func(key string, into *int64) {
		n, ok := natural(m[key])
		*into, good = n, good && ok
	}
	text := func(key string, into *string, valid func(string) bool) {
		s, ok := journalText(m[key], valid)
		*into, good = s, good && ok
	}
	hash := journalHashRE.MatchString
	num("seq", &l.seq)
	num("at", &l.at)
	num("profile", &l.profile)
	text("direction", &l.direction, func(s string) bool { return s == "received" || s == "issued" })
	text("kind", &l.kind, func(s string) bool { return journalKinds[s] })
	text("subject", &l.subject, isIdentifier)
	text("purpose", &l.purpose, isIdentifier)
	text("audience", &l.audience, isIdentifier)
	text("role", &l.role, isRole)
	text("status", &l.status, func(s string) bool { return journalStatus[s] })
	text("reason", &l.reason, journalReasonRE.MatchString)
	text("kid", &l.kid, hash)
	text("proof", &l.proof, hash)
	text("prev", &l.prev, hash)
	text("hash", &l.hash, hash)
	good = good && l.profile >= 1 && l.profile <= 3 && (l.status == "issued") == (l.direction == "issued")
	return l, good
}

func decodeJSON(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// ReadCheckpoint reads a checkpoint strictly. It does not verify the signature.
func ReadCheckpoint(token string) (*Checkpoint, error) {
	if len(token) > 2048 {
		return nil, ErrInvalidCheckpoint
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidCheckpoint
	}
	headerBytes, err := canonicalB64(parts[0], 1, 256)
	if err != nil {
		return nil, ErrInvalidCheckpoint
	}
	header, err := decodeJSON(headerBytes)
	meta, isObject := header.(map[string]any)
	if err != nil || !isObject {
		return nil, ErrInvalidCheckpoint
	}
	kid, isText := journalText(meta["kid"], journalHashRE.MatchString)
	if !isText {
		return nil, ErrInvalidCheckpoint
	}
	if raw, err := canonicalB64(kid, 32, 32); err != nil || len(raw) != 32 ||
		parts[0] != b64([]byte(`{"alg":"Ed25519","typ":"`+checkpointFormat+`","kid":"`+kid+`"}`)) {
		return nil, ErrInvalidCheckpoint
	}
	payloadBytes, err := canonicalB64(parts[1], 1, 1024)
	if err != nil {
		return nil, ErrInvalidCheckpoint
	}
	payload, err := decodeJSON(payloadBytes)
	list, isList := payload.([]any)
	if err != nil || !isList || len(list) != 6 {
		return nil, ErrInvalidCheckpoint
	}
	version, okVersion := natural(list[0])
	id, okID := journalText(list[1], journalIDRE.MatchString)
	seq, okSeq := natural(list[2])
	hash, okHash := journalText(list[3], journalHashRE.MatchString)
	at, okAt := natural(list[4])
	signer, okSigner := journalText(list[5], isIdentifier)
	if !okVersion || version != 1 || !okID || !okSeq || !okHash || !okAt || !okSigner {
		return nil, ErrInvalidCheckpoint
	}
	canonical := `[1,"` + id + `",` + strconv.FormatInt(seq, 10) + `,"` + hash + `",` + strconv.FormatInt(at, 10) + `,"` + signer + `"]`
	if parts[1] != b64([]byte(canonical)) {
		return nil, ErrInvalidCheckpoint
	}
	signature, err := canonicalB64(parts[2], 64, 64)
	if err != nil {
		return nil, ErrInvalidCheckpoint
	}
	return &Checkpoint{ID: id, Hash: hash, Signer: signer, Kid: kid, Seq: seq, At: at,
		signed: []byte(parts[0] + "." + parts[1]), signature: signature}, nil
}

func trustedCheckpoint(token string, publicKey []byte) *Checkpoint {
	seal, err := ReadCheckpoint(token)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || checkStrongEd25519(publicKey) != nil ||
		seal.Kid != digest(publicKey) || !ed25519.Verify(ed25519.PublicKey(publicKey), seal.signed, seal.signature) {
		return nil
	}
	return seal
}

type journalBroken struct {
	reason string
	seq    int64
}

func journalPoint(v any) (int64, string, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, "", false
	}
	seq, okSeq := natural(m["seq"])
	hash, okHash := journalText(m["hash"], journalHashRE.MatchString)
	return seq, hash, okSeq && okHash
}

// VerifyJournalExport verifies the JSON export of a journal. checkpoint may be empty; publicKey is the raw 32-byte
// Ed25519 key of the journal holder, obtained through an independent channel.
func VerifyJournalExport(exported []byte, checkpoint string, publicKey []byte) (JournalState, error) {
	root, err := decodeJSON(exported)
	e, isObject := root.(map[string]any)
	if err != nil || !isObject {
		return JournalState{}, ErrInvalidJournalExport
	}
	format, _ := e["format"].(string)
	id, okID := journalText(e["id"], journalIDRE.MatchString)
	baseSeq, baseHash, okBase := journalPoint(e["base"])
	headSeq, headHash, okHead := journalPoint(e["head"])
	entries, okEntries := e["entries"].([]any)
	if format != journalFormat || !okID || !okBase || !okHead || !okEntries || len(entries) > maxJournalExport {
		return JournalState{}, ErrInvalidJournalExport
	}
	var seal *Checkpoint
	untrusted := false
	if checkpoint != "" {
		seal = trustedCheckpoint(checkpoint, publicKey)
		untrusted = seal == nil
	}
	seq, prev, at, count := baseSeq, baseHash, int64(0), int64(0)
	broken := func() *journalBroken {
		check := func(ok bool, reason string, line int64) *journalBroken {
			if ok {
				return nil
			}
			return &journalBroken{reason, line}
		}
		if b := check(baseSeq > 0 || baseHash == journalGenesis(id), "genesis_mismatch", 0); b != nil {
			return b
		}
		for _, raw := range entries {
			l, ok := wellFormedLine(raw)
			if b := check(ok, "line_malformed", seq+1); b != nil {
				return b
			}
			if b := check(l.seq == seq+1, "sequence_gap", seq+1); b != nil {
				return b
			}
			if b := check(l.prev == prev, "chain_link_mismatch", l.seq); b != nil {
				return b
			}
			if b := check(l.at >= at, "time_reversed", l.seq); b != nil {
				return b
			}
			if b := check(l.lineHash() == l.hash, "line_altered", l.seq); b != nil {
				return b
			}
			if b := check(seal == nil || seal.ID != id || l.seq != seal.Seq || l.hash == seal.Hash, "checkpoint_mismatch", l.seq); b != nil {
				return b
			}
			seq, prev, at, count = l.seq, l.hash, l.at, count+1
		}
		if b := check(headSeq == seq && headHash == prev, "head_mismatch", seq); b != nil {
			return b
		}
		if seal != nil {
			if b := check(seal.ID == id, "checkpoint_for_another_journal", seal.Seq); b != nil {
				return b
			}
			if b := check(seal.Seq <= seq, "truncated_after_checkpoint", seq); b != nil {
				return b
			}
			if b := check(seal.Seq != baseSeq || seal.Hash == baseHash, "checkpoint_mismatch", seal.Seq); b != nil {
				return b
			}
		}
		return nil
	}()
	switch {
	case broken != nil:
		return JournalState{Status: "broken", Reason: broken.reason, Seq: broken.seq}, nil
	case untrusted:
		return JournalState{Status: "not_evaluated", Reason: "checkpoint_signature_invalid", Entries: count, Head: seq}, nil
	case seal == nil:
		return JournalState{Status: "not_evaluated", Reason: "no_checkpoint", Entries: count, Head: seq}, nil
	case seal.Seq < baseSeq:
		return JournalState{Status: "not_evaluated", Reason: "checkpoint_before_retained_history", Entries: count, Head: seq}, nil
	}
	return JournalState{Status: "intact", Reason: "matches_checkpoint", Entries: count, Head: seq, SealedThrough: seal.Seq,
		Signer: seal.Signer}, nil
}
