package huaproof

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	typeV1   = "hua-proof-v1"
	headerV1 = `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"`
)

// Identity is an Ed25519 signing identity. Its private key never leaves memory unless the host
// calls Seed explicitly.
type Identity struct {
	ID   string
	Role string
	priv ed25519.PrivateKey
}

// NewIdentity generates a fresh Ed25519 identity.
func NewIdentity(id, role string) (*Identity, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{ID: id, Role: role, priv: priv}, nil
}

// NewIdentityFromSeed builds an identity from a 32-byte Ed25519 seed (RFC 8032 private key).
func NewIdentityFromSeed(id, role string, seed []byte) (*Identity, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("huaproof: Ed25519 seed must be 32 bytes")
	}
	return &Identity{ID: id, Role: role, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// PublicKey returns the raw 32-byte public key.
func (i *Identity) PublicKey() []byte {
	return append([]byte(nil), i.priv.Public().(ed25519.PublicKey)...)
}

// Kid returns the key fingerprint: SHA-256 of the raw public key, base64url without padding.
func (i *Identity) Kid() string { return digest(i.PublicKey()) }

// Seed returns a copy of the secret seed so that the host can store it privately. Never log it.
func (i *Identity) Seed() []byte { return append([]byte(nil), i.priv.Seed()...) }

// Fingerprint returns the kid of a raw Ed25519 public key.
func Fingerprint(raw []byte) (string, error) {
	if len(raw) != ed25519.PublicKeySize {
		return "", errors.New("huaproof: invalid Ed25519 key length")
	}
	return digest(raw), nil
}

// NewNonce returns a fresh 24-byte nonce in base64url.
func NewNonce() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("huaproof: system random source failed")
	}
	return b64(b[:])
}

// NowMs returns the current time in milliseconds since the epoch.
func NowMs() int64 { return time.Now().UnixMilli() }

// Int64 returns a pointer to v, for optional fields.
func Int64(v int64) *int64 { return &v }

// SignOptions mirrors the reference options. Nil Now means the current time, nil TTLMs means
// 300 000 ms, and an empty ID means a fresh random nonce.
type SignOptions struct {
	Purpose  string
	Audience string
	Body     []byte
	Now      *int64
	TTLMs    *int64
	ID       string
}

// Proof holds the fields of a strictly read packet.
type Proof struct {
	Subject   string
	Role      string
	Purpose   string
	Audience  string
	ID        string
	IssuedAt  int64
	ExpiresAt int64
	Body      []byte
	Kid       string
	signature []byte
	signed    []byte
}

func checkFields(version int64, subject, role, purpose, audience, id string, issuedAt, expiresAt int64, body string) ([]byte, error) {
	if err := identifier(subject, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	if err := identifier(purpose, "purpose"); err != nil {
		return nil, err
	}
	if err := identifier(audience, "audience"); err != nil {
		return nil, err
	}
	if _, err := canonicalB64(id, 24, 24); err != nil {
		return nil, err
	}
	if err := millis(issuedAt, "time"); err != nil {
		return nil, err
	}
	if err := millis(expiresAt, "time"); err != nil {
		return nil, err
	}
	if expiresAt <= issuedAt || expiresAt-issuedAt > maxTTL {
		return nil, errors.New("huaproof: invalid validity interval")
	}
	return canonicalB64(body, 1, maxPayload)
}

func payloadJSON(version int, subject, role, purpose, audience, id string, now, exp int64, body string) string {
	var sb strings.Builder
	sb.WriteString("[" + strconv.Itoa(version) + ",\"")
	for k, s := range []string{subject, role, purpose, audience, id} {
		if k > 0 {
			sb.WriteString("\",\"")
		}
		sb.WriteString(s)
	}
	sb.WriteString("\"," + strconv.FormatInt(now, 10) + "," + strconv.FormatInt(exp, 10) + ",\"" + body + "\"]")
	return sb.String()
}

// prepareSign validates the inputs exactly like signInputs / prepare in the reference and returns
// the signed text "header.payload".
func prepareSign(version int, header, id, role string, o SignOptions, allowID bool) (string, error) {
	if len(o.Body) < 1 || len(o.Body) > maxPayload {
		return "", errors.New("huaproof: invalid body size")
	}
	now := NowMs()
	if o.Now != nil {
		now = *o.Now
	}
	ttl := int64(300_000)
	if o.TTLMs != nil {
		ttl = *o.TTLMs
	}
	nonce := o.ID
	if !allowID || nonce == "" {
		nonce = NewNonce()
	}
	if err := millis(now, "time"); err != nil {
		return "", err
	}
	if ttl <= 0 || ttl > maxTTL {
		return "", errors.New("huaproof: invalid validity interval")
	}
	exp := now + ttl
	body := b64(o.Body)
	if _, err := checkFields(int64(version), id, role, o.Purpose, o.Audience, nonce, now, exp, body); err != nil {
		return "", err
	}
	return b64([]byte(header)) + "." + b64([]byte(payloadJSON(version, id, role, o.Purpose, o.Audience, nonce, now, exp, body))), nil
}

// SignPacket signs a hua-proof-v1 packet. With the same seed and the same inputs
// (including ID, Now and TTLMs) the token is byte-identical to the reference.
func SignPacket(identity *Identity, o SignOptions) (string, error) {
	if identity == nil || len(identity.priv) != ed25519.PrivateKeySize {
		return "", errors.New("huaproof: Ed25519 identity required")
	}
	signed, err := prepareSign(1, headerV1+identity.Kid()+`"}`, identity.ID, identity.Role, o, true)
	if err != nil {
		return "", err
	}
	return signed + "." + b64(ed25519.Sign(identity.priv, []byte(signed))), nil
}

// readPayload decodes and checks the payload segment shared by both profiles.
func readPayload(p string, version int64) (*Proof, error) {
	raw, err := canonicalB64(p, 1, 88_500)
	if err != nil {
		return nil, err
	}
	v, err := parseCanonical(raw, 1)
	if err != nil || v.kind != jvArray || len(v.a) != 9 {
		return nil, errFormat
	}
	a := v.a
	if a[0].kind != jvInt || a[0].i != version {
		return nil, errFormat
	}
	for _, k := range []int{1, 2, 3, 4, 5, 8} {
		if a[k].kind != jvString {
			return nil, errFormat
		}
	}
	if a[6].kind != jvInt || a[7].kind != jvInt {
		return nil, errFormat
	}
	body, err := checkFields(version, a[1].s, a[2].s, a[3].s, a[4].s, a[5].s, a[6].i, a[7].i, a[8].s)
	if err != nil {
		return nil, err
	}
	return &Proof{Subject: a[1].s, Role: a[2].s, Purpose: a[3].s, Audience: a[4].s, ID: a[5].s,
		IssuedAt: a[6].i, ExpiresAt: a[7].i, Body: body}, nil
}

// readHeader checks that the header segment is exactly the canonical header with a valid kid.
func readHeader(h, prefix string) (string, error) {
	raw, err := canonicalB64(h, 1, 256)
	if err != nil {
		return "", err
	}
	s := string(raw)
	if !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, `"}`) || len(s) < len(prefix)+2 {
		return "", errFormat
	}
	kid := s[len(prefix) : len(s)-2]
	if _, err := canonicalB64(kid, 32, 32); err != nil {
		return "", err
	}
	return kid, nil
}

func readPacket(token string) (*Proof, error) {
	if utf16Len(token) > maxPacket {
		return nil, errFormat
	}
	chunks := strings.Split(token, ".")
	if len(chunks) != 3 {
		return nil, errFormat
	}
	kid, err := readHeader(chunks[0], headerV1)
	if err != nil {
		return nil, err
	}
	p, err := readPayload(chunks[1], 1)
	if err != nil {
		return nil, err
	}
	sig, err := canonicalB64(chunks[2], 64, 64)
	if err != nil {
		return nil, err
	}
	p.Kid, p.signature, p.signed = kid, sig, []byte(chunks[0]+"."+chunks[1])
	return p, nil
}

// Expected is what the verifier expects from a proof.
type Expected struct {
	Subject  string `json:"subject"`
	Role     string `json:"role"`
	Purpose  string `json:"purpose"`
	Audience string `json:"audience"`
}

func validateExpected(e Expected) error {
	if err := identifier(e.Subject, "expected subject"); err != nil {
		return err
	}
	if err := roleName(e.Role); err != nil {
		return err
	}
	if err := identifier(e.Purpose, "expected purpose"); err != nil {
		return err
	}
	return identifier(e.Audience, "expected audience")
}

// Verdict is the outcome of a verification: Status is accepted, refused or not_established.
type Verdict struct {
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	Subject   string `json:"subject,omitempty"`
	Role      string `json:"role,omitempty"`
	Purpose   string `json:"purpose,omitempty"`
	Audience  string `json:"audience,omitempty"`
	ID        string `json:"id,omitempty"`
	Body      []byte `json:"body,omitempty"`
	Sequence  int64  `json:"sequence,omitempty"`
	ExpiresAt int64  `json:"expiresAt,omitempty"`
}

func verdict(status, reason string) Verdict { return Verdict{Status: status, Reason: reason} }

type pinRecord struct {
	id     string
	role   string
	raw    []byte
	active bool
	strong bool // false only for a weak key inherited from an older state export
}

// inspect mirrors proof.mjs inspect, check for check.
func inspect(pin func(string) *pinRecord, token string, e Expected, now int64) (Verdict, *Proof) {
	p, err := readPacket(token)
	if err != nil {
		return verdict("refused", "malformed"), nil
	}
	k := pin(p.Kid)
	if k == nil {
		return verdict("not_established", "unknown_signer"), nil
	}
	if !k.active {
		return verdict("refused", "inactive_signer"), nil
	}
	// A weak key inherited from an older state can never verify anything (reference: inspect).
	if !k.strong {
		return verdict("refused", "invalid_signature"), nil
	}
	if !ed25519.Verify(ed25519.PublicKey(k.raw), p.signed, p.signature) {
		return verdict("refused", "invalid_signature"), nil
	}
	if k.id != p.Subject || k.role != p.Role || p.Subject != e.Subject || p.Role != e.Role {
		return verdict("refused", "unexpected_identity"), nil
	}
	if p.Purpose != e.Purpose || p.Audience != e.Audience {
		return verdict("refused", "wrong_context"), nil
	}
	if now >= p.ExpiresAt || p.IssuedAt > now+clockSlack {
		return verdict("refused", "outside_validity_window"), nil
	}
	return verdict("accepted", "verified"), p
}
