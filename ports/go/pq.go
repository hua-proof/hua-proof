package huaproof

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	headerV2   = `{"alg":"ML-DSA-65","typ":"hua-proof-v2","kid":"`
	pqSigSize  = 3309
	pqKeyDER   = 1974
	pqMaxWire  = 125_000
	pqRawKey   = mldsa65.PublicKeySize // 1952
	pqSeedSize = mldsa65.SeedSize      // 32
)

// spkiPrefix is the fixed DER prefix of an ML-DSA-65 SubjectPublicKeyInfo (OID 2.16.840.1.101.3.4.3.18).
var spkiPrefix = []byte{0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
	0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00}

// PQIdentity is an ML-DSA-65 signing identity (profile 2).
type PQIdentity struct {
	ID   string
	Role string
	pub  *mldsa65.PublicKey
	priv *mldsa65.PrivateKey
}

// NewPQIdentity generates a fresh ML-DSA-65 identity.
func NewPQIdentity(id, role string) (*PQIdentity, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PQIdentity{ID: id, Role: role, pub: pub, priv: priv}, nil
}

// NewPQIdentityFromSeed rebuilds an ML-DSA-65 identity from its 32-byte FIPS 204 seed.
func NewPQIdentityFromSeed(id, role string, seed []byte) (*PQIdentity, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	if len(seed) != pqSeedSize {
		return nil, errors.New("huaproof: ML-DSA-65 seed must be 32 bytes")
	}
	var s [pqSeedSize]byte
	copy(s[:], seed)
	pub, priv := mldsa65.NewKeyFromSeed(&s)
	return &PQIdentity{ID: id, Role: role, pub: pub, priv: priv}, nil
}

// Seed returns a copy of the secret seed so that the host can store it privately. Never log it.
func (i *PQIdentity) Seed() []byte { return append([]byte(nil), i.priv.Seed()...) }

// SPKI returns the 1 974-byte DER SubjectPublicKeyInfo.
func (i *PQIdentity) SPKI() []byte {
	return append(append([]byte(nil), spkiPrefix...), i.pub.Bytes()...)
}

// PublicKey returns the SPKI in base64url, as exportMigrationPublicKey does.
func (i *PQIdentity) PublicKey() string { return b64(i.SPKI()) }

// Kid returns SHA-256 of the SPKI DER, base64url without padding.
func (i *PQIdentity) Kid() string { return digest(i.SPKI()) }

// PQPin is a pinned ML-DSA-65 key.
type PQPin struct {
	ID   string
	Role string
	Kid  string
	key  *mldsa65.PublicKey
}

// NewPQPin imports a base64url SPKI (importMigrationPublicKey) and pins it to an identity.
func NewPQPin(id, role, spki string) (*PQPin, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	der, err := canonicalB64(spki, pqKeyDER, pqKeyDER)
	if err != nil {
		return nil, errors.New("huaproof: invalid ML-DSA-65 public key")
	}
	if !bytes.Equal(der[:len(spkiPrefix)], spkiPrefix) {
		return nil, errors.New("huaproof: not an ML-DSA-65 SubjectPublicKeyInfo")
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(der[len(spkiPrefix):]); err != nil {
		return nil, err
	}
	if !bytes.Equal(pk.Bytes(), der[len(spkiPrefix):]) {
		return nil, errors.New("huaproof: noncanonical public key")
	}
	return &PQPin{ID: id, Role: role, Kid: digest(der), key: &pk}, nil
}

// SignPQ signs a hua-proof-v2 packet (pure ML-DSA-65, empty context, hedged signing).
// As in the reference, the nonce is always fresh.
func SignPQ(identity *PQIdentity, o SignOptions) (string, error) {
	if identity == nil || identity.priv == nil || identity.pub == nil {
		return "", errors.New("huaproof: ML-DSA-65 identity required")
	}
	if !identity.priv.Public().(*mldsa65.PublicKey).Equal(identity.pub) {
		return "", errors.New("huaproof: mismatched ML-DSA keypair")
	}
	signed, err := prepareSign(2, headerV2+identity.Kid()+`"}`, identity.ID, identity.Role, o, false)
	if err != nil {
		return "", err
	}
	sig := make([]byte, pqSigSize)
	if err := mldsa65.SignTo(identity.priv, []byte(signed), nil, true, sig); err != nil {
		return "", err
	}
	return signed + "." + b64(sig), nil
}

func readPQ(token string) (*Proof, error) {
	if utf16Len(token) > pqMaxWire {
		return nil, errFormat
	}
	s := strings.Split(token, ".")
	if len(s) != 3 {
		return nil, errFormat
	}
	kid, err := readHeader(s[0], headerV2)
	if err != nil {
		return nil, err
	}
	p, err := readPayload(s[1], 2)
	if err != nil {
		return nil, err
	}
	sig, err := canonicalB64(s[2], pqSigSize, pqSigSize)
	if err != nil {
		return nil, err
	}
	p.Kid, p.signature, p.signed = kid, sig, []byte(s[0]+"."+s[1])
	return p, nil
}

// VerifyPQ is the stateless profile 2 verification of the reference (verifyPQ): it neither consumes
// a receipt nor moves a clock. Integrator misuse (invalid expected values or time) is an error.
func VerifyPQ(token string, pins []*PQPin, e Expected, now int64) (Verdict, error) {
	if err := validateExpected(e); err != nil {
		return Verdict{}, err
	}
	if err := millis(now, "time"); err != nil {
		return Verdict{}, err
	}
	p, err := readPQ(token)
	if err != nil {
		return verdict("refused", "unsupported_profile_or_malformed"), nil
	}
	var pin *PQPin
	for _, c := range pins {
		if c != nil && c.Kid == p.Kid {
			pin = c
			break
		}
	}
	if pin == nil {
		return verdict("not_established", "unknown_signer"), nil
	}
	if !mldsa65.Verify(pin.key, p.signed, nil, p.signature) {
		return verdict("refused", "invalid_signature"), nil
	}
	if p.Subject != pin.ID || p.Subject != e.Subject || p.Role != pin.Role || p.Role != e.Role {
		return verdict("refused", "unexpected_identity"), nil
	}
	if p.Audience != e.Audience || p.Purpose != e.Purpose {
		return verdict("refused", "wrong_context"), nil
	}
	if p.IssuedAt > now+clockSlack || p.ExpiresAt <= now {
		return verdict("refused", "outside_validity_window"), nil
	}
	v := verdict("accepted", "verified")
	v.Subject, v.Role, v.Purpose, v.Audience, v.ID, v.Body = p.Subject, p.Role, p.Purpose, p.Audience, p.ID, p.Body
	return v, nil
}
