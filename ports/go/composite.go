package huaproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Profile 3 (hua-proof-v3): one proof, two signatures over the same bytes, ML-DSA-65 (post-quantum) and Ed25519
// (classical), combined exactly as RFC 10073 defines id-MLDSA65-Ed25519-SHA512. A proof is valid only if both
// signatures verify. Nothing cryptographic is rewritten here: circl signs ML-DSA-65, the standard library Ed25519.
const (
	headerV3         = `{"alg":"MLDSA65-Ed25519-SHA512","typ":"hua-proof-v3","kid":"`
	compositeKeySize = pqRawKey + ed25519.PublicKeySize  // 1 984
	compositeSigSize = pqSigSize + ed25519.SignatureSize // 3 373
	compositeKeyFile = pqSeedSize + ed25519.SeedSize     // 64: the RFC 10073 private key (ML-DSA seed, then Ed25519 seed)
)

var (
	compositePrefix = []byte("CompositeAlgorithmSignatures2025")
	compositeLabel  = []byte("COMPSIG-MLDSA65-Ed25519-SHA512")
	// compositeContext is the application context of RFC 10073 for this profile: a signature made by the same
	// composite key for another use is never valid inside a proof.
	compositeContext = []byte("hua-proof-v3")
)

// compositeRepresentative is M' of RFC 10073, section 3.2: Prefix || Label || len(ctx) || ctx || SHA-512(M).
func compositeRepresentative(message, ctx []byte) []byte {
	h := sha512.Sum512(message)
	m := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(ctx)+len(h))
	m = append(append(append(m, compositePrefix...), compositeLabel...), byte(len(ctx)))
	return append(append(m, ctx...), h[:]...)
}

// compositeVerify checks both halves, always, and only says whether both are valid (RFC 10073, section 3.3).
func compositeVerify(ml *mldsa65.PublicKey, ed ed25519.PublicKey, message, signature, ctx []byte) bool {
	if ml == nil || len(ed) != ed25519.PublicKeySize || len(signature) != compositeSigSize || len(ctx) > 255 {
		return false
	}
	m := compositeRepresentative(message, ctx)
	post := mldsa65.Verify(ml, m, compositeLabel, signature[:pqSigSize])
	classical := ed25519.Verify(ed, m, signature[pqSigSize:])
	return post && classical
}

// CompositeIdentity is a profile-3 signing identity: one ML-DSA-65 key and one Ed25519 key.
type CompositeIdentity struct {
	ID     string
	Role   string
	mlPub  *mldsa65.PublicKey
	mlPriv *mldsa65.PrivateKey
	edPriv ed25519.PrivateKey
}

// NewCompositeIdentity generates a fresh profile-3 identity.
func NewCompositeIdentity(id, role string) (*CompositeIdentity, error) {
	key := make([]byte, compositeKeyFile)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	defer clear(key)
	return NewCompositeIdentityFromKey(id, role, key)
}

// NewCompositeIdentityFromKey rebuilds a profile-3 identity from its 64-byte RFC 10073 private key: the 32-byte
// ML-DSA-65 seed, then the 32-byte Ed25519 seed.
func NewCompositeIdentityFromKey(id, role string, key []byte) (*CompositeIdentity, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	if len(key) != compositeKeyFile {
		return nil, errors.New("huaproof: composite private key must be 64 bytes")
	}
	var s [pqSeedSize]byte
	copy(s[:], key[:pqSeedSize])
	defer clear(s[:])
	pub, priv := mldsa65.NewKeyFromSeed(&s)
	ed := ed25519.NewKeyFromSeed(key[pqSeedSize:])
	if err := checkStrongEd25519(ed.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	return &CompositeIdentity{ID: id, Role: role, mlPub: pub, mlPriv: priv, edPriv: ed}, nil
}

// PrivateKey returns a copy of the 64-byte RFC 10073 private key, so that the host can store it privately. Never log it.
func (i *CompositeIdentity) PrivateKey() []byte {
	return append(append([]byte(nil), i.mlPriv.Seed()...), i.edPriv.Seed()...)
}

// PublicKeyBytes returns the 1 984-byte composite public key: the ML-DSA-65 key, then the Ed25519 key.
func (i *CompositeIdentity) PublicKeyBytes() []byte {
	return append(i.mlPub.Bytes(), i.edPriv.Public().(ed25519.PublicKey)...)
}

// PublicKey returns the composite public key in base64url, as exportHybridPublicKey does.
func (i *CompositeIdentity) PublicKey() string { return b64(i.PublicKeyBytes()) }

// Kid returns SHA-256 of the composite public key, base64url without padding.
func (i *CompositeIdentity) Kid() string { return digest(i.PublicKeyBytes()) }

// CompositePin is a pinned profile-3 key.
type CompositePin struct {
	ID   string
	Role string
	Kid  string
	ml   *mldsa65.PublicKey
	ed   ed25519.PublicKey
}

// NewCompositePin imports a base64url composite public key (importHybridPublicKey) and pins it to an identity.
// A wrong length, a non-canonical text or a weak Ed25519 half is refused.
func NewCompositePin(id, role, publicKey string) (*CompositePin, error) {
	if err := identifier(id, "identifier"); err != nil {
		return nil, err
	}
	if err := roleName(role); err != nil {
		return nil, err
	}
	raw, err := canonicalB64(publicKey, compositeKeySize, compositeKeySize)
	if err != nil {
		return nil, errors.New("huaproof: invalid composite public key")
	}
	if err := checkStrongEd25519(raw[pqRawKey:]); err != nil {
		return nil, err
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(raw[:pqRawKey]); err != nil {
		return nil, err
	}
	if !bytes.Equal(pk.Bytes(), raw[:pqRawKey]) {
		return nil, errors.New("huaproof: noncanonical public key")
	}
	ed := ed25519.PublicKey(append([]byte(nil), raw[pqRawKey:]...))
	return &CompositePin{ID: id, Role: role, Kid: digest(raw), ml: &pk, ed: ed}, nil
}

// SignComposite signs a hua-proof-v3 packet. The ML-DSA-65 half is hedged (randomized), so the nonce is always fresh.
func SignComposite(identity *CompositeIdentity, o SignOptions) (string, error) {
	if identity == nil || identity.mlPriv == nil || identity.mlPub == nil || len(identity.edPriv) != ed25519.PrivateKeySize {
		return "", errors.New("huaproof: composite identity required")
	}
	if !identity.mlPriv.Public().(*mldsa65.PublicKey).Equal(identity.mlPub) {
		return "", errors.New("huaproof: mismatched ML-DSA keypair")
	}
	signed, err := prepareSign(3, headerV3+identity.Kid()+`"}`, identity.ID, identity.Role, o, false)
	if err != nil {
		return "", err
	}
	m := compositeRepresentative([]byte(signed), compositeContext)
	sig := make([]byte, pqSigSize, compositeSigSize)
	if err := mldsa65.SignTo(identity.mlPriv, m, compositeLabel, true, sig); err != nil {
		return "", err
	}
	return signed + "." + b64(append(sig, ed25519.Sign(identity.edPriv, m)...)), nil
}

func readComposite(token string) (*Proof, error) {
	if utf16Len(token) > pqMaxWire {
		return nil, errFormat
	}
	s := strings.Split(token, ".")
	if len(s) != 3 {
		return nil, errFormat
	}
	kid, err := readHeader(s[0], headerV3)
	if err != nil {
		return nil, err
	}
	p, err := readPayload(s[1], 3)
	if err != nil {
		return nil, err
	}
	sig, err := canonicalB64(s[2], compositeSigSize, compositeSigSize)
	if err != nil {
		return nil, err
	}
	p.Kid, p.signature, p.signed = kid, sig, []byte(s[0]+"."+s[1])
	return p, nil
}

// VerifyComposite is the stateless profile-3 verification of the reference (verifyHybridPinned): it neither consumes
// a receipt nor moves a clock, so the host keeps the replay check. Any token that is not a profile-3 proof is
// malformed. Integrator misuse (invalid expected values or time) is an error.
func VerifyComposite(token string, pins []*CompositePin, e Expected, now int64) (Verdict, error) {
	if err := validateExpected(e); err != nil {
		return Verdict{}, err
	}
	if err := millis(now, "time"); err != nil {
		return Verdict{}, err
	}
	p, err := readComposite(token)
	if err != nil {
		return verdict("refused", "malformed"), nil
	}
	var pin *CompositePin
	for _, c := range pins {
		if c != nil && c.Kid == p.Kid {
			pin = c
			break
		}
	}
	if pin == nil {
		return verdict("not_established", "unknown_signer"), nil
	}
	if !compositeVerify(pin.ml, pin.ed, p.signed, p.signature, compositeContext) {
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
