package huaproof

import (
	"bytes"
	"errors"

	"filippo.io/edwards25519"
)

// Strict Ed25519 public key admission, as library/src/ed25519-key.mjs: canonical encoding (y < p,
// no x = 0 with the sign bit), a point of the curve, and of prime order ([L]A = identity, A is not
// the identity), which also excludes mixed-order points. A small-order key, such as the identity
// point, would let anyone forge a signature on any message.

// lMinusOne is L - 1 in little-endian, L = 2^252 + 27742317777372353535851937790883648493.
var lMinusOne = [32]byte{0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
	0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}

var errWeakKey = errors.New("huaproof: weak Ed25519 public key (not of prime order)")

func checkStrongEd25519(raw []byte) error {
	if len(raw) != 32 {
		return errors.New("huaproof: invalid Ed25519 key length")
	}
	a, err := new(edwards25519.Point).SetBytes(raw)
	if err != nil || !bytes.Equal(a.Bytes(), raw) { // SetBytes accepts noncanonical encodings
		return errors.New("huaproof: invalid Ed25519 public key encoding")
	}
	if a.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return errWeakKey
	}
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(lMinusOne[:])
	if err != nil {
		panic("huaproof: internal error: L-1 is not canonical")
	}
	// [L]A = identity  <=>  [L-1]A = -A
	if new(edwards25519.Point).ScalarMult(s, a).Equal(new(edwards25519.Point).Negate(a)) != 1 {
		return errWeakKey
	}
	return nil
}

func isStrongEd25519(raw []byte) bool { return checkStrongEd25519(raw) == nil }
