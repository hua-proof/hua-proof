**English** · [Français](FORMAT.fr.md)

# Local identity proof v1 — private interoperability profile

This document makes it possible to write an independent implementation. The profile is versioned, not yet a stable public protocol; its identification strings are neither trademarks nor registered identifiers. The envelope is a **compact JWS**, simple to produce in a browser as well as in Node. The old CBOR/COSE experiment is a separate, incompatible historical artifact.

Profile 2 (ML-DSA-65, post-quantum) and profile 3 (ML-DSA-65 and Ed25519 together, RFC 10073 composite signature) keep the same structure; their differences are described in [AGILITY.md](AGILITY.md).

## Structure

- The serialised ASCII string is `h.p.s`: three non-empty base64url segments, without padding. No line break, space or suffix. 120,000 characters at most.
- `h` is the UTF-8 compact JSON of exactly `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"…"}`, fields in that order, without spaces. `kid` is the SHA-256, in unpadded base64url, of the 32 raw bytes of the Ed25519 public key.
- `p` contains the UTF-8 compact JSON of an array of exactly nine fields: `[1,subject,role,purpose,audience,nonce,issuedAt,expiresAt,body]`.
  - `subject`, `purpose` and `audience`: 1 to 128 ASCII characters, the first alphanumeric, then alphanumerics or `. _ : / @ -`.
  - `role`: `service`, `installation`, `device` or `agent`.
  - `nonce`: unpadded base64url of 24 random bytes.
  - Times: safe, positive JSON integers, in Unix milliseconds, in decimal, with no fraction or redundant notation.
  - `body`: unpadded base64url of 1 to 65,536 opaque bytes. The decoded payload segment is 88,500 bytes at most.
- `s` is the unpadded base64url of a 64-byte Ed25519 signature over the ASCII string `h.p`. No other algorithm, no implicit downgrade.
- **Canonical JSON**: the received bytes must be exactly the compact JavaScript serialisation (`JSON.stringify`) of the decoded value. The verifier first refuses any non-canonical encoding, then verifies the signature over the original encoded bytes, never over a reconstructed message.

## Admission of public keys

An Ed25519 public key is admitted (enrollment, authority, line of a trust state, recovery) only if it is the **canonical** encoding of a curve point **of prime order**: coordinate `y < 2^255 − 19`, no sign bit with `x = 0`, point on the curve, point different from the identity and `[L]·A = identity`. Points of small or mixed order are refused: with a key of small order, a signature can be forged without the private key.

## Semantics

- Maximum lifetime of a proof: 24 hours. It is accepted before its expiry (`now < expiresAt`), with at most 30 seconds of clock lead (`issuedAt ≤ now + 30 000`), **only once** per (subject, recipient, nonce) in a shared store. The artifact manifest (purpose `release-artifact-v1`) is the one exception: it is not consumed.
- Order of checks and reasons: strict parsing (`refused`/`malformed`), unknown key (`not_established`/`unknown_signer`), inactive signer (`refused`/`inactive_signer`), wrong signature (`refused`/`invalid_signature`), identity or role different from the pinned key or from what is expected (`refused`/`unexpected_identity`), purpose or recipient (`refused`/`wrong_context`), time window (`refused`/`outside_validity_window`), then consumption (`accepted`/`verified`, or `refused`/`already_received` on the second pass).
- The role is pinned independently; only the host configuration sets the expected context. For ordinary messages, no prior challenge is needed; session confirmation adds single-use WebAuthn tickets. Only a valid proof consumes a receipt, in the same transaction as the decision. Signing a notice does not authorise its content and does not encrypt the channel.
- **Enrollment**: purposes `identity-enrollment-v1` and `identity-possession-v1`. The approved service signs the JSON array `[id,role,public key in base64url]`; the proof of possession signs the base64url SHA-256 fingerprint of the exact first token. Both use the same expected recipient. Enrollment and the consumption of both proofs are atomic. A service anchor is never created through this path.
- **Device proof for presence**: purpose `identity-local-verification-v1`. The opaque body is a UTF-8 array of type, ticket identifier, WebAuthn challenge, account, device, expected device key fingerprint and action fingerprint (`null` at enrollment). The server pins the RP ID and the HTTPS origin, verifies the credential and the freshness of the challenge, the installation proof, and updates the counter in the transaction that consumes the ticket. The confirmation covers the explicit action bytes, not the conversation or a sensor stream.

## Verifying independently

```bash
node tools/make-vectors.mjs
python tools/verify-vectors.py
node tools/make-conformance-vectors.mjs
```

- `verify-vectors.py` (Python and `cryptography`, version noted in verification-results.md) verifies the original examples offline; it is not the JavaScript verifier.
- `vectors/conformance-v1.json` is the contract between languages: 91 cases, each verdict produced by the reference implementation (byte-identical Ed25519 signatures, verifications, managed audiences, distributed trust, ML-DSA-65, profile 3 with its two signatures, weak keys). The implementations in `../ports` all replay it.

The keys in the examples are public test material.

References: [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), [W3C WebAuthn](https://www.w3.org/TR/webauthn-3/), [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html).
