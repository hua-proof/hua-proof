package org.huaproof;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * hua-proof-v2 (ML-DSA-65, pure mode, empty context): public key import, strict reading and the
 * stateless verification of pq.mjs ({@code verifyPQ}), with the same checks, order and reasons.
 */
public final class MlDsa65 {
    private MlDsa65() {}

    static final String TYPE = "hua-proof-v2", ALG = "ML-DSA-65";
    public static final int SIGNATURE_BYTES = 3309, SPKI_BYTES = 1974, RAW_KEY_BYTES = 1952;
    static final int MAX_WIRE = 125_000;
    /** DER SPKI header for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18) followed by a 1952-byte BIT STRING. */
    static final byte[] SPKI_PREFIX = {
        0x30, (byte) 0x82, 0x07, (byte) 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x03, 0x12, 0x03, (byte) 0x82, 0x07, (byte) 0xa1, 0x00};

    /** A pinned ML-DSA-65 key: identity, role and the 1974-byte SPKI DER. */
    public static final class Pin {
        public final String id, role;
        final byte[] spki;
        final MLDSAPublicKeyParameters key;
        public final String kid;

        public Pin(String id, String role, byte[] spki) {
            this.id = Codec.identifier(id, "identifier");
            this.role = Codec.role(role);
            this.key = publicKeyFromSpki(spki);
            this.spki = spki.clone();
            this.kid = Codec.digest(this.spki);
        }
        public Pin(String id, String role, String spkiB64) { this(id, role, importPublicKey(spkiB64)); }
        public byte[] spki() { return spki.clone(); }
    }

    /** Lookup of a pin by fingerprint (kid); returns null when unknown. */
    public interface PinLookup { Pin find(String kid); }

    /** importMigrationPublicKey: canonical base64url of exactly 1974 bytes that re-exports identically. */
    public static byte[] importPublicKey(String encoded) {
        byte[] der = Codec.canonicalOrThrow(encoded, SPKI_BYTES, SPKI_BYTES, "ML-DSA-65 public key");
        publicKeyFromSpki(der);
        return der;
    }

    static MLDSAPublicKeyParameters publicKeyFromSpki(byte[] der) {
        if (der == null || der.length != SPKI_BYTES || !Arrays.equals(Arrays.copyOf(der, SPKI_PREFIX.length), SPKI_PREFIX))
            throw new IllegalArgumentException("ML-DSA-65 public key required");
        byte[] raw = Arrays.copyOfRange(der, SPKI_PREFIX.length, der.length);
        MLDSAPublicKeyParameters key;
        try { key = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, raw); }
        catch (RuntimeException e) { throw new IllegalArgumentException("ML-DSA-65 public key required"); }
        if (!Arrays.equals(spkiOf(key), der)) throw new IllegalArgumentException("noncanonical public key");
        return key;
    }

    static byte[] spkiOf(MLDSAPublicKeyParameters key) {
        byte[] raw = key.getEncoded();
        if (raw.length != RAW_KEY_BYTES) throw new IllegalStateException("unexpected public key serialization");
        byte[] der = Arrays.copyOf(SPKI_PREFIX, SPKI_BYTES);
        System.arraycopy(raw, 0, der, SPKI_PREFIX.length, RAW_KEY_BYTES);
        return der;
    }

    static String header(String kid) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", ALG);
        h.put("typ", TYPE);
        h.put("kid", kid);
        return Codec.b64(Json.stringifyUtf8(h));
    }

    static Proof read(String token) throws Codec.Bad {
        if (token == null || token.length() > MAX_WIRE) throw new Codec.Bad("invalid token size");
        List<String> s = Codec.splitDots(token);
        if (s.size() != 3) throw new Codec.Bad("invalid compact signature");
        String h = s.get(0), p = s.get(1), sig = s.get(2);
        Object meta = ProofV1.parse(Codec.canonicalOrBad(h, 1, 256));
        if (!(meta instanceof Map)) throw new Codec.Bad("invalid header");
        Object kid = ((Map<?, ?>) meta).get("kid");
        Codec.canonicalOrBad(kid, 32, 32);
        if (!h.equals(header((String) kid))) throw new Codec.Bad("unsupported algorithm or profile");
        Object payload = ProofV1.parse(Codec.canonicalOrBad(p, 1, 88_500));
        if (!p.equals(Codec.b64(Json.stringifyUtf8(payload)))) throw new Codec.Bad("noncanonical payload");
        ProofV1.Fields f = ProofV1.Fields.of(payload, 2);
        byte[] signature = Codec.canonicalOrBad(sig, SIGNATURE_BYTES, SIGNATURE_BYTES);
        return new Proof(2, f.subject, f.role, f.purpose, f.audience, f.id, f.issuedAt, f.expiresAt, f.body,
            (String) kid, signature, Codec.ascii(h + "." + p));
    }

    static boolean verifySignature(MLDSAPublicKeyParameters key, byte[] signed, byte[] signature) {
        try {
            MLDSASigner v = new MLDSASigner();
            v.init(false, key); // pure ML-DSA, empty context
            v.update(signed, 0, signed.length);
            return v.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * verifyPQ of the reference (stateless: no replay receipt, no clock). Integrator misuse (invalid expected
     * values or time) throws IllegalArgumentException; a hostile token never throws.
     */
    public static Verdict verify(String token, PinLookup pins, Expected expected, long now) {
        if (pins == null) throw new IllegalArgumentException("pin lookup required");
        Expected.require(expected);
        Codec.millis(now, "time");
        return inspect(pins, token, expected, now);
    }

    static Verdict inspect(PinLookup pins, String token, Expected expected, long now) {
        Proof p;
        try { p = read(token); } catch (Codec.Bad | RuntimeException e) { return Verdict.refused("unsupported_profile_or_malformed"); }
        Pin pin = pins.find(p.kid);
        if (pin == null) return Verdict.notEstablished("unknown_signer");
        if (!verifySignature(pin.key, p.signed, p.signature)) return Verdict.refused("invalid_signature");
        if (!p.subject.equals(pin.id) || !p.subject.equals(expected.subject) || !p.role.equals(pin.role) || !p.role.equals(expected.role))
            return Verdict.refused("unexpected_identity");
        if (!p.audience.equals(expected.audience) || !p.purpose.equals(expected.purpose)) return Verdict.refused("wrong_context");
        if (p.issuedAt > now + Codec.SKEW_MS || p.expiresAt <= now) return Verdict.refused("outside_validity_window");
        return Verdict.accepted("verified", p);
    }
}
