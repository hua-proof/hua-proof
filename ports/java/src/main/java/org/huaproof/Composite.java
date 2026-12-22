package org.huaproof;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * hua-proof-v3: one proof, two signatures over the same bytes (ML-DSA-65 post-quantum and Ed25519 classical),
 * combined exactly as RFC 10073 defines id-MLDSA65-Ed25519-SHA512, as hybrid.mjs of the reference. A proof is
 * valid only if both signatures verify. Nothing cryptographic is rewritten here: Bouncy Castle signs both halves;
 * this class only assembles the bytes. Verification is stateless, like {@code verifyHybridPinned}.
 */
public final class Composite {
    private Composite() {}

    static final String TYPE = "hua-proof-v3", ALG = "MLDSA65-Ed25519-SHA512";
    static final int ML_KEY = 1952, ML_SIG = 3309;
    /** The composite public key: the ML-DSA-65 key, then the Ed25519 key. */
    public static final int KEY_BYTES = ML_KEY + 32;
    /** The composite signature: the ML-DSA-65 signature, then the Ed25519 signature. */
    public static final int SIGNATURE_BYTES = ML_SIG + 64;
    /** The RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed. */
    public static final int PRIVATE_KEY_BYTES = 64;
    static final int MAX_WIRE = 125_000;
    private static final byte[] PREFIX = Codec.ascii("CompositeAlgorithmSignatures2025");
    private static final byte[] LABEL = Codec.ascii("COMPSIG-MLDSA65-Ed25519-SHA512");
    /** Application context of RFC 10073 for this profile: a signature made by the same key for another use never counts. */
    static final byte[] CONTEXT = Codec.ascii("hua-proof-v3");

    /** M' of RFC 10073, section 3.2: Prefix || Label || len(ctx) || ctx || SHA-512(M). */
    static byte[] representative(byte[] message, byte[] ctx) {
        if (ctx.length > 255) throw new IllegalArgumentException("context too long");
        byte[] digest;
        try { digest = MessageDigest.getInstance("SHA-512").digest(message); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException("SHA-512 unavailable", e); }
        byte[] m = new byte[PREFIX.length + LABEL.length + 1 + ctx.length + digest.length];
        int at = 0;
        System.arraycopy(PREFIX, 0, m, at, PREFIX.length); at += PREFIX.length;
        System.arraycopy(LABEL, 0, m, at, LABEL.length); at += LABEL.length;
        m[at++] = (byte) ctx.length;
        System.arraycopy(ctx, 0, m, at, ctx.length); at += ctx.length;
        System.arraycopy(digest, 0, m, at, digest.length);
        return m;
    }

    /** A composite public key, read strictly: canonical ML-DSA-65 key and strong Ed25519 key. */
    public static final class PublicKey {
        final MLDSAPublicKeyParameters mldsa;
        final byte[] ed25519, raw;
        public final String kid;

        PublicKey(byte[] raw) {
            if (raw == null || raw.length != KEY_BYTES) throw new IllegalArgumentException("composite public key required");
            this.ed25519 = Codec.strongEd25519(Arrays.copyOfRange(raw, ML_KEY, KEY_BYTES));
            byte[] ml = Arrays.copyOf(raw, ML_KEY);
            try { this.mldsa = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, ml); }
            catch (RuntimeException e) { throw new IllegalArgumentException("ML-DSA-65 public key required"); }
            if (!Arrays.equals(mldsa.getEncoded(), ml)) throw new IllegalArgumentException("noncanonical public key");
            this.raw = raw.clone();
            this.kid = Codec.digest(this.raw);
        }
        public byte[] bytes() { return raw.clone(); }
        public String b64() { return Codec.b64(raw); }
    }

    /** importHybridPublicKey: canonical base64url of exactly 1984 bytes. */
    public static PublicKey importPublicKey(String encoded) {
        return new PublicKey(Codec.canonicalOrThrow(encoded, KEY_BYTES, KEY_BYTES, "composite public key"));
    }
    public static PublicKey publicKeyFromBytes(byte[] raw) { return new PublicKey(raw); }

    /** RFC 10073, section 3.3: valid only if both signatures verify. Both are always checked. */
    static boolean verifySignature(PublicKey key, byte[] message, byte[] signature, byte[] ctx) {
        if (signature == null || signature.length != SIGNATURE_BYTES || ctx.length > 255) return false;
        byte[] m = representative(message, ctx);
        boolean post, classical;
        try {
            MLDSASigner v = new MLDSASigner();
            v.init(false, new ParametersWithContext(key.mldsa, LABEL));
            v.update(m, 0, m.length);
            post = v.verifySignature(Arrays.copyOf(signature, ML_SIG));
        } catch (RuntimeException e) { post = false; }
        classical = ProofV1.verifySignature(key.ed25519, m, Arrays.copyOfRange(signature, ML_SIG, SIGNATURE_BYTES));
        return post & classical;
    }

    /** A pinned profile-3 identity: identity, role and composite key. */
    public static final class Pin {
        public final String id, role;
        final PublicKey key;
        public final String kid;

        public Pin(String id, String role, PublicKey key) {
            this.id = Codec.identifier(id, "identifier");
            this.role = Codec.role(role);
            if (key == null) throw new IllegalArgumentException("composite public key required");
            this.key = key;
            this.kid = key.kid;
        }
        public Pin(String id, String role, String keyB64) { this(id, role, importPublicKey(keyB64)); }
    }

    /** Lookup of a pin by fingerprint (kid); returns null when unknown. */
    public interface PinLookup { Pin find(String kid); }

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
        ProofV1.Fields f = ProofV1.Fields.of(payload, 3);
        byte[] signature = Codec.canonicalOrBad(sig, SIGNATURE_BYTES, SIGNATURE_BYTES);
        return new Proof(3, f.subject, f.role, f.purpose, f.audience, f.id, f.issuedAt, f.expiresAt, f.body,
            (String) kid, signature, Codec.ascii(h + "." + p));
    }

    /**
     * verifyHybridPinned of the reference (stateless: no replay receipt). Any token that is not a profile-3 proof
     * is malformed. Integrator misuse (invalid expected values or time) throws; a hostile token never throws.
     */
    public static Verdict verify(String token, PinLookup pins, Expected expected, long now) {
        if (pins == null) throw new IllegalArgumentException("pin lookup required");
        Expected.require(expected);
        Codec.millis(now, "time");
        Proof p;
        try { p = read(token); } catch (Codec.Bad | RuntimeException e) { return Verdict.refused("malformed"); }
        Pin pin = pins.find(p.kid);
        if (pin == null) return Verdict.notEstablished("unknown_signer");
        if (!verifySignature(pin.key, p.signed, p.signature, CONTEXT)) return Verdict.refused("invalid_signature");
        if (!p.subject.equals(pin.id) || !p.subject.equals(expected.subject) || !p.role.equals(pin.role) || !p.role.equals(expected.role))
            return Verdict.refused("unexpected_identity");
        if (!p.audience.equals(expected.audience) || !p.purpose.equals(expected.purpose)) return Verdict.refused("wrong_context");
        if (p.issuedAt > now + Codec.SKEW_MS || p.expiresAt <= now) return Verdict.refused("outside_validity_window");
        return Verdict.accepted("verified", p);
    }

    /** A profile-3 identity: one ML-DSA-65 key and one Ed25519 key. The private keys never appear in toString. */
    public static final class Identity {
        public final String id, role;
        private final MLDSAPrivateKeyParameters mldsa;
        private final Ed25519PrivateKeyParameters ed25519;
        private final PublicKey publicKey;

        private Identity(String id, String role, byte[] key) {
            this.id = Codec.identifier(id, "identifier");
            this.role = Codec.role(role);
            if (key == null || key.length != PRIVATE_KEY_BYTES) throw new IllegalArgumentException("composite private key must be 64 bytes");
            this.mldsa = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, Arrays.copyOf(key, 32));
            this.ed25519 = new Ed25519PrivateKeyParameters(key, 32);
            byte[] raw = Arrays.copyOf(mldsa.getPublicKeyParameters().getEncoded(), KEY_BYTES);
            System.arraycopy(ed25519.generatePublicKey().getEncoded(), 0, raw, ML_KEY, 32);
            this.publicKey = new PublicKey(raw); // refuses a weak Ed25519 half
        }

        /** From the 64-byte RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed. */
        public static Identity fromPrivateKey(String id, String role, byte[] key) { return new Identity(id, role, key); }

        /** A fresh identity from the system random source. */
        public static Identity generate(String id, String role) {
            byte[] key = new byte[PRIVATE_KEY_BYTES];
            Codec.random().nextBytes(key);
            try { return new Identity(id, role, key); } finally { Arrays.fill(key, (byte) 0); }
        }

        /** The 64-byte RFC 10073 private key. Secret: store it only in a private, protected location. */
        public byte[] exportPrivateKey() {
            byte[] out = Arrays.copyOf(mldsa.getSeed(), PRIVATE_KEY_BYTES);
            System.arraycopy(ed25519.getEncoded(), 0, out, 32, 32);
            return out;
        }
        public PublicKey publicKey() { return publicKey; }
        public String kid() { return publicKey.kid; }
        public Pin pin() { return new Pin(id, role, publicKey); }

        /** signHybridPacket of the reference (the nonce is always fresh; the ML-DSA half is hedged). */
        public String sign(String purpose, String audience, byte[] body, long now, long ttlMs) {
            String[] hp = ProofV1.signingInput(3, id, role, purpose, audience, body, now, ttlMs, Codec.nonce(), header(kid()));
            byte[] signed = Codec.ascii(hp[0] + "." + hp[1]);
            byte[] m = representative(signed, CONTEXT);
            MLDSASigner s = new MLDSASigner();
            s.init(true, new ParametersWithContext(new ParametersWithRandom(mldsa, Codec.random()), LABEL));
            s.update(m, 0, m.length);
            byte[] ml;
            try { ml = s.generateSignature(); } catch (CryptoException e) { throw new IllegalStateException("ML-DSA signing failed", e); }
            Ed25519Signer e = new Ed25519Signer();
            e.init(true, ed25519);
            e.update(m, 0, m.length);
            byte[] sig = Arrays.copyOf(ml, SIGNATURE_BYTES);
            System.arraycopy(e.generateSignature(), 0, sig, ML_SIG, 64);
            if (ml.length != ML_SIG || !verifySignature(publicKey, signed, sig, CONTEXT))
                throw new IllegalStateException("composite signature does not verify");
            return hp[0] + "." + hp[1] + "." + Codec.b64(sig);
        }

        @Override public String toString() { return "CompositeIdentity{" + id + "," + role + "," + kid() + "}"; }
    }
}
