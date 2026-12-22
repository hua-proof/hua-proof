package org.huaproof;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * An ML-DSA-65 identity (profile 2). Signatures are randomized (hedged), as in the reference, so two tokens for
 * the same input differ; both verify.
 */
public final class MlDsa65Identity {
    public final String id, role;
    private final MLDSAPrivateKeyParameters privateKey;
    private final byte[] spki;
    private final String kid;

    private MlDsa65Identity(String id, String role, MLDSAPrivateKeyParameters key, MLDSAPublicKeyParameters pub) {
        this.id = Codec.identifier(id, "identifier");
        this.role = Codec.role(role);
        this.privateKey = key;
        this.spki = MlDsa65.spkiOf(pub);
        this.kid = Codec.digest(spki);
    }

    /** Generates a fresh identity (createMigrationIdentity of the reference). */
    public static MlDsa65Identity generate(String id, String role) {
        Codec.identifier(id, "identifier");
        Codec.role(role);
        MLDSAKeyPairGenerator g = new MLDSAKeyPairGenerator();
        g.init(new MLDSAKeyGenerationParameters(Codec.random(), MLDSAParameters.ml_dsa_65));
        AsymmetricCipherKeyPair kp = g.generateKeyPair();
        return new MlDsa65Identity(id, role, (MLDSAPrivateKeyParameters) kp.getPrivate(), (MLDSAPublicKeyParameters) kp.getPublic());
    }

    /** Rebuilds an identity from its 32-byte FIPS 204 seed (see {@link #exportSeed()}). */
    public static MlDsa65Identity fromSeed(String id, String role, byte[] seed) {
        if (seed == null || seed.length != 32) throw new IllegalArgumentException("ML-DSA-65 seed must be 32 bytes");
        MLDSAPrivateKeyParameters key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed.clone());
        return new MlDsa65Identity(id, role, key, key.getPublicKeyParameters());
    }

    /** The 32-byte private seed. Secret: store it only in a private, protected location. */
    public byte[] exportSeed() {
        byte[] s = privateKey.getSeed();
        if (s == null) throw new IllegalStateException("seed unavailable");
        return s.clone();
    }

    /** SPKI DER, 1974 bytes (copy). */
    public byte[] publicKeySpki() { return spki.clone(); }
    public String publicKeyB64() { return Codec.b64(spki); }
    /** SHA-256 of the SPKI DER, base64url without padding. */
    public String kid() { return kid; }
    public MlDsa65.Pin pin() { return new MlDsa65.Pin(id, role, spki); }

    public String sign(String purpose, String audience, byte[] body) {
        return sign(purpose, audience, body, System.currentTimeMillis(), Ed25519Identity.DEFAULT_TTL_MS);
    }

    /** signPQ of the reference (the nonce is always fresh, as there). */
    public String sign(String purpose, String audience, byte[] body, long now, long ttlMs) {
        String[] hp = ProofV1.signingInput(2, id, role, purpose, audience, body, now, ttlMs, Codec.nonce(), MlDsa65.header(kid));
        byte[] signed = Codec.ascii(hp[0] + "." + hp[1]);
        MLDSASigner s = new MLDSASigner();
        s.init(true, new ParametersWithRandom(privateKey, Codec.random()));
        s.update(signed, 0, signed.length);
        byte[] sig;
        try { sig = s.generateSignature(); } catch (CryptoException e) { throw new IllegalStateException("ML-DSA signing failed", e); }
        if (sig.length != MlDsa65.SIGNATURE_BYTES) throw new IllegalStateException("unexpected ML-DSA signature size");
        return hp[0] + "." + hp[1] + "." + Codec.b64(sig);
    }

    @Override public String toString() { return "MlDsa65Identity{" + id + "," + role + "," + kid + "}"; }
}
