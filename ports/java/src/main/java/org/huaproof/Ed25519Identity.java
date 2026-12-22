package org.huaproof;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/**
 * An Ed25519 identity (profile 1). Signing is deterministic: the same seed and the same inputs (including the
 * nonce {@code id}, {@code now} and {@code ttlMs}) give a byte-identical token, as in the reference.
 * The private seed never leaves this object except through {@link #exportSeed()}, which the host must store privately.
 */
public final class Ed25519Identity {
    public static final long DEFAULT_TTL_MS = 300_000L;

    public final String id, role;
    private final Ed25519PrivateKeyParameters privateKey;
    private final byte[] publicKey;
    private final String kid;

    private Ed25519Identity(String id, String role, Ed25519PrivateKeyParameters key) {
        this.id = Codec.identifier(id, "identifier");
        this.role = Codec.role(role);
        this.privateKey = key;
        this.publicKey = key.generatePublicKey().getEncoded();
        this.kid = Codec.digest(publicKey);
    }

    /** Builds the identity from a 32-byte RFC 8032 seed. */
    public static Ed25519Identity fromSeed(String id, String role, byte[] seed) {
        if (seed == null || seed.length != 32) throw new IllegalArgumentException("Ed25519 seed must be 32 bytes");
        return new Ed25519Identity(id, role, new Ed25519PrivateKeyParameters(seed, 0));
    }

    /** Generates a new identity from the platform's secure random source. */
    public static Ed25519Identity generate(String id, String role) {
        return new Ed25519Identity(id, role, new Ed25519PrivateKeyParameters(Codec.random()));
    }

    /** Raw 32-byte public key (copy). */
    public byte[] publicKey() { return publicKey.clone(); }
    /** Raw public key, base64url without padding. */
    public String publicKeyB64() { return Codec.b64(publicKey); }
    /** SHA-256 of the raw public key, base64url without padding. */
    public String kid() { return kid; }
    /** The 32-byte private seed. Secret: store it only in a private, protected location. */
    public byte[] exportSeed() { return privateKey.getEncoded(); }

    /** Signs with the reference defaults: now = current time, ttl = 300 000 ms, fresh random nonce. */
    public String sign(String purpose, String audience, byte[] body) {
        return sign(purpose, audience, body, System.currentTimeMillis(), DEFAULT_TTL_MS, null);
    }

    /**
     * signPacket of the reference. {@code nonceId} may be null (a random 24-byte nonce is drawn); otherwise it
     * must be canonical base64url of 24 bytes.
     */
    public String sign(String purpose, String audience, byte[] body, long now, long ttlMs, String nonceId) {
        String id24 = nonceId == null ? Codec.nonce() : nonceId;
        String[] hp = ProofV1.signingInput(1, id, role, purpose, audience, body, now, ttlMs, id24, ProofV1.header(kid));
        byte[] signed = Codec.ascii(hp[0] + "." + hp[1]);
        Ed25519Signer s = new Ed25519Signer();
        s.init(true, privateKey);
        s.update(signed, 0, signed.length);
        return hp[0] + "." + hp[1] + "." + Codec.b64(s.generateSignature());
    }

    /** signManagedPacket: audience becomes managedAudience(realm, audience). */
    public String signManaged(String realm, String audience, String purpose, byte[] body, long now, long ttlMs, String nonceId) {
        return sign(purpose, TrustRealm.managedAudience(realm, audience), body, now, ttlMs, nonceId);
    }

    @Override public String toString() { return "Ed25519Identity{" + id + "," + role + "," + kid + "}"; }
}
