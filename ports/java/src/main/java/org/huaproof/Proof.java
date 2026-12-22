package org.huaproof;

/** Fields of a strictly read proof (profile 1 or 2). Immutable; {@link #body()} returns a copy. */
public final class Proof {
    public final int profile;
    public final String subject, role, purpose, audience, id, kid;
    public final long issuedAt, expiresAt;
    private final byte[] body;
    final byte[] signature;
    final byte[] signed;

    Proof(int profile, String subject, String role, String purpose, String audience, String id, long issuedAt,
          long expiresAt, byte[] body, String kid, byte[] signature, byte[] signed) {
        this.profile = profile;
        this.subject = subject;
        this.role = role;
        this.purpose = purpose;
        this.audience = audience;
        this.id = id;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.body = body;
        this.kid = kid;
        this.signature = signature;
        this.signed = signed;
    }

    public byte[] body() { return body.clone(); }

    /** The same proof reported with another audience (managed packets report the plain audience). */
    Proof reportedAs(String plainAudience) {
        return new Proof(profile, subject, role, purpose, plainAudience, id, issuedAt, expiresAt, body, kid, signature, signed);
    }
}
