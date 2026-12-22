package org.huaproof;

/**
 * Result of a verification: {@code accepted}, {@code refused} (proven wrong) or {@code not_established}
 * (unknown). The reason is the exact reference string.
 */
public final class Verdict {
    public static final String ACCEPTED = "accepted", REFUSED = "refused", NOT_ESTABLISHED = "not_established";

    public final String status;
    public final String reason;
    /** Present only when accepted (and for internal quorum results). */
    public final Proof proof;
    /** Present for trust_updated / trust_already_current. */
    public final Long sequence;
    /** Present for trust_updated. */
    public final Long expiresAt;
    final byte[] quorumBody;

    Verdict(String status, String reason, Proof proof, Long sequence, Long expiresAt, byte[] quorumBody) {
        this.status = status;
        this.reason = reason;
        this.proof = proof;
        this.sequence = sequence;
        this.expiresAt = expiresAt;
        this.quorumBody = quorumBody;
    }

    static Verdict of(String status, String reason) { return new Verdict(status, reason, null, null, null, null); }
    static Verdict refused(String reason) { return of(REFUSED, reason); }
    static Verdict notEstablished(String reason) { return of(NOT_ESTABLISHED, reason); }
    static Verdict accepted(String reason, Proof p) { return new Verdict(ACCEPTED, reason, p, null, null, null); }

    public boolean isAccepted() { return ACCEPTED.equals(status); }

    @Override public String toString() { return status + "/" + reason; }
}
