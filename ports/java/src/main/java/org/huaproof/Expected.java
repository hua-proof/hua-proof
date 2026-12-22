package org.huaproof;

/** What the verifier expects from a proof: signer identity and role, purpose and audience. */
public final class Expected {
    public final String subject, role, purpose, audience;

    public Expected(String subject, String role, String purpose, String audience) {
        this.subject = subject;
        this.role = role;
        this.purpose = purpose;
        this.audience = audience;
    }

    /** validateExpected of the reference: integrator misuse throws IllegalArgumentException. */
    void validate() {
        Codec.identifier(subject, "expected subject");
        Codec.role(role);
        Codec.identifier(purpose, "expected purpose");
        Codec.identifier(audience, "expected audience");
    }

    /** Validates a caller-supplied value; null or invalid values are integrator misuse. */
    static Expected require(Expected e) {
        if (e == null) throw new IllegalArgumentException("expected values required");
        e.validate();
        return e;
    }

    Expected withAudience(String a) { return new Expected(subject, role, purpose, a); }

    @Override public String toString() {
        return "Expected{" + subject + "," + role + "," + purpose + "," + audience + "}";
    }
}
