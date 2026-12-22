namespace HuaProof;

/// <summary>The three verdict statuses. They never merge: refused is proven false, not_established is unknown.</summary>
public static class Status
{
    public const string Accepted = "accepted";
    public const string Refused = "refused";
    public const string NotEstablished = "not_established";
}

/// <summary>A verified proof (fields of the signed payload).</summary>
public sealed record Proof(
    string Subject,
    string Role,
    string Purpose,
    string Audience,
    string Id,
    long IssuedAt,
    long ExpiresAt,
    byte[] Body,
    string Kid);

/// <summary>
/// Outcome of a verification or of a trust update. Status is "accepted", "refused" or
/// "not_established"; Reason is the exact reference reason string. Proof is set on accepted packets;
/// Sequence/ExpiresAt are set on trust updates, like the reference result objects.
/// </summary>
public sealed record Verdict(string Status, string Reason, Proof? Proof = null, long? Sequence = null, long? ExpiresAt = null)
{
    public bool IsAccepted => Status == HuaProof.Status.Accepted;
    internal static Verdict Refused(string reason) => new(HuaProof.Status.Refused, reason);
    internal static Verdict NotEstablished(string reason) => new(HuaProof.Status.NotEstablished, reason);
    internal static Verdict Accepted(string reason, Proof? proof = null) => new(HuaProof.Status.Accepted, reason, proof);
}

/// <summary>What the verifier expects: subject, role, purpose and audience. Validated on use (misuse throws).</summary>
public sealed record Expected(string Subject, string Role, string Purpose, string Audience)
{
    internal void Validate()
    {
        Rules.Identifier(Subject, "expected subject");
        Rules.Role(Role);
        Rules.Identifier(Purpose, "expected purpose");
        Rules.Identifier(Audience, "expected audience");
    }
}

/// <summary>Parameters for signing a packet. Now defaults to the current time, TtlMs to 300 000 ms, Id to 24 random bytes.</summary>
public sealed record SignOptions(string Purpose, string Audience, byte[] Body)
{
    public long? Now { get; init; }
    public long TtlMs { get; init; } = 300_000;
    /// <summary>Nonce: base64url of exactly 24 bytes. Random when null.</summary>
    public string? Id { get; init; }
}
