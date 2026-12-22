using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace HuaProof;

/// <summary>A packet after strict reading, before any trust decision.</summary>
internal sealed record ParsedPacket(
    string Subject, string Role, string Purpose, string Audience, string Id,
    long IssuedAt, long ExpiresAt, byte[] Body, string Kid, byte[] Signature, byte[] Signed)
{
    public Proof ToProof() => new(Subject, Role, Purpose, Audience, Id, IssuedAt, ExpiresAt, Body, Kid);
}

/// <summary>A pinned verification key, as returned by a pin lookup (store.mjs pin()).</summary>
internal sealed record PinRecord(string Id, string Role, byte[] Raw, bool Active);

internal static class Packet
{
    /// <summary>
    /// Reads a compact packet "header.payload.signature" with every rule of readPacket (profile 1) or
    /// readPQ (profile 2) or readHybridPacket (profile 3). Returns null whenever the reference would throw.
    /// </summary>
    public static ParsedPacket? TryRead(string? token, int version)
    {
        try { return Read(token, version); }
        catch (Exception) { return null; } // hostile input never escapes as an exception
    }

    private static ParsedPacket? Read(string? token, int version)
    {
        int maxWire = version == 1 ? Limits.MaxPacket : Limits.MaxPacketV2;
        int sigLen = version switch { 1 => 64, 2 => MlDsa65.SignatureSize, _ => Composite.SignatureSize };
        if (token is null || token.Length > maxWire) return null;
        var chunks = token.Split('.');
        if (chunks.Length != 3) return null;
        string h = chunks[0], p = chunks[1], s = chunks[2];

        var headerBytes = B64.TryCanonical(h, 1, 256);
        if (headerBytes is null) return null;
        if (JsJson.TryParseUtf8(headerBytes) is not JsObject meta) return null;
        if (!meta.Props.TryGetValue("kid", out var kidValue) || kidValue is not JsString kidString) return null;
        string kid = kidString.Value;
        if (B64.TryCanonical(kid, 32, 32) is null) return null;
        if (h != EncodedHeader(version, kid)) return null;

        var payloadBytes = B64.TryCanonical(p, 1, 88_500);
        if (payloadBytes is null) return null;
        if (JsJson.TryCanonicalUtf8(payloadBytes) is not JsArray payload) return null;
        var f = Fields(payload, version);
        if (f is null) return null;

        var signature = B64.TryCanonical(s, sigLen, sigLen);
        if (signature is null) return null;
        var signed = Encoding.ASCII.GetBytes(h + "." + p);
        var v = f.Value;
        return new ParsedPacket(v.Subject, v.Role, v.Purpose, v.Audience, v.Id, v.IssuedAt, v.ExpiresAt, v.Body, kid, signature, signed);
    }

    internal readonly record struct FieldValues(string Subject, string Role, string Purpose, string Audience, string Id, long IssuedAt, long ExpiresAt, byte[] Body);

    /// <summary>fields() of proof.mjs / pq.mjs.</summary>
    internal static FieldValues? Fields(JsArray a, int version)
    {
        if (a.Items.Count != 9) return null;
        if (a.Items[0] is not JsNumber v0 || v0.SafeInteger != version) return null;
        string? Str(int i) => a.Items[i] is JsString js ? js.Value : null;
        long? Int(int i) => a.Items[i] is JsNumber n ? n.SafeInteger : null;
        string? subject = Str(1), role = Str(2), purpose = Str(3), audience = Str(4), id = Str(5), body = Str(8);
        long? issuedAt = Int(6), expiresAt = Int(7);
        if (!Rules.IsIdentifier(subject) || !Rules.IsRole(role) || !Rules.IsIdentifier(purpose) || !Rules.IsIdentifier(audience)) return null;
        if (B64.TryCanonical(id, 24, 24) is null) return null;
        if (issuedAt is null || expiresAt is null) return null;
        if (expiresAt <= issuedAt || expiresAt - issuedAt > Limits.MaxTtl) return null;
        var bodyBytes = B64.TryCanonical(body, 1, Limits.MaxPayload);
        if (bodyBytes is null) return null;
        return new FieldValues(subject!, role!, purpose!, audience!, id!, issuedAt.Value, expiresAt.Value, bodyBytes);
    }

    internal static string HeaderJson(int version, string kid) => version == 1
        ? "{\"alg\":\"Ed25519\",\"typ\":\"hua-proof-v1\",\"kid\":" + JsJson.Quote(kid) + "}"
        : version == 2 ? "{\"alg\":\"ML-DSA-65\",\"typ\":\"hua-proof-v2\",\"kid\":" + JsJson.Quote(kid) + "}"
        : "{\"alg\":\"MLDSA65-Ed25519-SHA512\",\"typ\":\"hua-proof-v3\",\"kid\":" + JsJson.Quote(kid) + "}";

    internal static string EncodedHeader(int version, string kid) => B64.Encode(Encoding.UTF8.GetBytes(HeaderJson(version, kid)));

    /// <summary>Builds "header.payload" exactly like JSON.stringify would, validating like signInputs/prepare.</summary>
    internal static string Prepare(int version, string kid, string subject, string role, SignOptions o)
    {
        ArgumentNullException.ThrowIfNull(o);
        if (o.Body is null || o.Body.Length < 1 || o.Body.Length > Limits.MaxPayload) throw new ArgumentException("invalid body size", nameof(o));
        Rules.Identifier(subject, "identifier");
        Rules.Role(role);
        Rules.Identifier(o.Purpose, "purpose");
        Rules.Identifier(o.Audience, "audience");
        long now = o.Now ?? Rules.NowMillis();
        Rules.Millis(now);
        string id = o.Id ?? Rules.Nonce();
        if (B64.TryCanonical(id, 24, 24) is null) throw new ArgumentException("invalid nonce: base64url of 24 bytes required", nameof(o));
        long expires;
        try { expires = checked(now + o.TtlMs); } catch (OverflowException) { throw new ArgumentException("invalid validity interval", nameof(o)); }
        Rules.Millis(expires, "expiry");
        if (expires <= now || expires - now > Limits.MaxTtl) throw new ArgumentException("invalid validity interval", nameof(o));
        var sb = new StringBuilder();
        sb.Append('[').Append(version).Append(',')
          .Append(JsJson.Quote(subject)).Append(',').Append(JsJson.Quote(role)).Append(',')
          .Append(JsJson.Quote(o.Purpose)).Append(',').Append(JsJson.Quote(o.Audience)).Append(',')
          .Append(JsJson.Quote(id)).Append(',').Append(now).Append(',').Append(expires).Append(',')
          .Append(JsJson.Quote(B64.Encode(o.Body))).Append(']');
        return EncodedHeader(version, kid) + "." + B64.Encode(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    /// <summary>inspect() of proof.mjs: the exact check order, for one pin lookup function.</summary>
    internal static Verdict Inspect(Func<string, PinRecord?> pin, string? token, Expected expected, long now)
    {
        var p = TryRead(token, 1);
        if (p is null) return Verdict.Refused("malformed");
        var k = pin(p.Kid);
        if (k is null) return Verdict.NotEstablished("unknown_signer");
        if (!k.Active) return Verdict.Refused("inactive_signer");
        if (!Ed25519Identity.VerifyRaw(k.Raw, p.Signed, p.Signature)) return Verdict.Refused("invalid_signature");
        if (k.Id != p.Subject || k.Role != p.Role || p.Subject != expected.Subject || p.Role != expected.Role)
            return Verdict.Refused("unexpected_identity");
        if (p.Purpose != expected.Purpose || p.Audience != expected.Audience) return Verdict.Refused("wrong_context");
        if (now >= p.ExpiresAt || p.IssuedAt > now + Limits.FutureSkewMs) return Verdict.Refused("outside_validity_window");
        return Verdict.Accepted("verified", p.ToProof());
    }
}

/// <summary>
/// An Ed25519 identity (profile 1, hua-proof-v1). Signatures are deterministic: the same
/// seed and the same inputs (including Id, Now and TtlMs) give a byte-identical token.
/// </summary>
public sealed class Ed25519Identity
{
    private readonly Ed25519PrivateKeyParameters _key;

    public string Id { get; }
    public string Role { get; }
    /// <summary>Raw 32-byte public key (a copy).</summary>
    public byte[] PublicKey => (byte[])_publicKey.Clone();
    private readonly byte[] _publicKey;
    /// <summary>Key fingerprint: SHA-256 of the raw public key, base64url without padding.</summary>
    public string Kid { get; }

    private Ed25519Identity(string id, string role, Ed25519PrivateKeyParameters key)
    {
        Id = Rules.Identifier(id, "identifier");
        Role = Rules.Role(role);
        _key = key;
        _publicKey = key.GeneratePublicKey().GetEncoded();
        Kid = KeyFingerprint(_publicKey);
    }

    /// <summary>Creates the identity from a 32-byte private seed (RFC 8032).</summary>
    public static Ed25519Identity FromSeed(string id, string role, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != 32) throw new ArgumentException("Ed25519 seed must be 32 bytes", nameof(seed));
        return new Ed25519Identity(id, role, new Ed25519PrivateKeyParameters(seed.ToArray()));
    }

    /// <summary>Generates a fresh identity from the operating system's secure random source.</summary>
    public static Ed25519Identity Generate(string id, string role)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        try { return FromSeed(id, role, seed); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    /// <summary>Exports the 32-byte private seed. Store it only in private, protected storage; never log it.</summary>
    public byte[] ExportSeed() => _key.GetEncoded();

    /// <summary>SHA-256 of a raw 32-byte Ed25519 public key, base64url without padding.</summary>
    public static string KeyFingerprint(ReadOnlySpan<byte> rawPublicKey)
    {
        if (rawPublicKey.Length != 32) throw new ArgumentException("invalid Ed25519 key length", nameof(rawPublicKey));
        return B64.Sha256(rawPublicKey);
    }

    /// <summary>Signs a hua-proof-v1 packet.</summary>
    public string SignPacket(SignOptions options)
    {
        var hp = Packet.Prepare(1, Kid, Id, Role, options);
        var signer = new Ed25519Signer();
        signer.Init(true, _key);
        var bytes = Encoding.ASCII.GetBytes(hp);
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return hp + "." + B64.Encode(signer.GenerateSignature());
    }

    /// <summary>Signs a packet for a managed audience: audience becomes ManagedAudience.Of(realm, audience).</summary>
    public string SignManagedPacket(string realm, SignOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return SignPacket(options with { Audience = ManagedAudience.Of(realm, options.Audience) });
    }

    internal static bool VerifyRaw(byte[] raw, byte[] message, byte[] signature)
    {
        try
        {
            if (raw.Length != 32 || signature.Length != 64) return false;
            if (!IsStrongPublicKey(raw)) return false; // a weak key kept by an older state never verifies anything
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(raw));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception) { return false; } // an invalid key encoding can never verify
    }

    /// <summary>
    /// assertStrongEd25519 of library/src/ed25519-key.mjs: canonical encoding (y &lt; p, no x = 0 with the sign
    /// bit), a point of the curve, of prime order and not the identity. Bouncy Castle's full validation.
    /// </summary>
    internal static bool IsStrongPublicKey(byte[]? raw)
    {
        if (raw is null || raw.Length != 32) return false;
        try { return Ed25519.ValidatePublicKeyFull(raw, 0); } catch (Exception) { return false; }
    }

    /// <summary>Integrator-side key check: exactly 32 bytes and a strong key (else ArgumentException).</summary>
    internal static byte[] RequireValidPublicKey(byte[]? raw, string label)
    {
        if (raw is null || raw.Length != 32) throw new ArgumentException("invalid Ed25519 key length", label);
        if (!IsStrongPublicKey(raw)) throw new ArgumentException("weak or invalid Ed25519 public key", label);
        return (byte[])raw.Clone();
    }
}
