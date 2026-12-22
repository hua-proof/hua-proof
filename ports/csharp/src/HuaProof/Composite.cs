using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace HuaProof;

/// <summary>
/// Profile 3 (hua-proof-v3): one proof, two signatures over the same bytes, ML-DSA-65 (post-quantum) and Ed25519
/// (classical), combined exactly as RFC 10073 defines id-MLDSA65-Ed25519-SHA512, as hybrid.mjs of the reference.
/// A proof is valid only if both signatures verify. Nothing cryptographic is rewritten here: Bouncy Castle signs
/// both halves; this class only assembles the bytes. Verification is stateless, like verifyHybridPinned.
/// </summary>
public static class Composite
{
    internal const int MlKeySize = 1952, MlSignatureSize = 3309;
    /// <summary>The composite public key: the ML-DSA-65 key, then the Ed25519 key.</summary>
    public const int PublicKeySize = MlKeySize + 32;
    /// <summary>The composite signature: the ML-DSA-65 signature, then the Ed25519 signature.</summary>
    public const int SignatureSize = MlSignatureSize + 64;
    /// <summary>The RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed.</summary>
    public const int PrivateKeySize = 64;
    private static readonly byte[] Prefix = Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025");
    private static readonly byte[] Label = Encoding.ASCII.GetBytes("COMPSIG-MLDSA65-Ed25519-SHA512");
    /// <summary>Application context of RFC 10073 for this profile: a signature made by the same key for another use never counts.</summary>
    internal static readonly byte[] Context = Encoding.ASCII.GetBytes("hua-proof-v3");

    /// <summary>M' of RFC 10073, section 3.2: Prefix || Label || len(ctx) || ctx || SHA-512(M).</summary>
    internal static byte[] Representative(ReadOnlySpan<byte> message, ReadOnlySpan<byte> ctx)
    {
        if (ctx.Length > 255) throw new ArgumentException("context too long", nameof(ctx));
        var m = new byte[Prefix.Length + Label.Length + 1 + ctx.Length + 64];
        int at = 0;
        Prefix.CopyTo(m, at); at += Prefix.Length;
        Label.CopyTo(m, at); at += Label.Length;
        m[at++] = (byte)ctx.Length;
        ctx.CopyTo(m.AsSpan(at)); at += ctx.Length;
        SHA512.HashData(message, m.AsSpan(at));
        return m;
    }

    /// <summary>importHybridPublicKey: 1984 bytes, a canonical ML-DSA-65 key and a strong Ed25519 key.</summary>
    public static byte[] RequirePublicKey(byte[]? raw)
    {
        if (raw is null || raw.Length != PublicKeySize) throw new ArgumentException("composite public key of 1984 bytes required", nameof(raw));
        Ed25519Identity.RequireValidPublicKey(raw[MlKeySize..], nameof(raw));
        MLDsaPublicKeyParameters key;
        try { key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, raw[..MlKeySize]); }
        catch (Exception e) { throw new ArgumentException("invalid ML-DSA-65 public key", nameof(raw), e); }
        if (!key.GetEncoded().AsSpan().SequenceEqual(raw.AsSpan(0, MlKeySize))) throw new ArgumentException("noncanonical public key", nameof(raw));
        return (byte[])raw.Clone();
    }

    /// <summary>kid: SHA-256 of the 1984-byte composite key, base64url without padding (hybridFingerprint).</summary>
    public static string Fingerprint(ReadOnlySpan<byte> raw) => B64.Sha256(raw);

    /// <summary>RFC 10073, section 3.3: valid only if both signatures verify. Both are always checked.</summary>
    internal static bool VerifyRaw(byte[] raw, byte[] message, byte[] signature, byte[] ctx)
    {
        if (raw.Length != PublicKeySize || signature.Length != SignatureSize || ctx.Length > 255) return false;
        var m = Representative(message, ctx);
        bool post;
        try
        {
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
            verifier.Init(false, new ParametersWithContext(MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, raw[..MlKeySize]), Label));
            verifier.BlockUpdate(m, 0, m.Length);
            post = verifier.VerifySignature(signature[..MlSignatureSize]);
        }
        catch (Exception) { post = false; }
        bool classical = Ed25519Identity.VerifyRaw(raw[MlKeySize..], m, signature[MlSignatureSize..]);
        return post & classical;
    }

    /// <summary>
    /// verifyHybridPinned of the reference (stateless: no replay record). Any token that is not a profile-3 proof
    /// is malformed. Integrator misuse throws; a hostile token never throws.
    /// </summary>
    public static Verdict Verify(string? token, IEnumerable<CompositePin> pins, Expected expected, long now)
    {
        ArgumentNullException.ThrowIfNull(pins);
        var list = pins.ToList();
        return Verify(token, kid => list.FirstOrDefault(x => x.Kid == kid), expected, now);
    }

    public static Verdict Verify(string? token, Func<string, CompositePin?> findPin, Expected expected, long now)
    {
        ArgumentNullException.ThrowIfNull(findPin);
        ArgumentNullException.ThrowIfNull(expected);
        expected.Validate();
        Rules.Millis(now);
        var p = Packet.TryRead(token, 3);
        if (p is null) return Verdict.Refused("malformed");
        var pin = findPin(p.Kid);
        if (pin is null) return Verdict.NotEstablished("unknown_signer");
        if (!VerifyRaw(pin.RawKey, p.Signed, p.Signature, Context)) return Verdict.Refused("invalid_signature");
        if (p.Subject != pin.Id || p.Subject != expected.Subject || p.Role != pin.Role || p.Role != expected.Role)
            return Verdict.Refused("unexpected_identity");
        if (p.Audience != expected.Audience || p.Purpose != expected.Purpose) return Verdict.Refused("wrong_context");
        if (p.IssuedAt > now + Limits.FutureSkewMs || p.ExpiresAt <= now) return Verdict.Refused("outside_validity_window");
        return Verdict.Accepted("verified", p.ToProof());
    }
}

/// <summary>A pinned profile-3 identity: identifier, role and the 1984-byte composite key.</summary>
public sealed class CompositePin
{
    public string Id { get; }
    public string Role { get; }
    public string Kid { get; }
    internal byte[] RawKey { get; }
    public byte[] PublicKey => (byte[])RawKey.Clone();

    public CompositePin(string id, string role, byte[] publicKey)
    {
        Id = Rules.Identifier(id, "identifier");
        Role = Rules.Role(role);
        RawKey = Composite.RequirePublicKey(publicKey);
        Kid = Composite.Fingerprint(RawKey);
    }

    /// <summary>Builds a pin from the canonical base64url of the composite key (as published by the reference).</summary>
    public static CompositePin FromBase64Url(string id, string role, string keyBase64Url)
        => new(id, role, B64.Canonical(keyBase64Url, Composite.PublicKeySize, Composite.PublicKeySize, nameof(keyBase64Url)));
}

/// <summary>A profile-3 identity: one ML-DSA-65 key and one Ed25519 key. The ML-DSA-65 half is hedged.</summary>
public sealed class CompositeIdentity
{
    private readonly MLDsaPrivateKeyParameters _mldsa;
    private readonly Ed25519PrivateKeyParameters _ed25519;
    private readonly byte[] _public;

    public string Id { get; }
    public string Role { get; }
    public string Kid { get; }
    /// <summary>The 1984-byte composite public key (a copy).</summary>
    public byte[] PublicKey => (byte[])_public.Clone();
    public string PublicKeyBase64Url => B64.Encode(_public);
    public CompositePin Pin => new(Id, Role, _public);

    private CompositeIdentity(string id, string role, ReadOnlySpan<byte> key)
    {
        Id = Rules.Identifier(id, "identifier");
        Role = Rules.Role(role);
        if (key.Length != Composite.PrivateKeySize) throw new ArgumentException("composite private key must be 64 bytes", nameof(key));
        _mldsa = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, key[..32].ToArray());
        _ed25519 = new Ed25519PrivateKeyParameters(key[32..].ToArray());
        var raw = new byte[Composite.PublicKeySize];
        _mldsa.GetPublicKey().GetEncoded().CopyTo(raw, 0);
        _ed25519.GeneratePublicKey().GetEncoded().CopyTo(raw, Composite.MlKeySize);
        _public = Composite.RequirePublicKey(raw); // refuses a weak Ed25519 half
        Kid = Composite.Fingerprint(_public);
    }

    /// <summary>From the 64-byte RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed.</summary>
    public static CompositeIdentity FromPrivateKey(string id, string role, ReadOnlySpan<byte> key) => new(id, role, key);

    /// <summary>A fresh identity from a secure random source.</summary>
    public static CompositeIdentity Generate(string id, string role)
    {
        var key = RandomNumberGenerator.GetBytes(Composite.PrivateKeySize);
        try { return new CompositeIdentity(id, role, key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>The 64-byte RFC 10073 private key. Store it only in private, protected storage; never log it.</summary>
    public byte[] ExportPrivateKey()
    {
        var seed = _mldsa.GetSeed() ?? throw new InvalidOperationException("seed unavailable for this key");
        var out_ = new byte[Composite.PrivateKeySize];
        seed.CopyTo(out_, 0);
        _ed25519.GetEncoded().CopyTo(out_, 32);
        return out_;
    }

    /// <summary>Signs a hua-proof-v3 packet (signHybridPacket).</summary>
    public string SignPacket(SignOptions options)
    {
        var hp = Packet.Prepare(3, Kid, Id, Role, options);
        var signed = Encoding.ASCII.GetBytes(hp);
        var m = Composite.Representative(signed, Composite.Context);
        var ml = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
        ml.Init(true, new ParametersWithContext(new ParametersWithRandom(_mldsa, new SecureRandom()), LabelCopy()));
        ml.BlockUpdate(m, 0, m.Length);
        var mlSig = ml.GenerateSignature();
        var ed = new Ed25519Signer();
        ed.Init(true, _ed25519);
        ed.BlockUpdate(m, 0, m.Length);
        var edSig = ed.GenerateSignature();
        if (mlSig.Length != Composite.MlSignatureSize || edSig.Length != 64) throw new CryptographicException("unexpected composite signature size");
        var sig = new byte[Composite.SignatureSize];
        mlSig.CopyTo(sig, 0);
        edSig.CopyTo(sig, Composite.MlSignatureSize);
        if (!Composite.VerifyRaw(_public, signed, sig, Composite.Context)) throw new CryptographicException("composite signature does not verify");
        return hp + "." + B64.Encode(sig);
    }

    private static byte[] LabelCopy() => Encoding.ASCII.GetBytes("COMPSIG-MLDSA65-Ed25519-SHA512");

    public override string ToString() => $"CompositeIdentity({Id}, {Role}, {Kid})";
}
