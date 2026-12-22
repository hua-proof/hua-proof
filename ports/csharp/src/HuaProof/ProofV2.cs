using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace HuaProof;

/// <summary>Profile 2 (hua-proof-v2): ML-DSA-65, pure mode, empty context (FIPS 204).</summary>
public static class MlDsa65
{
    public const int SignatureSize = 3309;
    public const int RawPublicKeySize = 1952;
    public const int SpkiSize = 1974;

    // SEQUENCE(1970){ SEQUENCE(11){ OID 2.16.840.1.101.3.4.3.18 } BIT STRING(1953){ 0x00 unused bits, key } }
    private static readonly byte[] SpkiPrefix =
    {
        0x30, 0x82, 0x07, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        0x03, 0x82, 0x07, 0xA1, 0x00,
    };

    internal static byte[] SpkiFromRaw(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != RawPublicKeySize) throw new ArgumentException("unexpected ML-DSA-65 public key size");
        var spki = new byte[SpkiSize];
        SpkiPrefix.CopyTo(spki, 0);
        raw.CopyTo(spki.AsSpan(SpkiPrefix.Length));
        return spki;
    }

    /// <summary>Returns the raw 1952-byte key of a 1974-byte ML-DSA-65 SPKI DER, or null if it is not one.</summary>
    internal static byte[]? TryRawFromSpki(ReadOnlySpan<byte> spki)
    {
        if (spki.Length != SpkiSize || !spki[..SpkiPrefix.Length].SequenceEqual(SpkiPrefix)) return null;
        return spki[SpkiPrefix.Length..].ToArray();
    }

    /// <summary>kid: SHA-256 of the SPKI DER, base64url without padding.</summary>
    public static string Fingerprint(ReadOnlySpan<byte> spki)
    {
        if (TryRawFromSpki(spki) is null) throw new ArgumentException("ML-DSA-65 SPKI DER of 1974 bytes required", nameof(spki));
        return B64.Sha256(spki);
    }

    /// <summary>
    /// verifyPQ() of pq.mjs: stateless verification (no replay record, no clock). Check order:
    /// strict reading, unknown key, signature, identity, context, validity window.
    /// </summary>
    public static Verdict Verify(string? token, IEnumerable<MlDsa65Pin> pins, Expected expected, long now)
    {
        ArgumentNullException.ThrowIfNull(pins);
        var list = pins.ToList();
        return Verify(token, kid => list.FirstOrDefault(x => x.Kid == kid), expected, now);
    }

    public static Verdict Verify(string? token, Func<string, MlDsa65Pin?> findPin, Expected expected, long now)
    {
        ArgumentNullException.ThrowIfNull(findPin);
        ArgumentNullException.ThrowIfNull(expected);
        expected.Validate();
        Rules.Millis(now);
        var p = Packet.TryRead(token, 2);
        if (p is null) return Verdict.Refused("unsupported_profile_or_malformed");
        var pin = findPin(p.Kid);
        if (pin is null) return Verdict.NotEstablished("unknown_signer");
        if (!VerifyRaw(pin.RawKey, p.Signed, p.Signature)) return Verdict.Refused("invalid_signature");
        if (p.Subject != pin.Id || p.Subject != expected.Subject || p.Role != pin.Role || p.Role != expected.Role)
            return Verdict.Refused("unexpected_identity");
        if (p.Audience != expected.Audience || p.Purpose != expected.Purpose) return Verdict.Refused("wrong_context");
        if (p.IssuedAt > now + Limits.FutureSkewMs || p.ExpiresAt <= now) return Verdict.Refused("outside_validity_window");
        return Verdict.Accepted("verified", p.ToProof());
    }

    internal static bool VerifyRaw(byte[] raw, byte[] message, byte[] signature)
    {
        try
        {
            if (signature.Length != SignatureSize) return false;
            var key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, raw);
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
            verifier.Init(false, key); // pure ML-DSA, empty context
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception) { return false; }
    }
}

/// <summary>A pinned ML-DSA-65 key: identifier, role and SPKI DER (1974 bytes).</summary>
public sealed class MlDsa65Pin
{
    public string Id { get; }
    public string Role { get; }
    public string Kid { get; }
    public byte[] Spki => (byte[])_spki.Clone();
    private readonly byte[] _spki;
    internal byte[] RawKey { get; }

    public MlDsa65Pin(string id, string role, byte[] spki)
    {
        Id = Rules.Identifier(id, "identifier");
        Role = Rules.Role(role);
        ArgumentNullException.ThrowIfNull(spki);
        RawKey = MlDsa65.TryRawFromSpki(spki) ?? throw new ArgumentException("ML-DSA-65 SPKI DER of 1974 bytes required", nameof(spki));
        try { MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, RawKey); }
        catch (Exception e) { throw new ArgumentException("invalid ML-DSA-65 public key", nameof(spki), e); }
        _spki = (byte[])spki.Clone();
        Kid = B64.Sha256(_spki);
    }

    /// <summary>Builds a pin from the canonical base64url of the SPKI DER (as published by the reference).</summary>
    public static MlDsa65Pin FromBase64Url(string id, string role, string spkiBase64Url)
        => new(id, role, B64.Canonical(spkiBase64Url, MlDsa65.SpkiSize, MlDsa65.SpkiSize, nameof(spkiBase64Url)));
}

/// <summary>An ML-DSA-65 identity (profile 2). Signatures are randomized (hedged), as in the reference.</summary>
public sealed class MlDsa65Identity
{
    private readonly MLDsaPrivateKeyParameters _key;
    private readonly byte[] _spki;

    public string Id { get; }
    public string Role { get; }
    /// <summary>Public key as SPKI DER (1974 bytes, a copy).</summary>
    public byte[] PublicKeySpki => (byte[])_spki.Clone();
    /// <summary>Canonical base64url of the SPKI DER (exportMigrationPublicKey).</summary>
    public string PublicKeyBase64Url => B64.Encode(_spki);
    public string Kid { get; }
    public MlDsa65Pin Pin => new(Id, Role, _spki);

    private MlDsa65Identity(string id, string role, MLDsaPrivateKeyParameters key)
    {
        Id = Rules.Identifier(id, "identifier");
        Role = Rules.Role(role);
        _key = key;
        _spki = MlDsa65.SpkiFromRaw(key.GetPublicKey().GetEncoded());
        Kid = B64.Sha256(_spki);
    }

    /// <summary>Generates a fresh ML-DSA-65 key pair from a secure random source.</summary>
    public static MlDsa65Identity Generate(string id, string role)
    {
        Rules.Identifier(id, "identifier"); Rules.Role(role);
        var gen = new MLDsaKeyPairGenerator();
        gen.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_65));
        var pair = gen.GenerateKeyPair();
        return new MlDsa65Identity(id, role, (MLDsaPrivateKeyParameters)pair.Private);
    }

    /// <summary>Recreates an identity from its 32-byte FIPS 204 seed (ξ).</summary>
    public static MlDsa65Identity FromSeed(string id, string role, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != 32) throw new ArgumentException("ML-DSA seed must be 32 bytes", nameof(seed));
        return new MlDsa65Identity(id, role, MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed.ToArray()));
    }

    /// <summary>Exports the 32-byte seed. Store it only in private, protected storage; never log it.</summary>
    public byte[] ExportSeed() => _key.GetSeed() ?? throw new InvalidOperationException("seed unavailable for this key");

    /// <summary>Signs a hua-proof-v2 packet (signPQ).</summary>
    public string SignPacket(SignOptions options)
    {
        var hp = Packet.Prepare(2, Kid, Id, Role, options);
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
        signer.Init(true, new ParametersWithRandom(_key, new SecureRandom())); // pure ML-DSA, empty context
        var bytes = Encoding.ASCII.GetBytes(hp);
        signer.BlockUpdate(bytes, 0, bytes.Length);
        var sig = signer.GenerateSignature();
        if (sig.Length != MlDsa65.SignatureSize) throw new CryptographicException("unexpected ML-DSA-65 signature size");
        return hp + "." + B64.Encode(sig);
    }
}
