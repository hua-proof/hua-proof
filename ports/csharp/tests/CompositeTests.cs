using System.Text;
using System.Text.Json;
using Xunit;

namespace HuaProof.Tests;

/// <summary>Profile 3: RFC 10073 id-MLDSA65-Ed25519-SHA512, both signatures over the same bytes.</summary>
public sealed class CompositeTests
{
    private const long T = 1_800_000_000_000;

    private static JsonElement RfcVector()
    {
        // library/vectors/conformance-v1.json -> library/test/vectors-real/rfc10073/mldsa65-ed25519.json
        var library = Path.GetDirectoryName(Path.GetDirectoryName(HuaProof.Conformance.ConformanceSuite.FindVectors()))!;
        var path = Path.Combine(library, "test", "vectors-real", "rfc10073", "mldsa65-ed25519.json");
        return JsonDocument.Parse(File.ReadAllText(path)).RootElement;
    }

    [Fact]
    public void Rfc10073_official_vector()
    {
        var v = RfcVector();
        byte[] B(string k) => Convert.FromBase64String(v.GetProperty(k).GetString()!);
        byte[] m = B("message"), ctx = B("context"), pk = B("publicKey"), sk = B("privateKey"), s = B("signature"), sc = B("signatureWithContext");
        var key = Composite.RequirePublicKey(pk);
        Assert.True(Composite.VerifyRaw(key, m, s, Array.Empty<byte>()), "signature over the empty context");
        Assert.True(Composite.VerifyRaw(key, m, sc, ctx), "signature over the given context");
        Assert.False(Composite.VerifyRaw(key, m, s, ctx) || Composite.VerifyRaw(key, m, sc, Array.Empty<byte>()));
        Assert.False(Composite.VerifyRaw(key, m, s, Composite.Context), "the profile context is never the empty one");
        var identity = CompositeIdentity.FromPrivateKey("rfc-vector", "service", sk);
        Assert.Equal(pk, identity.PublicKey);
        Assert.Equal(sk, identity.ExportPrivateKey());
    }

    [Fact]
    public void Round_trip_and_each_altered_half()
    {
        var key = CompositeIdentity.Generate("agent-a", "agent");
        var expected = new Expected("agent-a", "agent", "order", "shop");
        var token = key.SignPacket(new SignOptions("order", "shop", Encoding.UTF8.GetBytes("x")) { Now = T });
        Assert.Equal("verified", Composite.Verify(token, new[] { key.Pin }, expected, T).Reason);
        var dot = token.LastIndexOf('.');
        var sig = B64.Canonical(token[(dot + 1)..], Composite.SignatureSize, Composite.SignatureSize, "signature");
        foreach (var at in new[] { 0, Composite.MlSignatureSize - 1, Composite.MlSignatureSize, Composite.SignatureSize - 1 })
        {
            var bad = (byte[])sig.Clone();
            bad[at] ^= 1;
            Assert.Equal("invalid_signature", Composite.Verify(token[..(dot + 1)] + B64.Encode(bad), new[] { key.Pin }, expected, T).Reason);
        }
        Assert.Throws<ArgumentException>(() => CompositeIdentity.FromPrivateKey("x", "agent", new byte[63]));
    }
}
