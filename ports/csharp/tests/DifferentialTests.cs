using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace HuaProof.Tests;

/// <summary>
/// Extra hostile and edge cases whose verdicts were produced by running the reference implementation
/// (tools/make-differential-vectors.mjs). Every status and reason must match.
/// </summary>
public sealed class DifferentialTests
{
    private readonly ITestOutputHelper _out;
    public DifferentialTests(ITestOutputHelper output) => _out = output;
    private static JsonElement Root() => JsonDocument.Parse(File.ReadAllText(TestUtil.DifferentialPath())).RootElement;

    [Fact]
    public void V1_strict_reading_matches_the_reference()
    {
        var v1 = Root().GetProperty("v1");
        var failures = new List<string>();
        int n = 0;
        foreach (var c in v1.GetProperty("cases").EnumerateArray())
        {
            var verifier = new Verifier();
            foreach (var p in v1.GetProperty("pins").EnumerateArray())
                verifier.Pin(p.GetProperty("id").GetString()!, p.GetProperty("role").GetString()!, TestUtil.B64(p.GetProperty("publicKey").GetString()!));
            foreach (var r in v1.GetProperty("revoked").EnumerateArray()) verifier.Revoke(r.GetString()!);
            var v = verifier.VerifyPacket(c.GetProperty("token").GetString(), ConformanceTests.Exp(c.GetProperty("expected")), c.GetProperty("now").GetInt64());
            var want = c.GetProperty("status").GetString() + "/" + c.GetProperty("reason").GetString();
            _out.WriteLine($"{c.GetProperty("label").GetString()}: {want} / {v.Status}/{v.Reason}");
            if (want != v.Status + "/" + v.Reason) failures.Add(c.GetProperty("label").GetString() + ": expected " + want + ", got " + v.Status + "/" + v.Reason);
            n++;
        }
        Assert.True(n >= 30);
        Assert.Empty(failures);
    }

    [Fact]
    public void Trust_sequences_match_the_reference()
    {
        var trust = Root().GetProperty("trust");
        var policy = trust.GetProperty("policy");
        var failures = new List<string>();
        int steps = 0;
        foreach (var seq in trust.GetProperty("sequences").EnumerateArray())
        {
            var realm = new TrustRealm(trust.GetProperty("realm").GetString()!,
                policy.GetProperty("authorities").EnumerateArray().Select(a => new TrustAuthority(a.GetProperty("id").GetString()!, TestUtil.B64(a.GetProperty("publicKey").GetString()!))),
                policy.GetProperty("threshold").GetInt32(), policy.GetProperty("maxAgeMs").GetInt64(), policy.GetProperty("minSequence").GetInt64());
            var results = seq.GetProperty("results").EnumerateArray().ToList();
            int i = 0;
            foreach (var st in seq.GetProperty("steps").EnumerateArray())
            {
                string got;
                try
                {
                    long now = st.GetProperty("now").GetInt64();
                    if (st.GetProperty("kind").GetString() == "apply")
                    {
                        var tokens = st.GetProperty("tokens").EnumerateArray().Select(t => t.ValueKind == JsonValueKind.String ? t.GetString() : null).ToList();
                        var v = realm.ApplySnapshot(tokens, now);
                        got = v.Status + "/" + v.Reason;
                    }
                    else
                    {
                        long? min = st.TryGetProperty("minSequence", out var m) ? m.GetInt64() : null;
                        var v = realm.VerifyManagedPacket(st.GetProperty("token").GetString(), ConformanceTests.Exp(st.GetProperty("expected")), now, min);
                        got = v.Status + "/" + v.Reason;
                    }
                }
                catch (InvalidOperationException e) { got = "error/" + e.Message; }
                var want = results[i].GetProperty("status").GetString() + "/" + results[i].GetProperty("reason").GetString();
                _out.WriteLine($"{seq.GetProperty("label").GetString()} #{i + 1}: {want} / {got}");
                if (want != got) failures.Add(seq.GetProperty("label").GetString() + " #" + (i + 1) + ": expected " + want + ", got " + got);
                i++; steps++;
            }
        }
        Assert.True(steps >= 60);
        Assert.Empty(failures);
    }

    [Fact]
    public void Ed25519_key_admission_matches_the_reference()
    {
        var failures = new List<string>();
        int n = 0;
        foreach (var c in Root().GetProperty("keyAdmission").EnumerateArray())
        {
            var raw = TestUtil.B64(c.GetProperty("publicKey").GetString()!);
            bool admitted = c.GetProperty("admitted").GetBoolean();
            bool pinned, configured;
            try { new Verifier().Pin("k-" + n, "device", raw); pinned = true; } catch (ArgumentException) { pinned = false; }
            try { _ = new TrustRealm("r", new[] { new TrustAuthority("a", raw) }, threshold: 1); configured = true; } catch (ArgumentException) { configured = false; }
            if (pinned != admitted || configured != admitted) failures.Add($"{c.GetProperty("label").GetString()}: reference admitted={admitted}, pin={pinned}, realm={configured}");
            n++;
        }
        Assert.True(n >= 12);
        Assert.Contains(Root().GetProperty("keyAdmission").EnumerateArray(), c => c.GetProperty("admitted").GetBoolean());
        Assert.Empty(failures);
        // Every honestly generated key is admitted.
        for (int i = 0; i < 200; i++) new Verifier().Pin("g", "device", Ed25519Identity.Generate("g", "device").PublicKey);
    }

    [Fact]
    public void MlDsa65_strict_reading_matches_the_reference()
    {
        var pq = Root().GetProperty("mldsa65");
        var pinJson = pq.GetProperty("pin");
        var pin = MlDsa65Pin.FromBase64Url(pinJson.GetProperty("id").GetString()!, pinJson.GetProperty("role").GetString()!, pinJson.GetProperty("publicKey").GetString()!);
        var failures = new List<string>();
        foreach (var c in pq.GetProperty("cases").EnumerateArray())
        {
            var v = MlDsa65.Verify(c.GetProperty("token").GetString(), new[] { pin }, ConformanceTests.Exp(c.GetProperty("expected")), c.GetProperty("now").GetInt64());
            var want = c.GetProperty("status").GetString() + "/" + c.GetProperty("reason").GetString();
            if (want != v.Status + "/" + v.Reason) failures.Add(c.GetProperty("label").GetString() + ": expected " + want + ", got " + v.Status + "/" + v.Reason);
        }
        Assert.Empty(failures);
    }
}
