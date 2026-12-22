using System.Text.Json;
using HuaProof.Conformance;
using Xunit;
using Xunit.Abstractions;

namespace HuaProof.Tests;

public sealed class ConformanceTests
{
    private readonly ITestOutputHelper _out;
    public ConformanceTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public void All_91_reference_cases_match_status_and_reason()
    {
        var report = ConformanceSuite.Run();
        foreach (var c in report.Cases) _out.WriteLine(c.ToString());
        Assert.Equal(3, report.Section("ed25519.signing").Count());
        Assert.Equal(20, report.Section("ed25519.verification").Count());
        Assert.Equal(3, report.Section("managedAudience").Count());
        Assert.Equal(21, report.Section("trust").Count());
        Assert.Equal(6, report.Section("mldsa65").Count());
        Assert.Equal(7, report.Section("weakKeys.pinning").Count());
        Assert.Equal(7, report.Section("weakKeys.trust").Count());
        Assert.Equal(17, report.Section("composite.verification").Count());
        Assert.Equal(7, report.Section("composite.weakKeys").Count());
        Assert.Equal(91, report.Cases.Count);
        Assert.Equal(ConformanceSuite.DeclaredCount(), report.Cases.Count);
        Assert.Empty(report.Cases.Where(c => !c.Passed).Select(c => c.ToString()));
    }

    [Fact]
    public void Signing_is_byte_identical_to_the_reference()
    {
        var report = ConformanceSuite.Run();
        using var doc = JsonDocument.Parse(File.ReadAllText(ConformanceSuite.FindVectors()));
        var expected = doc.RootElement.GetProperty("ed25519").GetProperty("signing").EnumerateArray().Select(c => c.GetProperty("token").GetString()!).ToList();
        Assert.Equal(expected, report.SigningTokens);
    }

    /// <summary>Guard: the replay must see a failure when a vector is altered (a check that cannot fail proves nothing).</summary>
    [Theory]
    [InlineData("\"reason\": \"already_received\"", "\"reason\": \"verified\"")]
    [InlineData("\"reason\": \"trust_rollback\"", "\"reason\": \"conflicting_trust_sequence\"")]
    [InlineData("\"reason\": \"unsupported_profile_or_malformed\"", "\"reason\": \"malformed\"")]
    [InlineData("\"pinning\": \"error\"", "\"pinning\": \"accepted\"")]
    [InlineData("\"reason\": \"invalid_trust_metadata\"", "\"reason\": \"trust_updated\"")]
    public void Replay_detects_an_altered_expectation(string from, string to)
    {
        var text = File.ReadAllText(ConformanceSuite.FindVectors());
        Assert.Contains(from, text);
        var path = Path.Combine(Path.GetTempPath(), "hua-proof-altered-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, text.Replace(from, to));
            var report = ConformanceSuite.Run(path);
            Assert.True(report.Failed >= 1, "altered vector was not detected");
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Altered_signing_vector_is_detected()
    {
        var text = File.ReadAllText(ConformanceSuite.FindVectors());
        using var doc = JsonDocument.Parse(text);
        var token = doc.RootElement.GetProperty("ed25519").GetProperty("signing")[0].GetProperty("token").GetString()!;
        var altered = token[..^2] + (token.EndsWith("AA", StringComparison.Ordinal) ? "QA" : "AA");
        var path = Path.Combine(Path.GetTempPath(), "hua-proof-altered-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, text.Replace(token, altered));
            Assert.True(ConformanceSuite.Run(path).Section("ed25519.signing").Count(c => !c.Passed) >= 1);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Config_digest_equals_the_reference_configureTrustRealm_value()
    {
        var realm = VectorRealm(out _);
        Assert.Equal("6BW0oxSCtgmxwar1J3RJYpN9VWQSi2GxhzJVwMkbqZc", realm.ConfigDigest);
    }

    /// <summary>Persistence: export after every step, import into a new realm, continue; verdicts must not change.</summary>
    [Fact]
    public void Trust_steps_survive_export_and_import_between_every_step()
    {
        var realm = VectorRealm(out var steps);
        foreach (var c in steps)
        {
            realm = TrustRealm.ImportState(realm.ExportState());
            long now = c.GetProperty("now").GetInt64();
            var v = c.GetProperty("kind").GetString() == "apply"
                ? realm.ApplySnapshot(c.GetProperty("tokens").EnumerateArray().Select(t => t.GetString()).ToList(), now)
                : realm.VerifyManagedPacket(c.GetProperty("token").GetString(), Exp(c.GetProperty("expected")), now);
            Assert.Equal(c.GetProperty("status").GetString() + "/" + c.GetProperty("reason").GetString(), v.Status + "/" + v.Reason);
        }
        // Export is stable across a round trip.
        var json = realm.ExportState();
        Assert.Equal(json, TrustRealm.ImportState(json).ExportState());
    }

    internal static TrustRealm VectorRealm(out List<JsonElement> steps)
    {
        var doc = JsonDocument.Parse(File.ReadAllText(ConformanceSuite.FindVectors()));
        var trust = doc.RootElement.GetProperty("trust");
        var policy = trust.GetProperty("policy");
        steps = trust.GetProperty("steps").EnumerateArray().ToList();
        return new TrustRealm(trust.GetProperty("realm").GetString()!,
            policy.GetProperty("authorities").EnumerateArray().Select(a => new TrustAuthority(a.GetProperty("id").GetString()!, TestUtil.B64(a.GetProperty("publicKey").GetString()!))),
            policy.GetProperty("threshold").GetInt32(), policy.GetProperty("maxAgeMs").GetInt64(), policy.GetProperty("minSequence").GetInt64());
    }

    internal static Expected Exp(JsonElement e) => new(e.GetProperty("subject").GetString()!, e.GetProperty("role").GetString()!,
        e.GetProperty("purpose").GetString()!, e.GetProperty("audience").GetString()!);
}

internal static class TestUtil
{
    public static byte[] B64(string s)
    {
        var t = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(t + new string('=', (4 - t.Length % 4) % 4));
    }

    public static string DifferentialPath()
    {
        for (var dir = new DirectoryInfo(Path.GetDirectoryName(ConformanceSuite.FindVectors())!); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "ports", "csharp", "tests", "differential-vectors.json");
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException("ports/csharp/tests/differential-vectors.json not found");
    }
}
