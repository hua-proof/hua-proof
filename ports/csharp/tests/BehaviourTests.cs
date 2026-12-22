using System.Text;
using Xunit;

namespace HuaProof.Tests;

public sealed class BehaviourTests
{
    private const long T = 1_800_000_000_000;
    private static readonly byte[] Seed7 = Enumerable.Repeat((byte)7, 32).ToArray();
    private static readonly Expected Ctx = new("atlas-synthetic", "service", "door-command", "lock-17");

    private static (Verifier Verifier, Ed25519Identity Issuer) Setup()
    {
        var issuer = Ed25519Identity.FromSeed("atlas-synthetic", "service", Seed7);
        var v = new Verifier();
        v.Pin(issuer.Id, issuer.Role, issuer.PublicKey);
        return (v, issuer);
    }

    private static string Sign(Ed25519Identity k, long now = T, string? id = null)
        => k.SignPacket(new SignOptions("door-command", "lock-17", Encoding.UTF8.GetBytes("open")) { Now = now, TtlMs = 60_000, Id = id });

    [Fact]
    public void Export_then_import_keeps_replay_refusal()
    {
        var (v, issuer) = Setup();
        var token = Sign(issuer);
        Assert.Equal("accepted/verified", S(v.VerifyPacket(token, Ctx, T + 1)));
        var restored = Verifier.ImportState(v.ExportState());
        Assert.Equal("refused/already_received", S(restored.VerifyPacket(token, Ctx, T + 2)));
        Assert.Equal(v.ExportState().Replace("\"clock\":1800000000001", "\"clock\":1800000000002"), restored.ExportState());
        // The clock is persisted too: a rewind beyond 30 s after import still throws.
        Assert.Throws<InvalidOperationException>(() => restored.VerifyPacket(token, Ctx, T + 2 - 30_001));
    }

    [Fact]
    public void Trust_realm_export_then_import_keeps_replay_refusal()
    {
        var realm = ConformanceTests.VectorRealm(out var steps);
        Assert.Equal("accepted/trust_updated", S(realm.ApplySnapshot(steps[0].GetProperty("tokens").EnumerateArray().Select(t => t.GetString()).ToList(), steps[0].GetProperty("now").GetInt64())));
        var packet = steps[1];
        var token = packet.GetProperty("token").GetString();
        var expected = ConformanceTests.Exp(packet.GetProperty("expected"));
        Assert.Equal("accepted/verified_with_fresh_trust", S(realm.VerifyManagedPacket(token, expected, T + 100)));
        var restored = TrustRealm.ImportState(realm.ExportState());
        Assert.Equal("refused/already_received", S(restored.VerifyManagedPacket(token, expected, T + 101)));
    }

    [Fact]
    public void Clock_rewind_of_30001_ms_throws_and_30000_ms_is_evaluated_at_the_latest_time()
    {
        var (v, issuer) = Setup();
        Assert.Equal("accepted/verified", S(v.VerifyPacket(Sign(issuer, T, B(1)), Ctx, T + 50_000)));
        // 30 000 ms back is tolerated and evaluated at T+50 000 (latest seen); this proof expires at T+60 000, so it is still valid.
        Assert.Equal("accepted/verified", S(v.VerifyPacket(Sign(issuer, T, B(2)), Ctx, T + 20_000)));
        var ex = Assert.Throws<InvalidOperationException>(() => v.VerifyPacket(Sign(issuer, T, B(3)), Ctx, T + 50_000 - 30_001));
        Assert.Equal("verification clock moved backwards", ex.Message);
        // The failed call changed nothing: the clock is still T+50 000.
        Assert.Contains("\"clock\":1800000050000", v.ExportState());
    }

    [Fact]
    public void Slack_never_makes_an_expired_proof_valid_again()
    {
        var (v, issuer) = Setup();
        string ShortLived(int n) => issuer.SignPacket(new SignOptions("door-command", "lock-17", new byte[] { 1 }) { Now = T, TtlMs = 1000, Id = B(n) });
        Assert.Equal("refused/outside_validity_window", S(v.VerifyPacket(ShortLived(4), Ctx, T + 1000)));
        // 10 ms back: evaluated at T+1000 (latest seen), so a proof expiring at T+1000 stays refused.
        Assert.Equal("refused/outside_validity_window", S(v.VerifyPacket(ShortLived(5), Ctx, T + 990)));
    }

    [Fact]
    public void Concurrent_deliveries_accept_exactly_once()
    {
        var (v, issuer) = Setup();
        var token = Sign(issuer);
        var results = new System.Collections.Concurrent.ConcurrentBag<string>();
        Parallel.For(0, 64, _ => results.Add(S(v.VerifyPacket(token, Ctx, T + 1))));
        Assert.Equal(1, results.Count(r => r == "accepted/verified"));
        Assert.Equal(63, results.Count(r => r == "refused/already_received"));
    }

    [Fact]
    public void Receipts_are_purged_at_expiry()
    {
        var (v, issuer) = Setup();
        Assert.True(v.VerifyPacket(Sign(issuer, T, B(6)), Ctx, T).IsAccepted);
        Assert.Contains("\"receipts\":[{", v.ExportState());
        Assert.True(v.VerifyPacket(Sign(issuer, T + 60_000, B(7)), Ctx, T + 60_000).IsAccepted);
        Assert.DoesNotContain(B(6), v.ExportState());
    }

    [Fact]
    public void Signing_is_deterministic_and_seed_round_trips()
    {
        var a = Ed25519Identity.FromSeed("atlas-synthetic", "service", Seed7);
        var b = Ed25519Identity.FromSeed("atlas-synthetic", "service", a.ExportSeed());
        Assert.Equal(Sign(a, T, B(1)), Sign(b, T, B(1)));
        Assert.Equal("_oEsEvOrTOasXbaaw1L5BssbEe9D-zPiUu9_9VImOIk", a.Kid);
        var g = Ed25519Identity.Generate("fresh-one", "agent");
        var v = new Verifier();
        v.Pin(g.Id, g.Role, g.PublicKey);
        Assert.True(v.VerifyPacket(g.SignPacket(new SignOptions("p", "a", new byte[] { 1 }) { Now = T }), new Expected("fresh-one", "agent", "p", "a"), T).IsAccepted);
    }

    [Fact]
    public void MlDsa65_identity_round_trip_sizes_and_seed()
    {
        var pq = MlDsa65Identity.Generate("pq-test", "device");
        Assert.Equal(1974, pq.PublicKeySpki.Length);
        Assert.Equal(B64Sha(pq.PublicKeySpki), pq.Kid);
        var expected = new Expected("pq-test", "device", "p", "a");
        var token = pq.SignPacket(new SignOptions("p", "a", new byte[] { 9 }) { Now = T });
        Assert.Equal(3309, TestUtil.B64(token.Split('.')[2]).Length);
        Assert.Equal("accepted/verified", S(MlDsa65.Verify(token, new[] { pq.Pin }, expected, T)));
        Assert.Equal("refused/invalid_signature", S(MlDsa65.Verify(token[..^4] + (token.EndsWith("AAAA", StringComparison.Ordinal) ? "BBBB" : "AAAA"), new[] { pq.Pin }, expected, T)));
        var again = MlDsa65Identity.FromSeed("pq-test", "device", pq.ExportSeed());
        Assert.Equal(pq.Kid, again.Kid);
        Assert.Equal("accepted/verified", S(MlDsa65.Verify(again.SignPacket(new SignOptions("p", "a", new byte[] { 9 }) { Now = T }), new[] { pq.Pin }, expected, T)));
        // A v1 Verifier never accepts a v2 token, and v2 verification never accepts a v1 token.
        Assert.Equal("refused/unsupported_profile_or_malformed", S(MlDsa65.Verify(Sign(Ed25519Identity.FromSeed("pq-test", "device", Seed7)), new[] { pq.Pin }, expected, T)));
    }

    [Fact]
    public void Integrator_misuse_throws_ArgumentException()
    {
        var (v, issuer) = Setup();
        var token = Sign(issuer);
        Assert.Throws<ArgumentException>(() => v.VerifyPacket(token, Ctx with { Subject = "bad subject" }, T));
        Assert.Throws<ArgumentException>(() => v.VerifyPacket(token, Ctx with { Role = "admin" }, T));
        Assert.Throws<ArgumentException>(() => v.VerifyPacket(token, Ctx, -1));
        Assert.Throws<ArgumentException>(() => v.VerifyPacket(token, Ctx, 9_007_199_254_740_992));
        Assert.Throws<ArgumentException>(() => v.Pin("x", "service", new byte[31]));
        Assert.Throws<ArgumentException>(() => v.Pin("atlas-synthetic", "service", Ed25519Identity.Generate("y", "service").PublicKey));
        Assert.Throws<ArgumentException>(() => v.Pin("small-order", "service", new byte[32])); // y = 0: small-order point
        Assert.Throws<ArgumentException>(() => Ed25519Identity.FromSeed("ok", "service", new byte[31]));
        Assert.Throws<ArgumentException>(() => Ed25519Identity.FromSeed("ok\n", "service", Seed7));
        Assert.Throws<ArgumentException>(() => issuer.SignPacket(new SignOptions("p", "a", Array.Empty<byte>())));
        Assert.Throws<ArgumentException>(() => issuer.SignPacket(new SignOptions("p", "a", new byte[65_537])));
        Assert.Throws<ArgumentException>(() => issuer.SignPacket(new SignOptions("p", "a", new byte[1]) { TtlMs = 86_400_001 }));
        Assert.Throws<ArgumentException>(() => issuer.SignPacket(new SignOptions("p", "a", new byte[1]) { Id = "short" }));
        Assert.Throws<ArgumentException>(() => ManagedAudience.Of("realm", "-bad"));
        var auth = new TrustAuthority("authority-a", Ed25519Identity.Generate("authority-a", "service").PublicKey);
        Assert.Throws<ArgumentException>(() => new TrustRealm("r", new[] { auth }, threshold: 2));
        Assert.Throws<ArgumentException>(() => new TrustRealm("r", new[] { auth }, threshold: 1, maxAgeMs: 999));
        Assert.Throws<ArgumentException>(() => new TrustRealm("r", new[] { auth, auth }, threshold: 1));
        Assert.Throws<ArgumentException>(() => Verifier.ImportState("{\"format\":\"hua-proof/verifier\"}"));
        Assert.Throws<ArgumentException>(() => Verifier.ImportState("not json"));
    }

    /// <summary>
    /// A weak key kept by an older exported state is restored without an exception and is never recognised:
    /// a pinned one gives refused/invalid_signature (like inspect() of the reference), a snapshot entry is no pin
    /// at all (not_established/unknown_signer, like pins() of the reference).
    /// </summary>
    [Fact]
    public void Weak_keys_from_an_older_state_are_never_recognised()
    {
        const string identityPoint = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        var (v, issuer) = Setup();
        var legacy = v.ExportState().Replace("\"pins\":[", "\"pins\":[{\"id\":\"weak-old\",\"role\":\"device\",\"publicKey\":\"" + identityPoint + "\",\"active\":true},");
        Assert.Throws<ArgumentException>(() => new Verifier().Pin("weak-old", "device", TestUtil.B64(identityPoint)));
        var restored = Verifier.ImportState(legacy);
        // Forgery that OpenSSL accepts under the identity key: R = base point B, s = 1, any message.
        var weakId = B64Sha(TestUtil.B64(identityPoint));
        var header = B64Of("{\"alg\":\"Ed25519\",\"typ\":\"hua-proof-v1\",\"kid\":\"" + weakId + "\"}");
        var payload = B64Of("[1,\"weak-old\",\"device\",\"p\",\"a\",\"" + B(9) + "\"," + T + "," + (T + 1000) + ",\"eA\"]");
        var basePoint = new byte[32]; basePoint[0] = 0x58; for (int i = 1; i < 32; i++) basePoint[i] = 0x66;
        var s = new byte[32]; s[0] = 1;
        var forged = header + "." + payload + "." + B64Of(basePoint.Concat(s).ToArray());
        Assert.Equal("refused/invalid_signature", S(restored.VerifyPacket(forged, new Expected("weak-old", "device", "p", "a"), T)));

        // Trust realm: an older snapshot holding the weak key is imported, the weak entry is never a pin.
        var realm = ConformanceTests.VectorRealm(out var steps);
        realm.ApplySnapshot(steps[0].GetProperty("tokens").EnumerateArray().Select(t => t.GetString()).ToList(), T + 100);
        var state = realm.ExportState();
        var machineKey = System.Text.RegularExpressions.Regex.Match(state, "\\[\"machine-17\",\"installation\",\"([A-Za-z0-9_-]{43})\"").Groups[1].Value;
        Assert.False(string.IsNullOrEmpty(machineKey));
        var old = TrustRealm.ImportState(state.Replace(machineKey, identityPoint));
        var forgedManaged = header + "." +
            B64Of("[1,\"machine-17\",\"installation\",\"ack\",\"" + ManagedAudience.Of("conformance-realm", "control-service") + "\",\"" + B(10) + "\"," + (T + 100) + "," + (T + 1100) + ",\"eA\"]") + "." +
            B64Of(basePoint.Concat(s).ToArray());
        Assert.Equal("not_established/unknown_signer", S(old.VerifyManagedPacket(forgedManaged, new Expected("machine-17", "installation", "ack", "control-service"), T + 100)));
    }

    [Fact]
    public void Hostile_tokens_never_throw()
    {
        var (v, issuer) = Setup();
        var realm = ConformanceTests.VectorRealm(out var steps);
        realm.ApplySnapshot(steps[0].GetProperty("tokens").EnumerateArray().Select(t => t.GetString()).ToList(), T + 100);
        var pq = MlDsa65Identity.Generate("pq-fuzz", "service");
        var good = Sign(issuer);
        var authorityToken = steps[0].GetProperty("tokens")[0].GetString()!;
        var rng = new Random(20261206);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \n\"{}[],:\\";
        var seeds = new[] { good, authorityToken, "", ".", "..", "...", new string('.', 1000) };
        for (int i = 0; i < 3000; i++)
        {
            var baseToken = seeds[rng.Next(seeds.Length)].ToCharArray().ToList();
            int edits = rng.Next(1, 6);
            for (int e = 0; e < edits; e++)
            {
                int op = rng.Next(3), pos = baseToken.Count == 0 ? 0 : rng.Next(baseToken.Count);
                if (op == 0 || baseToken.Count == 0) baseToken.Insert(pos, alphabet[rng.Next(alphabet.Length)]);
                else if (op == 1) baseToken[pos] = alphabet[rng.Next(alphabet.Length)];
                else baseToken.RemoveAt(pos);
            }
            var token = new string(baseToken.ToArray());
            var a = v.VerifyPacket(token, Ctx, T);
            var b = realm.ApplySnapshot(new[] { token, authorityToken }, T + 100);
            var c = realm.VerifyManagedPacket(token, Ctx, T + 100);
            var d = MlDsa65.Verify(token, new[] { pq.Pin }, Ctx, T);
            foreach (var r in new[] { a, b, c, d })
                Assert.Contains(r.Status, new[] { Status.Accepted, Status.Refused, Status.NotEstablished });
        }
        // Tokens built from hostile JSON never throw either.
        foreach (var json in new[] { "null", "[]", "{}", "[1]", new string('[', 600) + new string(']', 600), "\"\\ud800\"", "1e999", "-0" })
        {
            var h = B64Of(json);
            Assert.Equal(Status.Refused, v.VerifyPacket(h + "." + h + "." + h, Ctx, T).Status);
            Assert.NotNull(realm.ApplySnapshot(new string?[] { h + ".x.y", null }, T + 100));
        }
        Assert.Equal("refused/malformed", S(v.VerifyPacket(null, Ctx, T)));
        Assert.Equal("not_established/insufficient_authority_signatures", S(realm.ApplySnapshot(null, T + 100)));
    }

    private static string B(int n) => B64Of(Enumerable.Repeat((byte)n, 24).ToArray());
    private static string B64Of(string s) => B64Of(Encoding.UTF8.GetBytes(s));
    private static string B64Of(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    private static string B64Sha(byte[] b) => B64Of(System.Security.Cryptography.SHA256.HashData(b));
    private static string S(Verdict v) => v.Status + "/" + v.Reason;
}
