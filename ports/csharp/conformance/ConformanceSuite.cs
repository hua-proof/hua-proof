// Replays library/vectors/conformance-v1.json (91 cases produced by the reference implementation).
// Shared by the test project and the port-output console so both run exactly the same replay.
using System.Runtime.CompilerServices;
using System.Text.Json;
using HuaProof;

namespace HuaProof.Conformance;

public sealed record CaseResult(string Section, int Index, string Label, string Expected, string Actual)
{
    public bool Passed => Expected == Actual;
    public override string ToString() => $"{(Passed ? "OK   " : "FAIL ")} [{Section} #{Index + 1}] {Label}: expected {Expected}, got {Actual}";
}

public sealed class ConformanceReport
{
    public List<CaseResult> Cases { get; } = new();
    public List<string> SigningTokens { get; } = new();
    public int Passed => Cases.Count(c => c.Passed);
    public int Failed => Cases.Count(c => !c.Passed);
    public IEnumerable<CaseResult> Section(string name) => Cases.Where(c => c.Section == name);
}

public static class ConformanceSuite
{
    /// <summary>Finds library/vectors/conformance-v1.json: HUA_PROOF_CONFORMANCE_VECTORS, then walking up from
    /// this source file, the working directory and the binary directory.</summary>
    public static string FindVectors([CallerFilePath] string sourceFile = "")
    {
        var env = Environment.GetEnvironmentVariable("HUA_PROOF_CONFORMANCE_VECTORS");
        if (!string.IsNullOrEmpty(env))
            return File.Exists(env) ? Path.GetFullPath(env) : throw new FileNotFoundException("HUA_PROOF_CONFORMANCE_VECTORS does not exist", env);
        var starts = new[] { Path.GetDirectoryName(sourceFile), Directory.GetCurrentDirectory(), AppContext.BaseDirectory };
        foreach (var start in starts)
        {
            if (string.IsNullOrEmpty(start)) continue;
            for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, "library", "vectors", "conformance-v1.json");
                if (File.Exists(candidate)) return candidate;
            }
        }
        throw new FileNotFoundException("library/vectors/conformance-v1.json not found; set HUA_PROOF_CONFORMANCE_VECTORS");
    }

    private static byte[] B64(string s)
    {
        var t = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(t + new string('=', (4 - t.Length % 4) % 4));
    }

    private static string V(Verdict v) => v.Status + "/" + v.Reason;
    private static string V(JsonElement c) => c.GetProperty("status").GetString() + "/" + c.GetProperty("reason").GetString();

    private static Expected Exp(JsonElement e) => new(
        e.GetProperty("subject").GetString()!, e.GetProperty("role").GetString()!,
        e.GetProperty("purpose").GetString()!, e.GetProperty("audience").GetString()!);

    public static ConformanceReport Run(string? vectorsPath = null)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(vectorsPath ?? FindVectors()));
        var root = doc.RootElement;
        var report = new ConformanceReport();
        var ed = root.GetProperty("ed25519");
        var identities = ed.GetProperty("identities").EnumerateArray().ToList();

        // 1. Deterministic signing: byte-identical tokens.
        int i = 0;
        foreach (var c in ed.GetProperty("signing").EnumerateArray())
        {
            var signer = c.GetProperty("signer").GetString()!;
            var who = identities.First(x => x.GetProperty("id").GetString() == signer); // first match: the trusted issuer
            var identity = Ed25519Identity.FromSeed(signer, who.GetProperty("role").GetString()!, B64(who.GetProperty("seed").GetString()!));
            var input = c.GetProperty("input");
            string token;
            try
            {
                token = identity.SignPacket(new SignOptions(input.GetProperty("purpose").GetString()!, input.GetProperty("audience").GetString()!,
                    B64(input.GetProperty("body").GetString()!))
                { Now = input.GetProperty("now").GetInt64(), TtlMs = input.GetProperty("ttlMs").GetInt64(), Id = input.GetProperty("id").GetString() });
            }
            catch (Exception e) { token = "exception: " + e.Message; }
            report.SigningTokens.Add(token);
            var expected = c.GetProperty("token").GetString()!;
            report.Cases.Add(new CaseResult("ed25519.signing", i++, signer + " " + input.GetProperty("purpose").GetString(),
                "token " + expected, "token " + token));
        }

        // 2. Verification with ONE shared verifier: only the first three identities are pinned (the 4th is a
        //    stranger key reusing the issuer's identifier); revoked identities are inactive.
        var verifier = new Verifier();
        foreach (var who in identities.Take(3))
            verifier.Pin(who.GetProperty("id").GetString()!, who.GetProperty("role").GetString()!, B64(who.GetProperty("publicKey").GetString()!));
        foreach (var r in ed.GetProperty("revoked").EnumerateArray()) verifier.Revoke(r.GetString()!);
        i = 0;
        foreach (var c in ed.GetProperty("verification").EnumerateArray())
        {
            string actual;
            try { actual = V(verifier.VerifyPacket(c.GetProperty("token").GetString(), Exp(c.GetProperty("expected")), c.GetProperty("now").GetInt64())); }
            catch (Exception e) { actual = "exception: " + e.Message; }
            report.Cases.Add(new CaseResult("ed25519.verification", i++, c.GetProperty("label").GetString()!, V(c), actual));
        }

        // 3. Managed audience.
        i = 0;
        foreach (var c in root.GetProperty("managedAudience").EnumerateArray())
        {
            string actual;
            try { actual = ManagedAudience.Of(c.GetProperty("realm").GetString()!, c.GetProperty("audience").GetString()!); }
            catch (Exception e) { actual = "exception: " + e.Message; }
            report.Cases.Add(new CaseResult("managedAudience", i++, c.GetProperty("realm").GetString() + " / " + c.GetProperty("audience").GetString(),
                c.GetProperty("value").GetString()!, actual));
        }

        // 4. Distributed trust: ONE realm, steps in order (apply: tokens; packet: token + expected).
        var trust = root.GetProperty("trust");
        var policy = trust.GetProperty("policy");
        var realm = new TrustRealm(trust.GetProperty("realm").GetString()!,
            policy.GetProperty("authorities").EnumerateArray().Select(a => new TrustAuthority(a.GetProperty("id").GetString()!, B64(a.GetProperty("publicKey").GetString()!))),
            policy.GetProperty("threshold").GetInt32(), policy.GetProperty("maxAgeMs").GetInt64(), policy.GetProperty("minSequence").GetInt64());
        i = 0;
        foreach (var c in trust.GetProperty("steps").EnumerateArray())
        {
            string actual;
            try
            {
                long now = c.GetProperty("now").GetInt64();
                actual = c.GetProperty("kind").GetString() == "apply"
                    ? V(realm.ApplySnapshot(c.GetProperty("tokens").EnumerateArray().Select(t => t.GetString()).ToList(), now))
                    : V(realm.VerifyManagedPacket(c.GetProperty("token").GetString(), Exp(c.GetProperty("expected")), now));
            }
            catch (Exception e) { actual = "exception: " + e.Message; }
            report.Cases.Add(new CaseResult("trust", i++, c.GetProperty("kind").GetString() + " " + c.GetProperty("label").GetString(), V(c), actual));
        }

        // 5. ML-DSA-65: stateless verification against the published pin.
        var mldsa = root.GetProperty("mldsa65");
        var pins = mldsa.GetProperty("pins").EnumerateArray().Select(p =>
        {
            var pin = MlDsa65Pin.FromBase64Url(p.GetProperty("id").GetString()!, p.GetProperty("role").GetString()!, p.GetProperty("publicKey").GetString()!);
            if (pin.Kid != p.GetProperty("kid").GetString()) throw new InvalidOperationException("ML-DSA-65 kid mismatch for " + pin.Id);
            return pin;
        }).ToList();
        i = 0;
        foreach (var c in mldsa.GetProperty("verification").EnumerateArray())
        {
            string actual;
            try { actual = V(MlDsa65.Verify(c.GetProperty("token").GetString(), pins, Exp(c.GetProperty("expected")), c.GetProperty("now").GetInt64())); }
            catch (Exception e) { actual = "exception: " + e.Message; }
            report.Cases.Add(new CaseResult("mldsa65", i++, c.GetProperty("label").GetString()!, V(c), actual));
        }

        // 6. Weak Ed25519 public keys: pinning fails (integrator error), and a quorum-signed snapshot holding the
        //    key, applied on a fresh realm with the trust policy, gives exactly the reference verdict.
        if (root.TryGetProperty("weakKeys", out var weakKeys))
        {
            i = 0;
            foreach (var c in weakKeys.EnumerateArray())
            {
                var label = c.GetProperty("label").GetString()!;
                string pinning;
                try { new Verifier().Pin("weak-machine", "installation", B64(c.GetProperty("publicKey").GetString()!)); pinning = "accepted"; }
                catch (ArgumentException) { pinning = "error"; }
                catch (Exception e) { pinning = "exception: " + e.GetType().Name; }
                report.Cases.Add(new CaseResult("weakKeys.pinning", i, label, c.GetProperty("pinning").GetString()!, pinning));
                var t = c.GetProperty("trust");
                string actual;
                try
                {
                    var fresh = new TrustRealm(trust.GetProperty("realm").GetString()!,
                        policy.GetProperty("authorities").EnumerateArray().Select(a => new TrustAuthority(a.GetProperty("id").GetString()!, B64(a.GetProperty("publicKey").GetString()!))),
                        policy.GetProperty("threshold").GetInt32(), policy.GetProperty("maxAgeMs").GetInt64(), policy.GetProperty("minSequence").GetInt64());
                    actual = V(fresh.ApplySnapshot(t.GetProperty("tokens").EnumerateArray().Select(x => x.GetString()).ToList(), t.GetProperty("now").GetInt64()));
                }
                catch (Exception e) { actual = "exception: " + e.Message; }
                report.Cases.Add(new CaseResult("weakKeys.trust", i++, label, V(t), actual));
            }
        }

        // 7. Profile 3 (RFC 10073 composite ML-DSA-65 + Ed25519), stateless, then composite keys with a weak
        //    Ed25519 half, which must never be pinned. The section is required (GetProperty throws without it).
        var composite = root.GetProperty("composite");
        var cpins = composite.GetProperty("pins").EnumerateArray().Select(p =>
        {
            var pin = CompositePin.FromBase64Url(p.GetProperty("id").GetString()!, p.GetProperty("role").GetString()!, p.GetProperty("publicKey").GetString()!);
            if (pin.Kid != p.GetProperty("kid").GetString()) throw new InvalidOperationException("composite kid mismatch for " + pin.Id);
            return pin;
        }).ToList();
        i = 0;
        foreach (var c in composite.GetProperty("verification").EnumerateArray())
        {
            string actual;
            try { actual = V(Composite.Verify(c.GetProperty("token").GetString(), cpins, Exp(c.GetProperty("expected")), c.GetProperty("now").GetInt64())); }
            catch (Exception e) { actual = "exception: " + e.Message; }
            report.Cases.Add(new CaseResult("composite.verification", i++, c.GetProperty("label").GetString()!, V(c), actual));
        }
        i = 0;
        foreach (var c in composite.GetProperty("weakKeys").EnumerateArray())
        {
            string pinning;
            try { CompositePin.FromBase64Url("weak-composite", "agent", c.GetProperty("publicKey").GetString()!); pinning = "accepted"; }
            catch (ArgumentException) { pinning = "error"; }
            catch (Exception e) { pinning = "exception: " + e.GetType().Name; }
            report.Cases.Add(new CaseResult("composite.weakKeys", i++, c.GetProperty("label").GetString()!, c.GetProperty("pinning").GetString()!, pinning));
        }
        return report;
    }

    /// <summary>Number of cases the vectors declare (same formula as library/tools/verify-port-output.mjs).</summary>
    public static int DeclaredCount(string? vectorsPath = null)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(vectorsPath ?? FindVectors()));
        var r = doc.RootElement;
        var ed = r.GetProperty("ed25519");
        return ed.GetProperty("signing").GetArrayLength() + ed.GetProperty("verification").GetArrayLength()
            + r.GetProperty("managedAudience").GetArrayLength() + r.GetProperty("trust").GetProperty("steps").GetArrayLength()
            + r.GetProperty("mldsa65").GetProperty("verification").GetArrayLength()
            + 2 * (r.TryGetProperty("weakKeys", out var w) ? w.GetArrayLength() : 0)
            + (r.TryGetProperty("composite", out var c)
                ? c.GetProperty("verification").GetArrayLength() + c.GetProperty("weakKeys").GetArrayLength() : 0);
    }
}
