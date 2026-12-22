// Runs the 91 conformance cases and writes ports/csharp/out/port-output.json in the format of
// ports/CONTRACT.md, for library/tools/verify-port-output.mjs. No private key is ever printed.
using System.Text;
using System.Text.Json;
using HuaProof;
using HuaProof.Conformance;

const long T = 1_800_000_000_000;
var vectorsPath = ConformanceSuite.FindVectors();
var report = ConformanceSuite.Run(vectorsPath);
foreach (var c in report.Cases.Where(c => !c.Passed)) Console.WriteLine(c);
var declared = ConformanceSuite.DeclaredCount(vectorsPath);
Console.WriteLine($"Conformance: {report.Passed} cases passed, {report.Failed} failed, out of {report.Cases.Count} (the vectors declare {declared}).");

// ML-DSA-65 proof from a fresh port key.
var pq = MlDsa65Identity.Generate("port-pq", "service");
var pqExpected = new Expected("port-pq", "service", "door-command", "lock-17");
var pqToken = pq.SignPacket(new SignOptions(pqExpected.Purpose, pqExpected.Audience, Encoding.UTF8.GetBytes("open")) { Now = T });
var pqSelf = MlDsa65.Verify(pqToken, new[] { pq.Pin }, pqExpected, T);
Console.WriteLine($"ML-DSA-65 self-check: {pqSelf.Status}/{pqSelf.Reason}");

// Profile-3 proof (one proof, two signatures) from a fresh port key.
var both = CompositeIdentity.Generate("port-composite", "service");
var cExpected = new Expected("port-composite", "service", "door-command", "lock-17");
var cToken = both.SignPacket(new SignOptions(cExpected.Purpose, cExpected.Audience, Encoding.UTF8.GetBytes("open")) { Now = T });
var cSelf = Composite.Verify(cToken, new[] { both.Pin }, cExpected, T);
Console.WriteLine($"profile-3 self-check: {cSelf.Status}/{cSelf.Reason}");

// Managed packet signed by the seeded 'control-service' identity of the trust vectors.
using var vectors = JsonDocument.Parse(File.ReadAllText(vectorsPath));
var trust = vectors.RootElement.GetProperty("trust");
var bank = trust.GetProperty("identities").EnumerateArray().First(x => x.GetProperty("id").GetString() == "control-service");
string Pad(string s) { var t = s.Replace('-', '+').Replace('_', '/'); return t + new string('=', (4 - t.Length % 4) % 4); }
var service = Ed25519Identity.FromSeed("control-service", "service", Convert.FromBase64String(Pad(bank.GetProperty("seed").GetString()!)));
if (service.Kid != bank.GetProperty("kid").GetString()) throw new InvalidOperationException("seeded identity does not match the vectors");
var managedExpected = new Expected("control-service", "service", "command", "machine-17");
const long managedNow = T + 100;
var managedToken = service.SignManagedPacket(trust.GetProperty("realm").GetString()!,
    new SignOptions("command", "machine-17", Encoding.UTF8.GetBytes("start:port-csharp")) { Now = managedNow });

// Self-check of the managed packet against a realm holding the first snapshot of the vectors.
var policy = trust.GetProperty("policy");
var realm = new TrustRealm(trust.GetProperty("realm").GetString()!,
    policy.GetProperty("authorities").EnumerateArray().Select(a => new TrustAuthority(a.GetProperty("id").GetString()!, Convert.FromBase64String(Pad(a.GetProperty("publicKey").GetString()!)))),
    policy.GetProperty("threshold").GetInt32(), policy.GetProperty("maxAgeMs").GetInt64(), policy.GetProperty("minSequence").GetInt64());
var first = trust.GetProperty("steps")[0];
var applied = realm.ApplySnapshot(first.GetProperty("tokens").EnumerateArray().Select(t => t.GetString()).ToList(), first.GetProperty("now").GetInt64());
var managedSelf = realm.VerifyManagedPacket(managedToken, managedExpected, managedNow);
Console.WriteLine($"Managed packet self-check: snapshot {applied.Status}/{applied.Reason}, packet {managedSelf.Status}/{managedSelf.Reason}");

var outPath = args.Length > 0 ? args[0]
    : Path.Combine(Directory.GetParent(Path.GetDirectoryName(vectorsPath)!)!.Parent!.FullName, "ports", "csharp", "out", "port-output.json");
Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);
using (var stream = File.Create(outPath))
using (var w = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
{
    void WriteExpected(Expected e)
    {
        w.WriteStartObject("expected");
        w.WriteString("subject", e.Subject); w.WriteString("role", e.Role);
        w.WriteString("purpose", e.Purpose); w.WriteString("audience", e.Audience);
        w.WriteEndObject();
    }
    w.WriteStartObject();
    w.WriteString("language", "csharp");
    w.WriteStartObject("conformance"); w.WriteNumber("passed", report.Passed); w.WriteNumber("failed", report.Failed); w.WriteEndObject();
    w.WriteStartObject("ed25519"); w.WriteStartArray("signing"); foreach (var t in report.SigningTokens) w.WriteStringValue(t); w.WriteEndArray(); w.WriteEndObject();
    w.WriteStartObject("mldsa65");
    w.WriteString("id", pq.Id); w.WriteString("role", pq.Role); w.WriteString("publicKey", pq.PublicKeyBase64Url);
    w.WriteString("token", pqToken); WriteExpected(pqExpected); w.WriteNumber("now", T);
    w.WriteEndObject();
    w.WriteStartObject("composite");
    w.WriteString("id", both.Id); w.WriteString("role", both.Role); w.WriteString("publicKey", both.PublicKeyBase64Url);
    w.WriteString("token", cToken); WriteExpected(cExpected); w.WriteNumber("now", T);
    w.WriteEndObject();
    w.WriteStartObject("managed");
    w.WriteString("token", managedToken); WriteExpected(managedExpected); w.WriteNumber("now", managedNow);
    w.WriteEndObject();
    w.WriteEndObject();
}
Console.WriteLine("Written: " + outPath);
return report.Failed == 0 && report.Cases.Count == declared && report.Cases.Count == 91 && pqSelf.IsAccepted && cSelf.IsAccepted
    && managedSelf.IsAccepted ? 0 : 1;
