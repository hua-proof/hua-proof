using System.Text;
using System.Text.Json;
using Xunit;

namespace HuaProof.Tests;

/// <summary>The traceability journal exported by the reference is verified here with the same three states.</summary>
public sealed class JournalTests
{
    private static readonly JsonElement Vectors = Load();

    private static JsonElement Load()
    {
        // Next to the conformance vectors, which the suite knows how to find from the source tree.
        var path = Path.Combine(Path.GetDirectoryName(HuaProof.Conformance.ConformanceSuite.FindVectors())!, "journal-v1.json");
        return JsonDocument.Parse(File.ReadAllText(path)).RootElement;
    }

    private static byte[] Raw(string base64Url) =>
        Convert.FromBase64String(base64Url.Replace('-', '+').Replace('_', '/') + new string('=', (4 - base64Url.Length % 4) % 4));
    private static long? Number(JsonElement e, string name) => e.TryGetProperty(name, out var v) ? v.GetInt64() : null;
    private static string? Text(JsonElement e, string name) => e.TryGetProperty(name, out var v) ? v.GetString() : null;

    [Fact]
    public void Every_reference_case_gets_the_same_verdict()
    {
        var cases = Vectors.GetProperty("cases").EnumerateArray().ToList();
        Assert.True(cases.Count >= 31);
        var seen = new HashSet<string>();
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString();
            var key = c.GetProperty("publicKey").ValueKind == JsonValueKind.String ? Raw(c.GetProperty("publicKey").GetString()!) : null;
            var got = Journal.VerifyExport(c.GetProperty("export").GetRawText(), c.GetProperty("checkpoint").GetString(), key);
            var e = c.GetProperty("expected");
            var want = new JournalState(Text(e, "status")!, Text(e, "reason")!, Number(e, "seq"), Number(e, "entries"), Number(e, "head"),
                Number(e, "sealedThrough"), Text(e, "signer"));
            Assert.True(want == got, name + ": got " + got + ", want " + want);
            seen.Add(got.Status + " " + got.Reason);
        }
        foreach (var state in new[] { "intact matches_checkpoint", "not_evaluated no_checkpoint", "not_evaluated checkpoint_signature_invalid",
            "not_evaluated checkpoint_before_retained_history", "broken line_altered", "broken sequence_gap", "broken chain_link_mismatch",
            "broken time_reversed", "broken line_malformed", "broken head_mismatch", "broken genesis_mismatch", "broken checkpoint_mismatch",
            "broken truncated_after_checkpoint", "broken checkpoint_for_another_journal" })
            Assert.Contains(state, seen);
    }

    [Fact]
    public void Invalid_exports_throw()
    {
        var invalid = Vectors.GetProperty("invalid").EnumerateArray().ToList();
        Assert.True(invalid.Count >= 5);
        foreach (var c in invalid) Assert.Throws<ArgumentException>(() => Journal.VerifyExport(c.GetProperty("export").GetRawText()));
        Assert.Throws<ArgumentException>(() => Journal.VerifyExport("{"));
    }

    [Fact]
    public void Checkpoint_is_read_strictly()
    {
        var token = Vectors.GetProperty("checkpoint").GetProperty("token").GetString()!;
        var f = Vectors.GetProperty("checkpoint").GetProperty("fields");
        var seen = Journal.TryReadCheckpoint(token);
        Assert.Equal(new JournalCheckpoint(Text(f, "id")!, Number(f, "seq")!.Value, Text(f, "hash")!, Number(f, "at")!.Value, Text(f, "signer")!,
            Text(f, "kid")!).ToString(), seen!.ToString());
        var parts = token.Split('.');
        var shortPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes("[1]")).TrimEnd('=');
        foreach (var bad in new[] { "", "a.b", token + "A", token[1..], token + ".x", parts[0] + "." + shortPayload + "." + parts[2], null })
            Assert.Null(Journal.TryReadCheckpoint(bad));
    }
}
