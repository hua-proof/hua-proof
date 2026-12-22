// Verification of an exported traceability journal and of its signed checkpoint (reference: library/JOURNAL.md).
// The port verifies a journal produced by the reference; it does not write one.
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace HuaProof;

/// <summary>
/// One of three states: "intact" (matches the signed checkpoint), "broken" (alteration proven, Seq gives the line)
/// or "not_evaluated" (nothing trustworthy to compare with).
/// </summary>
public sealed record JournalState(string Status, string Reason, long? Seq = null, long? Entries = null, long? Head = null,
    long? SealedThrough = null, string? Signer = null);

/// <summary>A signed statement of the journal holder about the end of the journal at one moment.</summary>
public sealed record JournalCheckpoint(string Id, long Seq, string Hash, long At, string Signer, string Kid)
{
    internal byte[] Signed { get; init; } = Array.Empty<byte>();
    internal byte[] Signature { get; init; } = Array.Empty<byte>();
}

public static class Journal
{
    private const string Format = "hua-proof-journal-v1", CheckpointFormat = "hua-proof-checkpoint-v1";
    private const int MaxExport = 1_000_000;
    private const double MaxSafeInteger = 9_007_199_254_740_991d;
    private static readonly HashSet<string> Kinds = new(StringComparer.Ordinal) { "packet", "managed", "agile", "media", "artifact",
        "enrollment-endorsement", "enrollment-possession", "device-binding", "quorum-document", "proof" };
    private static readonly HashSet<string> Statuses = new(StringComparer.Ordinal) { "accepted", "refused", "not_established", "issued" };

    private static string Sha(string text) => B64.Sha256(Encoding.UTF8.GetBytes(text));
    private static string Genesis(string id) => Sha("[\"" + Format + "\",\"genesis\",\"" + id + "\"]");

    private static bool Word(string s, int min, int max, Func<char, bool> ok) => s.Length >= min && s.Length <= max && s.All(ok);
    private static bool IsUrlChar(char c) => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-';
    private static bool IsHash(string s) => Word(s, 43, 43, IsUrlChar);
    private static bool IsJournalId(string s) => Word(s, 32, 32, IsUrlChar);
    private static bool IsReason(string s) => Word(s, 1, 96, c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_');

    /// <summary>A JSON number that is a non-negative safe integer, like Number.isSafeInteger(x) &amp;&amp; x &gt;= 0.</summary>
    private static long? Natural(JsonElement? v)
    {
        if (v is not { ValueKind: JsonValueKind.Number } n || !n.TryGetDouble(out var d)) return null;
        return double.IsFinite(d) && Math.Truncate(d) == d && d >= 0 && d <= MaxSafeInteger ? (long)d : null;
    }
    private static string? Text(JsonElement? v, Func<string, bool> ok) =>
        v is { ValueKind: JsonValueKind.String } s && s.GetString() is { } text && ok(text) ? text : null;
    private static JsonElement? Get(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var v) ? v : null;

    private sealed record Line(long Seq, long At, long Profile, string Direction, string Kind, string Subject, string Role, string Purpose,
        string Audience, string Kid, string Status, string Reason, string Proof, string Prev, string Hash)
    {
        /// <summary>The hash covers every field, the format label and the hash of the previous line. Every string has
        /// been checked against a pattern made of characters that JSON never escapes.</summary>
        public string LineHash()
        {
            static string Q(string s) => "\"" + s + "\"";
            static string N(long v) => v.ToString(CultureInfo.InvariantCulture);
            return Sha("[" + string.Join(",", Q(Format), N(Seq), N(At), Q(Direction), Q(Kind), Q(Subject), Q(Role), Q(Purpose), Q(Audience),
                N(Profile), Q(Kid), Q(Status), Q(Reason), Q(Proof), Q(Prev)) + "]");
        }
    }

    private static Line? ReadLine(JsonElement e)
    {
        if (e.ValueKind != JsonValueKind.Object) return null;
        long? seq = Natural(Get(e, "seq")), at = Natural(Get(e, "at")), profile = Natural(Get(e, "profile"));
        string? direction = Text(Get(e, "direction"), s => s is "received" or "issued"), kind = Text(Get(e, "kind"), Kinds.Contains),
            subject = Text(Get(e, "subject"), Rules.IsIdentifier), role = Text(Get(e, "role"), Rules.IsRole),
            purpose = Text(Get(e, "purpose"), Rules.IsIdentifier), audience = Text(Get(e, "audience"), Rules.IsIdentifier),
            kid = Text(Get(e, "kid"), IsHash), status = Text(Get(e, "status"), Statuses.Contains), reason = Text(Get(e, "reason"), IsReason),
            proof = Text(Get(e, "proof"), IsHash), prev = Text(Get(e, "prev"), IsHash), hash = Text(Get(e, "hash"), IsHash);
        if (seq is null || at is null || profile is not (1 or 2 or 3) || direction is null || kind is null || subject is null || role is null ||
            purpose is null || audience is null || kid is null || status is null || reason is null || proof is null || prev is null ||
            hash is null || (status == "issued") != (direction == "issued")) return null;
        return new Line(seq.Value, at.Value, profile.Value, direction, kind, subject, role, purpose, audience, kid, status, reason, proof, prev, hash);
    }

    private static JsonDocument? TryParse(ReadOnlySpan<byte> utf8)
    {
        try { return JsonDocument.Parse(utf8.ToArray()); } catch (JsonException) { return null; }
    }

    /// <summary>Strict reading of a checkpoint; null for anything that is not exactly canonical. The signature is not verified.</summary>
    public static JournalCheckpoint? TryReadCheckpoint(string? token)
    {
        if (token is null || token.Length > 2048) return null;
        var parts = token.Split('.');
        if (parts.Length != 3) return null;
        if (B64.TryCanonical(parts[0], 1, 256) is not { } headerBytes) return null;
        using var header = TryParse(headerBytes);
        if (header is null || Text(Get(header.RootElement, "kid"), IsHash) is not { } kid || B64.TryCanonical(kid, 32, 32) is null) return null;
        if (parts[0] != B64.Encode(Encoding.UTF8.GetBytes("{\"alg\":\"Ed25519\",\"typ\":\"" + CheckpointFormat + "\",\"kid\":\"" + kid + "\"}"))) return null;
        if (B64.TryCanonical(parts[1], 1, 1024) is not { } payloadBytes) return null;
        using var payload = TryParse(payloadBytes);
        if (payload is null || payload.RootElement.ValueKind != JsonValueKind.Array || payload.RootElement.GetArrayLength() != 6) return null;
        var list = payload.RootElement.EnumerateArray().ToArray();
        long? version = Natural(list[0]), seq = Natural(list[2]), at = Natural(list[4]);
        string? id = Text(list[1], IsJournalId), hash = Text(list[3], IsHash), signer = Text(list[5], Rules.IsIdentifier);
        if (version != 1 || seq is null || at is null || id is null || hash is null || signer is null) return null;
        var canonical = string.Create(CultureInfo.InvariantCulture, $"[1,\"{id}\",{seq.Value},\"{hash}\",{at.Value},\"{signer}\"]");
        if (parts[1] != B64.Encode(Encoding.UTF8.GetBytes(canonical))) return null;
        if (B64.TryCanonical(parts[2], 64, 64) is not { } signature) return null;
        return new JournalCheckpoint(id, seq.Value, hash, at.Value, signer, kid)
        { Signed = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Signature = signature };
    }

    private static JournalCheckpoint? Trusted(string token, byte[]? publicKey)
    {
        var seal = TryReadCheckpoint(token);
        if (seal is null || publicKey is null || publicKey.Length != 32 || !Ed25519Identity.IsStrongPublicKey(publicKey)) return null;
        return seal.Kid == B64.Sha256(publicKey) && Ed25519Identity.VerifyRaw(publicKey, seal.Signed, seal.Signature) ? seal : null;
    }

    private static (long Seq, string Hash)? Point(JsonElement? v) =>
        v is { } p && Natural(Get(p, "seq")) is { } seq && Text(Get(p, "hash"), IsHash) is { } hash ? (seq, hash) : null;

    private sealed class Broken(string reason, long seq) : Exception
    {
        public string Reason { get; } = reason;
        public long Seq { get; } = seq;
    }
    private static void Check(bool ok, string reason, long seq) { if (!ok) throw new Broken(reason, seq); }

    /// <summary>
    /// Verifies the JSON export of a journal. <paramref name="checkpoint"/> may be null; <paramref name="publicKey"/> is
    /// the raw 32-byte Ed25519 key of the journal holder, obtained through an independent channel.
    /// Throws ArgumentException when the input is not a journal export at all.
    /// </summary>
    public static JournalState VerifyExport(string exportedJson, string? checkpoint = null, byte[]? publicKey = null)
    {
        ArgumentNullException.ThrowIfNull(exportedJson);
        using var document = TryParse(Encoding.UTF8.GetBytes(exportedJson));
        var root = document?.RootElement ?? default;
        if (document is null || root.ValueKind != JsonValueKind.Object || Text(Get(root, "format"), s => s == Format) is null ||
            Text(Get(root, "id"), IsJournalId) is not { } id || Point(Get(root, "base")) is not { } origin || Point(Get(root, "head")) is not { } head ||
            Get(root, "entries") is not { ValueKind: JsonValueKind.Array } entries || entries.GetArrayLength() > MaxExport)
            throw new ArgumentException("invalid journal export", nameof(exportedJson));
        var seal = checkpoint is null ? null : Trusted(checkpoint, publicKey);
        var untrusted = checkpoint is not null && seal is null;
        long seq = origin.Seq, at = 0, count = 0;
        var prev = origin.Hash;
        try
        {
            Check(origin.Seq > 0 || origin.Hash == Genesis(id), "genesis_mismatch", 0);
            foreach (var raw in entries.EnumerateArray())
            {
                var line = ReadLine(raw);
                Check(line is not null, "line_malformed", seq + 1);
                Check(line!.Seq == seq + 1, "sequence_gap", seq + 1);
                Check(line.Prev == prev, "chain_link_mismatch", line.Seq);
                Check(line.At >= at, "time_reversed", line.Seq);
                Check(line.LineHash() == line.Hash, "line_altered", line.Seq);
                Check(seal is null || seal.Id != id || line.Seq != seal.Seq || line.Hash == seal.Hash, "checkpoint_mismatch", line.Seq);
                (seq, prev, at, count) = (line.Seq, line.Hash, line.At, count + 1);
            }
            Check(head.Seq == seq && head.Hash == prev, "head_mismatch", seq);
            if (seal is not null)
            {
                Check(seal.Id == id, "checkpoint_for_another_journal", seal.Seq);
                Check(seal.Seq <= seq, "truncated_after_checkpoint", seq);
                Check(seal.Seq != origin.Seq || seal.Hash == origin.Hash, "checkpoint_mismatch", seal.Seq);
            }
        }
        catch (Broken broken) { return new JournalState("broken", broken.Reason, Seq: broken.Seq); }
        if (untrusted) return new JournalState("not_evaluated", "checkpoint_signature_invalid", Entries: count, Head: seq);
        if (seal is null) return new JournalState("not_evaluated", "no_checkpoint", Entries: count, Head: seq);
        if (seal.Seq < origin.Seq) return new JournalState("not_evaluated", "checkpoint_before_retained_history", Entries: count, Head: seq);
        return new JournalState("intact", "matches_checkpoint", Entries: count, Head: seq, SealedThrough: seal.Seq, Signer: seal.Signer);
    }
}
