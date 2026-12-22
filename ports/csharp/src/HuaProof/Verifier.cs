using System.Text;
using System.Text.Json;

namespace HuaProof;

/// <summary>managedAudience() of trust.mjs.</summary>
public static class ManagedAudience
{
    /// <summary>"managed-v1:" + base64url(SHA-256(JSON.stringify([realm, audience]))).</summary>
    public static string Of(string realm, string audience)
    {
        Rules.Identifier(realm, "identifier");
        Rules.Identifier(audience, "identifier");
        var json = "[" + JsJson.Quote(realm) + "," + JsJson.Quote(audience) + "]";
        return "managed-v1:" + B64.Sha256(Encoding.UTF8.GetBytes(json));
    }
}

/// <summary>
/// Monotonic decision clock and replay receipts, with the semantics of store.mjs clock() and consume().
/// Not thread-safe by itself: owners call it under their lock.
/// </summary>
internal sealed class ReplayState
{
    private long? _seen;
    private readonly Dictionary<(string Subject, string Audience, string Id), long> _receipts = new();

    public long? Seen => _seen;
    public int Count => _receipts.Count;

    /// <summary>
    /// A backward step of at most 30 s is evaluated at the latest time already observed (it can only make
    /// proofs older); a larger rewind is refused as tampering, with an exception and no state change.
    /// </summary>
    public long Clock(long now)
    {
        Rules.Millis(now);
        if (_seen is long seen && now < seen)
        {
            if (seen - now > Limits.ClockSlackMs) throw new InvalidOperationException("verification clock moved backwards");
            return seen;
        }
        _seen = now;
        return now;
    }

    /// <summary>Purges receipts whose expiry is &lt;= now, then records (subject, audience, id). False if already present.</summary>
    public bool Consume(Proof p, long now)
    {
        if (_receipts.Count > 0)
        {
            List<(string, string, string)>? stale = null;
            foreach (var kv in _receipts) if (kv.Value <= now) (stale ??= new()).Add(kv.Key);
            if (stale is not null) foreach (var k in stale) _receipts.Remove(k);
        }
        return _receipts.TryAdd((p.Subject, p.Audience, p.Id), p.ExpiresAt);
    }

    public void Write(Utf8JsonWriter w)
    {
        if (_seen is long s) w.WriteNumber("clock", s); else w.WriteNull("clock");
        w.WriteStartArray("receipts");
        foreach (var kv in _receipts.OrderBy(k => k.Key.Subject, StringComparer.Ordinal)
                     .ThenBy(k => k.Key.Audience, StringComparer.Ordinal).ThenBy(k => k.Key.Id, StringComparer.Ordinal))
        {
            w.WriteStartObject();
            w.WriteString("subject", kv.Key.Subject);
            w.WriteString("audience", kv.Key.Audience);
            w.WriteString("id", kv.Key.Id);
            w.WriteNumber("expiresAt", kv.Value);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    public void Read(JsonElement root)
    {
        var clock = StateJson.Prop(root, "clock");
        _seen = clock.ValueKind == JsonValueKind.Null ? null : StateJson.Millis(clock, "clock");
        foreach (var r in StateJson.Array(StateJson.Prop(root, "receipts"), "receipts"))
        {
            StateJson.ExactKeys(r, "receipt", "subject", "audience", "id", "expiresAt");
            var subject = Rules.Identifier(StateJson.Str(StateJson.Prop(r, "subject"), "subject"), "receipt subject");
            var audience = Rules.Identifier(StateJson.Str(StateJson.Prop(r, "audience"), "audience"), "receipt audience");
            var id = StateJson.Str(StateJson.Prop(r, "id"), "id");
            B64.Canonical(id, 24, 24, "receipt id");
            var exp = StateJson.Millis(StateJson.Prop(r, "expiresAt"), "expiresAt");
            if (!_receipts.TryAdd((subject, audience, id), exp)) throw new ArgumentException("duplicate receipt in state");
        }
    }
}

/// <summary>
/// Stateful profile 1 verifier: pinned keys, replay receipts and a monotonic clock (verifyPacket of
/// proof.mjs). Accepting a proof consumes it; a second delivery is refused/already_received.
/// All public members are thread-safe.
/// </summary>
public sealed class Verifier
{
    private const string Format = "hua-proof/verifier";
    private readonly object _gate = new();
    private readonly Dictionary<string, PinRecord> _byKid = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _kidById = new(StringComparer.Ordinal);
    private readonly ReplayState _replay = new();

    /// <summary>
    /// Pins a raw 32-byte Ed25519 public key for (id, role). One key per identifier and one identifier per
    /// key. Returns the key fingerprint (kid). Throws ArgumentException on misuse.
    /// </summary>
    public string Pin(string id, string role, byte[] publicKey, bool active = true)
        => PinCore(id, role, Ed25519Identity.RequireValidPublicKey(publicKey, nameof(publicKey)), active);

    private string PinCore(string id, string role, byte[] raw, bool active)
    {
        Rules.Identifier(id, "identifier");
        Rules.Role(role);
        if (raw.Length != 32) throw new ArgumentException("invalid Ed25519 key length", nameof(raw));
        var kid = B64.Sha256(raw);
        lock (_gate)
        {
            if (_kidById.ContainsKey(id)) throw new ArgumentException("identifier already pinned", nameof(id));
            if (_byKid.ContainsKey(kid)) throw new ArgumentException("key already pinned", nameof(raw));
            _byKid[kid] = new PinRecord(id, role, raw, active);
            _kidById[id] = kid;
        }
        return kid;
    }

    /// <summary>Marks the identifier's key inactive (later proofs: refused/inactive_signer). True if it changed.</summary>
    public bool Revoke(string id)
    {
        Rules.Identifier(id, "identifier");
        lock (_gate)
        {
            if (!_kidById.TryGetValue(id, out var kid)) return false;
            var pin = _byKid[kid];
            if (!pin.Active) return false;
            _byKid[kid] = pin with { Active = false };
            return true;
        }
    }

    /// <summary>
    /// Verifies a v1 packet at decision time <paramref name="now"/> (ms since the epoch). Hostile tokens give a
    /// verdict; an invalid expectation or time, or a clock rewind of more than 30 s, throws.
    /// </summary>
    public Verdict VerifyPacket(string? token, Expected expected, long now)
    {
        ArgumentNullException.ThrowIfNull(expected);
        expected.Validate();
        Rules.Millis(now);
        lock (_gate)
        {
            now = _replay.Clock(now);
            var v = Packet.Inspect(k => _byKid.TryGetValue(k, out var p) ? p : null, token, expected, now);
            if (v.Status != Status.Accepted) return v;
            if (!_replay.Consume(v.Proof!, now)) return Verdict.Refused("already_received");
            return Verdict.Accepted("verified", v.Proof);
        }
    }

    /// <summary>Exports pins, receipts and clock as JSON. Store it privately and atomically.</summary>
    public string ExportState()
    {
        lock (_gate)
        {
            return StateJson.Write(w =>
            {
                w.WriteString("format", Format);
                w.WriteNumber("version", 1);
                w.WriteStartArray("pins");
                foreach (var p in _byKid.Values.OrderBy(p => p.Id, StringComparer.Ordinal))
                {
                    w.WriteStartObject();
                    w.WriteString("id", p.Id);
                    w.WriteString("role", p.Role);
                    w.WriteString("publicKey", B64.Encode(p.Raw));
                    w.WriteBoolean("active", p.Active);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                _replay.Write(w);
            });
        }
    }

    /// <summary>Rebuilds a verifier from <see cref="ExportState"/>. Throws ArgumentException on any invalid content.</summary>
    public static Verifier ImportState(string json)
    {
        using var doc = StateJson.Parse(json);
        var root = doc.RootElement;
        StateJson.ExactKeys(root, "verifier state", "format", "version", "pins", "clock", "receipts");
        if (StateJson.Str(StateJson.Prop(root, "format"), "format") != Format) throw new ArgumentException("not a verifier state");
        if (StateJson.Millis(StateJson.Prop(root, "version"), "version") != 1) throw new ArgumentException("unsupported state version");
        var v = new Verifier();
        foreach (var p in StateJson.Array(StateJson.Prop(root, "pins"), "pins"))
        {
            StateJson.ExactKeys(p, "pin", "id", "role", "publicKey", "active");
            var raw = B64.Canonical(StateJson.Str(StateJson.Prop(p, "publicKey"), "publicKey"), 32, 32, "publicKey");
            var active = StateJson.Prop(p, "active");
            if (active.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw new ArgumentException("invalid active flag");
            // A weak key kept by an older state is restored as is but can never verify (refused/invalid_signature,
            // exactly like a weak key stored by an older release of the reference).
            v.PinCore(StateJson.Str(StateJson.Prop(p, "id"), "id"), StateJson.Str(StateJson.Prop(p, "role"), "role"), raw, active.GetBoolean());
        }
        v._replay.Read(root);
        return v;
    }
}

/// <summary>Strict JSON helpers for state import (System.Text.Json).</summary>
internal static class StateJson
{
    public static string Write(Action<Utf8JsonWriter> body)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
        {
            w.WriteStartObject();
            body(w);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public static JsonDocument Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        try { return JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 }); }
        catch (JsonException e) { throw new ArgumentException("state is not valid JSON", nameof(json), e); }
    }

    public static void ExactKeys(JsonElement e, string label, params string[] keys)
    {
        if (e.ValueKind != JsonValueKind.Object) throw new ArgumentException("invalid " + label);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in e.EnumerateObject())
            if (!keys.Contains(p.Name, StringComparer.Ordinal) || !seen.Add(p.Name)) throw new ArgumentException("unexpected field in " + label + ": " + p.Name);
        if (seen.Count != keys.Length) throw new ArgumentException("missing field in " + label);
    }

    public static JsonElement Prop(JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v : throw new ArgumentException("missing field " + name);

    public static string Str(JsonElement e, string label)
        => e.ValueKind == JsonValueKind.String ? e.GetString()! : throw new ArgumentException("invalid " + label);

    public static string? NullableStr(JsonElement e, string label)
        => e.ValueKind == JsonValueKind.Null ? null : Str(e, label);

    public static long Millis(JsonElement e, string label)
    {
        if (e.ValueKind != JsonValueKind.Number || !e.TryGetInt64(out var v) || !Rules.IsMillis(v)
            || e.GetRawText() != v.ToString(System.Globalization.CultureInfo.InvariantCulture))
            throw new ArgumentException("invalid " + label);
        return v;
    }

    public static IEnumerable<JsonElement> Array(JsonElement e, string label)
        => e.ValueKind == JsonValueKind.Array ? e.EnumerateArray() : throw new ArgumentException("invalid " + label);

    /// <summary>Converts a JsonElement into the JSON.parse model, to reuse the wire validators.</summary>
    public static JsValue ToJs(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Null => JsNull.Instance,
        JsonValueKind.True => new JsBool(true),
        JsonValueKind.False => new JsBool(false),
        JsonValueKind.Number => new JsNumber(e.GetRawText()),
        JsonValueKind.String => new JsString(e.GetString()!),
        JsonValueKind.Array => ToJsArray(e),
        _ => throw new ArgumentException("unexpected JSON value in state"),
    };

    private static JsArray ToJsArray(JsonElement e)
    {
        var a = new JsArray();
        foreach (var x in e.EnumerateArray()) a.Items.Add(ToJs(x));
        return a;
    }
}
