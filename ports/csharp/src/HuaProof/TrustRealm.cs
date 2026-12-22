using System.Text;
using System.Text.Json;

namespace HuaProof;

/// <summary>An authority of a trust realm: identifier and raw 32-byte Ed25519 public key.</summary>
public sealed record TrustAuthority(string Id, byte[] PublicKey);

/// <summary>One entry of a trust snapshot: [id, role, publicKey (base64url), issuer or null].</summary>
public sealed record TrustEntry(string Id, string Role, string PublicKey, string? Issuer);

/// <summary>The current accepted snapshot (bodySnapshot of trust.mjs).</summary>
public sealed record TrustSnapshot(
    string Realm, long Sequence, long IssuedAt, long ExpiresAt,
    IReadOnlyList<TrustEntry> Entries, IReadOnlyList<string> Closed, string Digest);

/// <summary>
/// Distributed trust (profile 1, library/TRUST-MANAGED.md): applies quorum-signed snapshots with every
/// history rule of commitSnapshot, and verifies managed packets against the current snapshot. Apply and
/// verify share one monotonic clock and one replay record, like the reference store. Thread-safe.
/// </summary>
public sealed class TrustRealm
{
    private const string Purpose = "distributed-trust-snapshot-v1";
    private const string Format = "hua-proof/trust-realm";

    private readonly object _gate = new();
    private readonly ReplayState _replay = new();
    // policy (makeConfig): authorities sorted by id, as [id, base64url key]
    private readonly List<(string Id, string Key)> _authorities;
    private readonly Dictionary<string, PinRecord> _authorityPins = new(StringComparer.Ordinal);
    // history (store tables trust_actors, trust_authorities_seen, trust_closed_subjects, trust_key_history)
    private readonly Dictionary<string, (string Role, string? Issuer, string LastKey)> _subjects = new(StringComparer.Ordinal);
    private readonly HashSet<(string Id, string Key)> _authoritiesSeen = new();
    private readonly HashSet<string> _closed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string Subject, bool Retired)> _keyHistory = new(StringComparer.Ordinal);
    private TrustSnapshot? _snapshot;

    public string Realm { get; }
    public int Threshold { get; }
    public long MaxAgeMs { get; }
    public long MinSequence { get; }

    /// <summary>
    /// configureTrustRealm(): realm, authorities (at most 7, distinct identifiers and keys), threshold
    /// (1..authorities), maxAgeMs (1 000..1 800 000), minSequence (1..2^53-1). Misuse throws ArgumentException.
    /// </summary>
    public TrustRealm(string realm, IEnumerable<TrustAuthority> authorities, int threshold = 2, long maxAgeMs = 900_000, long minSequence = 1)
    {
        Realm = Rules.Identifier(realm, "realm");
        ArgumentNullException.ThrowIfNull(authorities);
        var list = authorities.ToList();
        if (list.Count > Limits.MaxAuthorities) throw new ArgumentException("invalid authority roster", nameof(authorities));
        _authorities = list.Select(a =>
        {
            ArgumentNullException.ThrowIfNull(a);
            return (Rules.Identifier(a.Id, "identifier"), B64.Encode(Ed25519Identity.RequireValidPublicKey(a.PublicKey, "publicKey")));
        }).OrderBy(x => x.Item1, StringComparer.Ordinal).ToList();
        if (threshold < 1 || threshold > _authorities.Count) throw new ArgumentException("invalid threshold", nameof(threshold));
        if (_authorities.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() != _authorities.Count ||
            _authorities.Select(x => x.Key).Distinct(StringComparer.Ordinal).Count() != _authorities.Count)
            throw new ArgumentException("authority roles must use distinct identities and keys", nameof(authorities));
        if (minSequence < 1 || minSequence > Limits.MaxSafeInteger) throw new ArgumentException("invalid sequence floor", nameof(minSequence));
        if (maxAgeMs < 1000 || maxAgeMs > 1_800_000) throw new ArgumentException("invalid maximum trust document age", nameof(maxAgeMs));
        Threshold = threshold; MaxAgeMs = maxAgeMs; MinSequence = minSequence;
        foreach (var (id, key) in _authorities)
        {
            var raw = B64.TryCanonical(key, 32, 32)!;
            _authorityPins[B64.Sha256(raw)] = new PinRecord(id, "service", raw, true);
            _authoritiesSeen.Add((id, key));
        }
    }

    /// <summary>
    /// Digest of the policy, identical to the value returned by the reference configureTrustRealm():
    /// SHA-256 of JSON.stringify({a,r,threshold,recoveryThreshold,minSequence,maxAgeMs}).
    /// </summary>
    public string ConfigDigest
    {
        get
        {
            var sb = new StringBuilder("{\"a\":[");
            for (int i = 0; i < _authorities.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append('[').Append(JsJson.Quote(_authorities[i].Id)).Append(',').Append(JsJson.Quote(_authorities[i].Key)).Append(']');
            }
            sb.Append("],\"r\":[],\"threshold\":").Append(Threshold).Append(",\"recoveryThreshold\":0,\"minSequence\":")
              .Append(MinSequence).Append(",\"maxAgeMs\":").Append(MaxAgeMs).Append('}');
            return B64.Sha256(Encoding.UTF8.GetBytes(sb.ToString()));
        }
    }

    /// <summary>The current snapshot, or null before the first accepted one.</summary>
    public TrustSnapshot? Snapshot { get { lock (_gate) return _snapshot; } }

    /// <summary>
    /// applyTrustSnapshot(): applies quorum-signed snapshot tokens at decision time <paramref name="now"/>.
    /// Hostile tokens give a verdict; an invalid time or a clock rewind of more than 30 s throws.
    /// </summary>
    public Verdict ApplySnapshot(IReadOnlyList<string?>? tokens, long now)
    {
        Rules.Millis(now);
        lock (_gate)
        {
            now = _replay.Clock(now);
            return Commit(tokens, now);
        }
    }

    /// <summary>
    /// verifyManagedPacket(): verifies a packet signed for ManagedAudience(Realm, expected.Audience) by an
    /// entry of the current, fresh snapshot, then consumes it. <paramref name="minSequence"/> optionally
    /// raises the required snapshot sequence for this call.
    /// </summary>
    public Verdict VerifyManagedPacket(string? token, Expected expected, long now, long? minSequence = null)
    {
        ArgumentNullException.ThrowIfNull(expected);
        expected.Validate();
        Rules.Millis(now);
        if (minSequence is long ms && (ms < 1 || ms > Limits.MaxSafeInteger)) throw new ArgumentException("invalid sequence floor", nameof(minSequence));
        lock (_gate)
        {
            now = _replay.Clock(now);
            var v = AssessManaged(token, expected, now, minSequence ?? 1);
            if (v.Status != Status.Accepted) return v;
            if (!_replay.Consume(v.Proof!, now)) return Verdict.Refused("already_received");
            return Verdict.Accepted("verified_with_fresh_trust", v.Proof! with { Audience = expected.Audience });
        }
    }

    // ---- trustState / assessManaged ---------------------------------------------------------------

    private Verdict? TrustState(long now, long minSequence)
    {
        var s = _snapshot;
        if (s is null || s.Sequence < Math.Max(MinSequence, minSequence) || s.IssuedAt > now || s.ExpiresAt <= now)
            return Verdict.NotEstablished("trust_state_missing_or_stale");
        return null;
    }

    private Verdict AssessManaged(string? token, Expected expected, long now, long minSequence)
    {
        var stale = TrustState(now, minSequence);
        if (stale is not null) return stale;
        var map = new Dictionary<string, PinRecord>(StringComparer.Ordinal);
        foreach (var e in _snapshot!.Entries)
        {
            var raw = B64.TryCanonical(e.PublicKey, 32, 32)!;
            // A weak key kept by an older state is never a usable pin (unknown signer, never an exception).
            if (!Ed25519Identity.IsStrongPublicKey(raw)) continue;
            map[B64.Sha256(raw)] = new PinRecord(e.Id, e.Role, raw, true);
        }
        return Packet.Inspect(k => map.TryGetValue(k, out var p) ? p : null, token,
            new Expected(expected.Subject, expected.Role, expected.Purpose, ManagedAudience.Of(Realm, expected.Audience)), now);
    }

    // ---- signedByRoster ----------------------------------------------------------------------------

    private sealed record Quorum(Verdict? Failure, byte[]? Body, Proof? First);

    private Quorum SignedByRoster(IReadOnlyList<string?>? tokens, long now)
    {
        if (tokens is null || tokens.Count < Threshold || tokens.Count > Limits.MaxAuthorities || Threshold < 1)
            return new Quorum(Verdict.NotEstablished("insufficient_authority_signatures"), null, null);
        var subjects = new HashSet<string>(StringComparer.Ordinal);
        byte[]? body = null; Proof? first = null;
        foreach (var token in tokens)
        {
            // kid=JSON.parse(canonicalB64(h,1,256).toString('utf8')).kid, h=token.split('.',1)[0]
            if (token is null || token.Length > Limits.MaxPacket) return Fail(Verdict.Refused("malformed_authority_proof"));
            int dot = token.IndexOf('.');
            var h = dot < 0 ? token : token[..dot];
            var headerBytes = B64.TryCanonical(h, 1, 256);
            if (headerBytes is null) return Fail(Verdict.Refused("malformed_authority_proof"));
            var parsed = JsJson.TryParseUtf8(headerBytes);
            if (parsed is null or JsNull) return Fail(Verdict.Refused("malformed_authority_proof")); // parse error, or null.kid
            string? kid = parsed is JsObject o && o.Props.TryGetValue("kid", out var k) && k is JsString ks ? ks.Value : null;
            if (kid is null || !_authorityPins.TryGetValue(kid, out var actor)) return Fail(Verdict.Refused("unapproved_authority"));
            var v = Packet.Inspect(x => _authorityPins.TryGetValue(x, out var p) ? p : null, token,
                new Expected(actor.Id, "service", Purpose, Realm), now);
            if (v.Status != Status.Accepted) return Fail(v);
            if (subjects.Contains(actor.Id)) return Fail(Verdict.Refused("duplicate_authority"));
            var proof = v.Proof!;
            if (body is not null && (!body.AsSpan().SequenceEqual(proof.Body) || first!.IssuedAt != proof.IssuedAt || first.ExpiresAt != proof.ExpiresAt))
                return Fail(Verdict.Refused("authority_payloads_disagree"));
            body = proof.Body; first ??= proof; subjects.Add(actor.Id);
        }
        if (subjects.Count < Threshold) return Fail(Verdict.NotEstablished("insufficient_authority_signatures"));
        return new Quorum(null, body, first);

        static Quorum Fail(Verdict v) => new(v, null, null);
    }

    // ---- bodySnapshot / rowsFromWire / closedSubjects ------------------------------------------------

    internal static TrustSnapshot? TryBodySnapshot(byte[] body)
    {
        if (JsJson.TryCanonicalUtf8(body) is not JsArray a || a.Items.Count != 7) return null;
        if (a.Items[0] is not JsNumber v0 || v0.SafeInteger != 1) return null;
        if (a.Items[1] is not JsString realm || !Rules.IsIdentifier(realm.Value)) return null;
        long? sequence = (a.Items[2] as JsNumber)?.SafeInteger, issuedAt = (a.Items[3] as JsNumber)?.SafeInteger, expiresAt = (a.Items[4] as JsNumber)?.SafeInteger;
        if (sequence is null || sequence < 1 || issuedAt is null || expiresAt is null) return null;
        long life = expiresAt.Value - issuedAt.Value;
        if (life < 1000 || life > 1_800_000) return null;
        var entries = TryRows(a.Items[5], requireStrongKeys: true);
        if (entries is null) return null;
        var closed = TryClosed(a.Items[6]);
        if (closed is null) return null;
        return new TrustSnapshot(realm.Value, sequence.Value, issuedAt.Value, expiresAt.Value, entries, closed, B64.Sha256(body));
    }

    internal static List<TrustEntry>? TryRows(JsValue values, bool requireStrongKeys)
    {
        if (values is not JsArray a || a.Items.Count > Limits.MaxTrustEntries) return null;
        string? prev = null;
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var known = new Dictionary<string, string>(StringComparer.Ordinal);
        var rows = new List<TrustEntry>();
        foreach (var item in a.Items)
        {
            if (item is not JsArray row || row.Items.Count != 4) return null;
            if (row.Items[0] is not JsString id || !Rules.IsIdentifier(id.Value)) return null;
            if (row.Items[1] is not JsString role || !Rules.IsRole(role.Value)) return null;
            if (row.Items[2] is not JsString key || B64.TryCanonical(key.Value, 32, 32) is not byte[] rawKey) return null;
            if (requireStrongKeys && !Ed25519Identity.IsStrongPublicKey(rawKey)) return null; // assertStrongEd25519
            string? issuer;
            if (row.Items[3] is JsNull) issuer = null;
            else if (row.Items[3] is JsString iss && Rules.IsIdentifier(iss.Value)) issuer = iss.Value;
            else return null;
            if ((prev is not null && string.CompareOrdinal(prev, id.Value) >= 0) || keys.Contains(key.Value)) return null;
            if (issuer == id.Value || (role.Value == "service" && issuer is not null)) return null;
            prev = id.Value; keys.Add(key.Value); known[id.Value] = role.Value;
            rows.Add(new TrustEntry(id.Value, role.Value, key.Value, issuer));
        }
        foreach (var r in rows)
            if (r.Issuer is not null && (!known.TryGetValue(r.Issuer, out var ir) || ir != "service")) return null;
        return rows;
    }

    internal static List<string>? TryClosed(JsValue values)
    {
        if (values is not JsArray a || a.Items.Count > Limits.MaxClosedSubjects) return null;
        string? prev = null;
        var list = new List<string>();
        foreach (var item in a.Items)
        {
            if (item is not JsString s || !Rules.IsIdentifier(s.Value)) return null;
            if (prev is not null && string.CompareOrdinal(prev, s.Value) >= 0) return null;
            prev = s.Value; list.Add(s.Value);
        }
        return list;
    }

    // ---- commitSnapshot ----------------------------------------------------------------------------

    private Verdict Commit(IReadOnlyList<string?>? tokens, long now)
    {
        var q = SignedByRoster(tokens, now);
        if (q.Failure is not null) return q.Failure;
        var s = TryBodySnapshot(q.Body!);
        if (s is null) return Verdict.Refused("invalid_trust_metadata");
        if (s.Realm != Realm || s.IssuedAt > now || s.ExpiresAt <= now || s.ExpiresAt - s.IssuedAt > MaxAgeMs ||
            s.IssuedAt != q.First!.IssuedAt || s.ExpiresAt != q.First.ExpiresAt)
            return Verdict.Refused("unacceptable_trust_validity");
        var old = _snapshot;
        if (s.Sequence < MinSequence || (old is not null && s.Sequence < old.Sequence)) return Verdict.Refused("trust_rollback");
        if (old is not null && s.Sequence == old.Sequence)
            return s.Digest == old.Digest
                ? new Verdict(Status.Accepted, "trust_already_current", Sequence: s.Sequence)
                : Verdict.Refused("conflicting_trust_sequence");
        if (old is not null && s.IssuedAt < old.IssuedAt) return Verdict.Refused("trust_issued_before_previous");
        var actors = new HashSet<string>(_authorities.Select(x => x.Id), StringComparer.Ordinal);
        var authorityKeys = new HashSet<string>(_authorities.Select(x => x.Key), StringComparer.Ordinal);
        var latest = new HashSet<string>(s.Entries.Select(x => x.PublicKey), StringComparer.Ordinal);
        var closed = new HashSet<string>(s.Closed, StringComparer.Ordinal);
        if (old is not null && old.Closed.Any(id => !closed.Contains(id))) return Verdict.Refused("closed_history_rollback");
        foreach (var e in s.Entries)
        {
            if (closed.Contains(e.Id) || _closed.Contains(e.Id)) return Verdict.Refused("trust_subject_permanently_closed");
            if (actors.Contains(e.Id) || authorityKeys.Contains(e.PublicKey) || WasAuthority(e.Id, e.PublicKey))
                return Verdict.Refused("authority_key_used_as_workload");
            if (_keyHistory.TryGetValue(e.PublicKey, out var owner) && (owner.Retired || owner.Subject != e.Id))
                return Verdict.Refused("retired_or_reassigned_trust_key");
            if (_subjects.TryGetValue(e.Id, out var known) && (known.Role != e.Role || known.Issuer != e.Issuer))
                return Verdict.Refused("trust_subject_changed_role_or_issuer");
        }
        // Every check passed: record history (all-or-nothing, nothing above mutates state).
        if (old is not null)
            foreach (var e in old.Entries)
                if (!latest.Contains(e.PublicKey) && _keyHistory.TryGetValue(e.PublicKey, out var h)) _keyHistory[e.PublicKey] = (h.Subject, true);
        foreach (var id in s.Closed) _closed.Add(id);
        foreach (var e in s.Entries)
        {
            _subjects[e.Id] = _subjects.TryGetValue(e.Id, out var prev) ? (prev.Role, prev.Issuer, e.PublicKey) : (e.Role, e.Issuer, e.PublicKey);
            _keyHistory.TryAdd(e.PublicKey, (e.Id, false));
        }
        _snapshot = s;
        return new Verdict(Status.Accepted, "trust_updated", Sequence: s.Sequence, ExpiresAt: s.ExpiresAt);
    }

    private bool WasAuthority(string id, string key)
    {
        foreach (var (aid, akey) in _authoritiesSeen) if (aid == id || akey == key) return true;
        return false;
    }

    // ---- persistence ------------------------------------------------------------------------------

    /// <summary>Exports policy, snapshot, history, receipts and clock as JSON. Store it privately and atomically.</summary>
    public string ExportState()
    {
        lock (_gate)
        {
            return StateJson.Write(w =>
            {
                w.WriteString("format", Format);
                w.WriteNumber("version", 1);
                w.WriteString("realm", Realm);
                w.WriteStartObject("policy");
                w.WriteStartArray("authorities");
                foreach (var (id, key) in _authorities) { w.WriteStartObject(); w.WriteString("id", id); w.WriteString("publicKey", key); w.WriteEndObject(); }
                w.WriteEndArray();
                w.WriteNumber("threshold", Threshold);
                w.WriteNumber("maxAgeMs", MaxAgeMs);
                w.WriteNumber("minSequence", MinSequence);
                w.WriteEndObject();
                if (_snapshot is null) w.WriteNull("snapshot");
                else
                {
                    var s = _snapshot;
                    w.WriteStartObject("snapshot");
                    w.WriteString("realm", s.Realm);
                    w.WriteNumber("sequence", s.Sequence);
                    w.WriteNumber("issuedAt", s.IssuedAt);
                    w.WriteNumber("expiresAt", s.ExpiresAt);
                    w.WriteStartArray("entries");
                    foreach (var e in s.Entries)
                    {
                        w.WriteStartArray(); w.WriteStringValue(e.Id); w.WriteStringValue(e.Role); w.WriteStringValue(e.PublicKey);
                        if (e.Issuer is null) w.WriteNullValue(); else w.WriteStringValue(e.Issuer);
                        w.WriteEndArray();
                    }
                    w.WriteEndArray();
                    w.WriteStartArray("closed"); foreach (var c in s.Closed) w.WriteStringValue(c); w.WriteEndArray();
                    w.WriteString("digest", s.Digest);
                    w.WriteEndObject();
                }
                w.WriteStartArray("subjects");
                foreach (var kv in _subjects.OrderBy(k => k.Key, StringComparer.Ordinal))
                {
                    w.WriteStartObject(); w.WriteString("subject", kv.Key); w.WriteString("role", kv.Value.Role);
                    if (kv.Value.Issuer is null) w.WriteNull("issuer"); else w.WriteString("issuer", kv.Value.Issuer);
                    w.WriteString("lastKey", kv.Value.LastKey); w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("authoritiesSeen");
                foreach (var (id, key) in _authoritiesSeen.OrderBy(x => x.Id, StringComparer.Ordinal).ThenBy(x => x.Key, StringComparer.Ordinal))
                { w.WriteStartObject(); w.WriteString("id", id); w.WriteString("publicKey", key); w.WriteEndObject(); }
                w.WriteEndArray();
                w.WriteStartArray("closedSubjects");
                foreach (var c in _closed.OrderBy(x => x, StringComparer.Ordinal)) w.WriteStringValue(c);
                w.WriteEndArray();
                w.WriteStartArray("keyHistory");
                foreach (var kv in _keyHistory.OrderBy(k => k.Key, StringComparer.Ordinal))
                { w.WriteStartObject(); w.WriteString("publicKey", kv.Key); w.WriteString("subject", kv.Value.Subject); w.WriteBoolean("retired", kv.Value.Retired); w.WriteEndObject(); }
                w.WriteEndArray();
                _replay.Write(w);
            });
        }
    }

    /// <summary>Rebuilds a realm from <see cref="ExportState"/>. Throws ArgumentException on any invalid content.</summary>
    public static TrustRealm ImportState(string json)
    {
        using var doc = StateJson.Parse(json);
        var root = doc.RootElement;
        StateJson.ExactKeys(root, "trust realm state", "format", "version", "realm", "policy", "snapshot", "subjects",
            "authoritiesSeen", "closedSubjects", "keyHistory", "clock", "receipts");
        if (StateJson.Str(StateJson.Prop(root, "format"), "format") != Format) throw new ArgumentException("not a trust realm state");
        if (StateJson.Millis(StateJson.Prop(root, "version"), "version") != 1) throw new ArgumentException("unsupported state version");
        var policy = StateJson.Prop(root, "policy");
        StateJson.ExactKeys(policy, "policy", "authorities", "threshold", "maxAgeMs", "minSequence");
        var authorities = StateJson.Array(StateJson.Prop(policy, "authorities"), "authorities").Select(a =>
        {
            StateJson.ExactKeys(a, "authority", "id", "publicKey");
            return new TrustAuthority(StateJson.Str(StateJson.Prop(a, "id"), "id"),
                B64.Canonical(StateJson.Str(StateJson.Prop(a, "publicKey"), "publicKey"), 32, 32, "publicKey"));
        }).ToList();
        long threshold = StateJson.Millis(StateJson.Prop(policy, "threshold"), "threshold");
        if (threshold > int.MaxValue) throw new ArgumentException("invalid threshold");
        var realm = new TrustRealm(StateJson.Str(StateJson.Prop(root, "realm"), "realm"), authorities, (int)threshold,
            StateJson.Millis(StateJson.Prop(policy, "maxAgeMs"), "maxAgeMs"), StateJson.Millis(StateJson.Prop(policy, "minSequence"), "minSequence"));

        var snap = StateJson.Prop(root, "snapshot");
        if (snap.ValueKind != JsonValueKind.Null)
        {
            StateJson.ExactKeys(snap, "snapshot", "realm", "sequence", "issuedAt", "expiresAt", "entries", "closed", "digest");
            // Weak keys from an older state are tolerated here and ignored as pins (see AssessManaged).
            var entries = TryRows(StateJson.ToJs(StateJson.Prop(snap, "entries")), requireStrongKeys: false) ?? throw new ArgumentException("invalid snapshot entries");
            var closed = TryClosed(StateJson.ToJs(StateJson.Prop(snap, "closed"))) ?? throw new ArgumentException("invalid snapshot closed subjects");
            var s = new TrustSnapshot(StateJson.Str(StateJson.Prop(snap, "realm"), "realm"), StateJson.Millis(StateJson.Prop(snap, "sequence"), "sequence"),
                StateJson.Millis(StateJson.Prop(snap, "issuedAt"), "issuedAt"), StateJson.Millis(StateJson.Prop(snap, "expiresAt"), "expiresAt"),
                entries, closed, StateJson.Str(StateJson.Prop(snap, "digest"), "digest"));
            B64.Canonical(s.Digest, 32, 32, "digest");
            if (s.Realm != realm.Realm || s.Sequence < 1 || s.ExpiresAt - s.IssuedAt < 1000 || s.ExpiresAt - s.IssuedAt > 1_800_000)
                throw new ArgumentException("invalid snapshot");
            realm._snapshot = s;
        }
        foreach (var e in StateJson.Array(StateJson.Prop(root, "subjects"), "subjects"))
        {
            StateJson.ExactKeys(e, "subject", "subject", "role", "issuer", "lastKey");
            var id = Rules.Identifier(StateJson.Str(StateJson.Prop(e, "subject"), "subject"), "subject");
            var role = Rules.Role(StateJson.Str(StateJson.Prop(e, "role"), "role"));
            var issuer = StateJson.NullableStr(StateJson.Prop(e, "issuer"), "issuer");
            if (issuer is not null) Rules.Identifier(issuer, "issuer");
            var key = StateJson.Str(StateJson.Prop(e, "lastKey"), "lastKey");
            B64.Canonical(key, 32, 32, "lastKey");
            if (!realm._subjects.TryAdd(id, (role, issuer, key))) throw new ArgumentException("duplicate subject in state");
        }
        foreach (var e in StateJson.Array(StateJson.Prop(root, "authoritiesSeen"), "authoritiesSeen"))
        {
            StateJson.ExactKeys(e, "authority", "id", "publicKey");
            var id = Rules.Identifier(StateJson.Str(StateJson.Prop(e, "id"), "id"), "authority");
            var key = StateJson.Str(StateJson.Prop(e, "publicKey"), "publicKey");
            B64.Canonical(key, 32, 32, "publicKey");
            realm._authoritiesSeen.Add((id, key));
        }
        foreach (var e in StateJson.Array(StateJson.Prop(root, "closedSubjects"), "closedSubjects"))
            realm._closed.Add(Rules.Identifier(StateJson.Str(e, "closed subject"), "closed subject"));
        foreach (var e in StateJson.Array(StateJson.Prop(root, "keyHistory"), "keyHistory"))
        {
            StateJson.ExactKeys(e, "key", "publicKey", "subject", "retired");
            var key = StateJson.Str(StateJson.Prop(e, "publicKey"), "publicKey");
            B64.Canonical(key, 32, 32, "publicKey");
            var subject = Rules.Identifier(StateJson.Str(StateJson.Prop(e, "subject"), "subject"), "subject");
            var retired = StateJson.Prop(e, "retired");
            if (retired.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw new ArgumentException("invalid retired flag");
            if (!realm._keyHistory.TryAdd(key, (subject, retired.GetBoolean()))) throw new ArgumentException("duplicate key in state");
        }
        realm._replay.Read(root);
        return realm;
    }
}
